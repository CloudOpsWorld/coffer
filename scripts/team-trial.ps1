<#
.SYNOPSIS
  Set up (or clean up) a local trial of coffer team sharing on one PC.
.DESCRIPTION
  The boring part of docs/setup/team-trial.md: builds coffer.exe and
  coffer-server.exe (.\make.ps1 build), creates a trial folder with one
  subfolder per role, picks a free local port for the team server, and
  prints the commands that start each terminal of the walkthrough.

  It never touches your own COFFER_HOME or anything outside the trial
  folder: the printed commands set COFFER_HOME (and PATH) only in the
  terminal where you paste them. No downloads, no administrator rights.

  The walkthrough covers the first slice (steps 1-14) and threshold
  approvals (steps 15-19: a third admin, a policy needing two approvals
  per grant, joined approvals, re-share, versions written while k was 1,
  a stuck tier), then a group (step 20: one grant for every member of
  ops/oncall, and a re-key when a member is removed). Steps 14-20 need
  alice, bob and carol; step 20 adds a fourth person, dave.

  The trial is for dummy secrets only: no real credential goes into a
  team before the external review and penetration test (spec section 16).

  -Root    the trial folder (default: $HOME\coffer-team-trial). It must be
           absent or empty, unless -Force.
  -Force   reuse a trial folder this script made before (it holds the
           script's marker file): keeps its state and prints the terminal
           commands again. A non-empty folder without the marker is
           always refused.
  -NoBuild do not build; use the coffer.exe and coffer-server.exe that an
           earlier .\make.ps1 build left in the repository root.
  -BinDir  do not build; copy coffer.exe and coffer-server.exe from this
           folder instead.
  -Clean   stop the trial's coffer agents and any process started from the
           trial's bin folder, then delete the trial folder, but only if it
           holds the script's marker file. Asks first, unless -Yes. Before
           deleting, it reads each trial vault's Windows Hello key name
           from the vault file (read-only) and prints the exact certutil
           -delkey line for it; it never deletes a key itself.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\team-trial.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\team-trial.ps1 -Clean
#>
param(
    [string]$Root = (Join-Path $HOME 'coffer-team-trial'),
    [switch]$Force,
    [switch]$NoBuild,
    [string]$BinDir,
    [switch]$Clean,
    [switch]$Yes
)
$ErrorActionPreference = 'Stop'

$MarkerName = '.coffer-team-trial'
$Roles = @('server', 'witness', 'alice', 'bob', 'carol', 'dave', 'handover')
$People = @('alice', 'bob', 'carol', 'dave')
$RepoRoot = Split-Path -Parent $PSScriptRoot

$Root = [IO.Path]::GetFullPath($Root)
$Marker = Join-Path $Root $MarkerName
$Bin = Join-Path $Root 'bin'

# The trial root must not be a drive root, the user profile, or the
# repository: -Clean deletes it whole.
function Assert-SafeRoot {
    $bad = @([IO.Path]::GetPathRoot($Root), $HOME, $RepoRoot, $env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA) |
        Where-Object { $_ } | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\') }
    if ($bad -contains $Root.TrimEnd('\')) { throw "refusing to use $Root as the trial folder: choose a new folder (-Root)" }
    if ($env:COFFER_HOME -and ([IO.Path]::GetFullPath($env:COFFER_HOME).TrimEnd('\') -eq $Root.TrimEnd('\') -or
            [IO.Path]::GetFullPath($env:COFFER_HOME).StartsWith($Root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase))) {
        throw "refusing: this terminal's COFFER_HOME ($env:COFFER_HOME) is inside $Root. Run the script from a new terminal."
    }
}

function Read-Port {
    $m = Get-Content -LiteralPath $Marker -ErrorAction SilentlyContinue | Where-Object { $_ -match '^port=(\d+)$' } | Select-Object -First 1
    if ($m -and $m -match '^port=(\d+)$') { return [int]$Matches[1] }
    return $null
}

function Get-FreePort {
    $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $l.Start()
    try { return $l.LocalEndpoint.Port } finally { $l.Stop() }
}

# Read-only: the Windows Hello key of a trial vault (its person folder), from
# the vault file's clear-text header (internal/vault/format.go: "COFFER\0",
# version byte, u32 big-endian header length, header JSON). A windows-hello
# device slot's handle is 0x02, padding byte, then the key's domain
# "coffer-vault-<32 hex vault id>-<16 hex>", then a 256-byte ciphertext
# (internal/hw/winhw/hello.go parseHandle); the key coffer creates is named
# "<SID>//<domain>//<domain>" (keyName). Nothing here touches the key store.
function Get-TrialVaultKey([string]$Person) {
    $f = Join-Path (Join-Path $Root $Person) 'vault.coffer'
    $r = [pscustomobject]@{ Person = $Person; VaultId = $null; Backend = $null; Domain = $null; Note = $null }
    try {
        $b = [IO.File]::ReadAllBytes($f)
        if ($b.Length -lt 12 -or [Text.Encoding]::ASCII.GetString($b, 0, 7) -ne "COFFER`0") { $r.Note = 'not a coffer vault file'; return $r }
        $hl = ([int]$b[8] -shl 24) -bor ([int]$b[9] -shl 16) -bor ([int]$b[10] -shl 8) -bor [int]$b[11]
        if ($hl -le 0 -or 12 + $hl -gt $b.Length) { $r.Note = 'bad header length'; return $r }
        $h = [Text.Encoding]::UTF8.GetString($b, 12, $hl) | ConvertFrom-Json
        $r.VaultId = -join ([Convert]::FromBase64String($h.vault_id) | ForEach-Object { $_.ToString('x2') })
        $slot = @($h.slots | Where-Object { $_.type -eq 'device' }) | Select-Object -First 1
        if (-not $slot) { $r.Note = 'no device slot'; return $r }
        $r.Backend = $slot.backend
        if ($slot.backend -ne 'windows-hello') { $r.Note = "device backend $($slot.backend): no Windows Hello key"; return $r }
        $hd = [Convert]::FromBase64String($slot.handle)
        $domLen = 'coffer-vault-'.Length + 32 + 1 + 16
        if ($hd.Length -ne 2 + $domLen + 256 -or $hd[0] -ne 2) { $r.Note = 'unknown handle format'; return $r }
        $dom = [Text.Encoding]::ASCII.GetString($hd, 2, $domLen)
        if ($dom -cnotmatch '^coffer-vault-([0-9a-f]{32})-[0-9a-f]{16}$' -or $Matches[1] -ne $r.VaultId) { $r.Note = 'malformed key name'; return $r }
        $r.Domain = $dom
    } catch { $r.Note = "unreadable: $($_.Exception.Message)" }
    return $r
}

function Write-KeyCleanup($Keys) {
    if (-not $Keys -or $Keys.Count -eq 0) { return }
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Write-Host ''
    Write-Host "Windows Hello keys of the trial vaults (this script deletes none). They are listed by"
    Write-Host "  certutil -csp `"Microsoft Passport Key Storage Provider`" -key"
    Write-Host "as $sid/<guid>/<domain>//<domain>. Delete ONLY these, one per trial vault:"
    foreach ($k in $Keys) {
        if ($k.Domain) {
            Write-Host "  $($k.Person): vault id $($k.VaultId), key domain $($k.Domain)"
            Write-Host "    certutil -csp `"Microsoft Passport Key Storage Provider`" -delkey `"$sid//$($k.Domain)//$($k.Domain)`""
        } elseif ($k.Backend -and $k.Backend -ne 'windows-hello') {
            Write-Host "  $($k.Person): vault id $($k.VaultId): device backend $($k.Backend), no Windows Hello key to delete"
        } elseif ($k.VaultId) {
            Write-Host "  $($k.Person): vault id $($k.VaultId): no key name ($($k.Note)); its key, if any, has a domain starting coffer-vault-$($k.VaultId)-"
        } else {
            Write-Host "  $($k.Person): $($k.Note)"
        }
    }
    Write-Host 'Do not delete any other key: not coffer-presence-v2, not your own vault''s coffer-vault-... key.'
}

function Invoke-Clean {
    if (-not (Test-Path -LiteralPath $Root)) { Write-Host "nothing to clean: $Root does not exist"; return }
    if (-not (Test-Path -LiteralPath $Marker -PathType Leaf)) {
        throw "refusing to delete $Root : it has no $MarkerName marker file, so this script did not make it"
    }
    if (-not $Yes) {
        $a = Read-Host "Delete the trial folder $Root and everything in it (dummy vaults, server, witness)? [y/N]"
        if ($a -notmatch '^(y|yes)$') { Write-Host 'nothing deleted'; return }
    }
    # Stop each person's agent (COFFER_HOME set for that child only).
    $exe = Join-Path $Bin 'coffer.exe'
    $vaults = @($People | Where-Object { Test-Path -LiteralPath (Join-Path (Join-Path $Root $_) 'vault.coffer') })
    # Read the key names before anything is deleted.
    $keys = @($vaults | ForEach-Object { Get-TrialVaultKey $_ })
    if (Test-Path -LiteralPath $exe) {
        $saved = $env:COFFER_HOME
        $savedEAP = $ErrorActionPreference
        try {
            # "no agent running" goes to stderr: not an error here.
            $ErrorActionPreference = 'Continue'
            foreach ($p in $People) {
                $h = Join-Path $Root $p
                if (Test-Path -LiteralPath (Join-Path $h 'vault.coffer')) {
                    $env:COFFER_HOME = $h
                    try { & $exe agent stop 2>&1 | Out-Null } catch { }
                }
            }
        } finally { $env:COFFER_HOME = $saved; $ErrorActionPreference = $savedEAP }
    }
    # Anything still running from the trial's bin folder (server, witness,
    # agents) belongs to the trial: stop it, or the files stay in use.
    $left = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
            try { $_.Path -and $_.Path.StartsWith($Bin + '\', [StringComparison]::OrdinalIgnoreCase) } catch { $false } })
    foreach ($pr in $left) {
        Write-Host "stopping $($pr.ProcessName) (pid $($pr.Id))"
        Stop-Process -Id $pr.Id -Force
        $pr.WaitForExit(15000) | Out-Null
    }
    Remove-Item -LiteralPath $Root -Recurse -Force
    Write-Host "deleted $Root"
    Write-KeyCleanup $keys
}

function Install-Binaries {
    New-Item -ItemType Directory -Force -Path $Bin | Out-Null
    $from = $RepoRoot
    if ($BinDir) {
        $from = [IO.Path]::GetFullPath($BinDir)
    } elseif (-not $NoBuild) {
        Write-Host 'building coffer.exe and coffer-server.exe (.\make.ps1 build)...'
        & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'make.ps1') build
        if ($LASTEXITCODE -ne 0) { throw ".\make.ps1 build failed (exit $LASTEXITCODE)" }
    }
    foreach ($n in 'coffer.exe', 'coffer-server.exe') {
        $src = Join-Path $from $n
        if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { throw "no $n in $from (run .\make.ps1 build, or give -BinDir)" }
        Copy-Item -LiteralPath $src -Destination (Join-Path $Bin $n) -Force
    }
}

function Write-Terminals([int]$Port) {
    $common = @(
        "`$T = '$Root'",
        "`$env:PATH = '$Bin;' + `$env:PATH"
    )
    $terms = [ordered]@{
        'SERVER (the team server)'          = @("`$P = $Port")
        'WITNESS (the witness)'             = @()
        'ALICE-AGENT (Alice''s coffer agent)' = @("`$env:COFFER_HOME = '$Root\alice'")
        'ALICE (Alice''s commands)'         = @("`$env:COFFER_HOME = '$Root\alice'")
        'BOB-AGENT (Bob''s coffer agent)'   = @("`$env:COFFER_HOME = '$Root\bob'")
        'BOB (Bob''s commands)'             = @("`$env:COFFER_HOME = '$Root\bob'")
        'CAROL-AGENT (Carol''s coffer agent, steps 14-20)' = @("`$env:COFFER_HOME = '$Root\carol'")
        'CAROL (Carol''s commands, steps 14-20)'           = @("`$env:COFFER_HOME = '$Root\carol'")
        'DAVE-AGENT (Dave''s coffer agent, step 20)'       = @("`$env:COFFER_HOME = '$Root\dave'")
        'DAVE (Dave''s commands, step 20)'                 = @("`$env:COFFER_HOME = '$Root\dave'")
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("coffer team trial in $Root (server port $Port)")
    [void]$sb.AppendLine('Open one PowerShell window (or tab) per role and paste its lines first:')
    foreach ($k in $terms.Keys) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine("--- $k")
        foreach ($l in ($common + $terms[$k])) { [void]$sb.AppendLine($l) }
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('Dummy secrets only: no real credential goes into a team (spec section 16).')
    [void]$sb.AppendLine('Then follow docs/setup/team-trial.md from step 2. Clean up with: scripts\team-trial.ps1 -Clean' +
        $(if ($Root -ne [IO.Path]::GetFullPath((Join-Path $HOME 'coffer-team-trial'))) { " -Root '$Root'" } else { '' }))
    $text = $sb.ToString()
    Set-Content -LiteralPath (Join-Path $Root 'terminals.txt') -Value $text -Encoding UTF8
    Write-Host $text
}

Assert-SafeRoot
if ($Clean) { Invoke-Clean; return }

$port = $null
if (Test-Path -LiteralPath $Root) {
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { throw "$Root exists and is not a folder" }
    $nonEmpty = @(Get-ChildItem -LiteralPath $Root -Force).Count -gt 0
    if ($nonEmpty) {
        if (-not (Test-Path -LiteralPath $Marker -PathType Leaf)) {
            throw "$Root is not empty and was not made by this script: choose another -Root"
        }
        if (-not $Force) {
            throw "$Root holds an earlier trial: -Force to reuse it (keeps its state), or -Clean to delete it first"
        }
        $port = Read-Port
        Write-Host "reusing the earlier trial in $Root (its vaults, server and witness are kept)"
    }
}
New-Item -ItemType Directory -Force -Path $Root | Out-Null
if (-not $port) {
    $port = Get-FreePort
    Set-Content -LiteralPath $Marker -Encoding ASCII -Value @(
        'This folder is a coffer team-sharing trial made by scripts/team-trial.ps1.',
        'scripts/team-trial.ps1 -Clean deletes it (only if this file is here). Dummy secrets only.',
        "port=$port")
}
foreach ($r in $Roles) { New-Item -ItemType Directory -Force -Path (Join-Path $Root $r) | Out-Null }
Install-Binaries
Write-Terminals $port
