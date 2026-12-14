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

  The trial is for dummy secrets only: no real credential goes into a
  team before the external review (spec section 16).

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
           holds the script's marker file. Asks first, unless -Yes.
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
$Roles = @('server', 'witness', 'alice', 'bob', 'carol', 'handover')
$People = @('alice', 'bob', 'carol')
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
    if ($vaults.Count -gt 0) {
        Write-Host "The trial vaults ($($vaults -join ', ')) each left a Windows Hello key (coffer-vault-...) in the key store:"
        Write-Host 'see "Clean up" in docs/setup/team-trial.md to delete them.'
    }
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
        'CAROL-AGENT (optional)'            = @("`$env:COFFER_HOME = '$Root\carol'")
        'CAROL (optional)'                  = @("`$env:COFFER_HOME = '$Root\carol'")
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
