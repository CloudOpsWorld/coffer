<#
.SYNOPSIS
  coffer build targets (Windows PowerShell 5.1+). Same targets as the Makefile.
.EXAMPLE
  .\make.ps1 test    # vet + unit tests; -race only if cgo and a C compiler are available
  .\make.ps1 e2e     # end-to-end tests against a testhooks build of the binary
  .\make.ps1 cross   # release builds for every platform (dist\): CGO_ENABLED=0, vendor/ only, version from git;
                     # plus the desktop app for windows/amd64 (dist\coffer-desktop-windows-amd64.exe)
  .\make.ps1 build   # release binaries for this machine (coffer and coffer-server; .exe on Windows)
  .\make.ps1 testhooks-cross   # TEST-HOOK builds, NOT for release (dist-testhooks\coffer-TESTHOOKS-<os>-<arch>)
.EXAMPLE
  .\make.ps1 swtpm-test   # Linux TPM tests on swtpm in WSL (cross-compiled; WSL needs no Go)
.EXAMPLE
  .\make.ps1 realhw-test  # REAL Windows Hello and TPM tests on this PC: raises Windows Hello
                          # prompts, needs the user at the keyboard (rulings R21; never in CI).
                          # It prints the prompt plan and waits for Enter before the first
                          # Windows Hello step; -Yes skips that pause.
#>
param(
    [ValidateSet('test', 'vet', 'e2e', 'cross', 'testhooks-cross', 'build', 'clean', 'swtpm-test', 'realhw-test')][string]$Target = 'test',
    [switch]$Yes
)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$Platforms = @('windows/amd64', 'windows/arm64', 'darwin/arm64', 'darwin/amd64', 'linux/amd64', 'linux/arm64')
$ConcurrentPkgs = @('./internal/agent', './internal/sshagent', './internal/policy', './internal/ipc', './internal/team/...')

function Invoke-Go {
    Write-Host "go $($args -join ' ')"
    & go @args
    if ($LASTEXITCODE -ne 0) { throw "go $($args -join ' ') failed (exit $LASTEXITCODE)" }
}

# Run a script block with GOOS / GOARCH / CGO_ENABLED set, and modules taken
# only from vendor/ (no network, no other toolchain: audit C-19), restoring
# the environment after.
function Invoke-WithGoEnv([string]$Os, [string]$Arch, [scriptblock]$Body) {
    $saved = @{}
    foreach ($n in 'GOOS', 'GOARCH', 'CGO_ENABLED', 'GOFLAGS', 'GOPROXY', 'GOTOOLCHAIN') { $saved[$n] = [Environment]::GetEnvironmentVariable($n, 'Process') }
    try {
        $env:GOOS = $Os; $env:GOARCH = $Arch; $env:CGO_ENABLED = '0'
        $env:GOFLAGS = '-mod=vendor'; $env:GOPROXY = 'off'; $env:GOTOOLCHAIN = 'local'
        & $Body
    } finally {
        foreach ($n in $saved.Keys) { [Environment]::SetEnvironmentVariable($n, $saved[$n], 'Process') }
    }
}

# The release version: git describe, else "dev". A tag name may hold
# characters a command line would interpret: only [A-Za-z0-9._+-] is used,
# anything else becomes "dev" with a warning.
function Get-CofferVersion {
    $v = $null
    try { $v = & git describe --tags --always --dirty 2>$null } catch { $v = $null }
    if ($LASTEXITCODE -ne 0 -or -not $v) { return 'dev' }
    $v = "$v".Trim()
    if ($v -cnotmatch '^[A-Za-z0-9._+-]+$') {
        Write-Warning "git describe gave a version with characters outside [A-Za-z0-9._+-]; using 'dev'"
        return 'dev'
    }
    return $v
}

# A release build of ./cmd/coffer to $Out, stamped with the version (run it
# inside Invoke-WithGoEnv).
function Invoke-ReleaseBuild([string]$Out) {
    Invoke-Go build -trimpath -ldflags "-X main.Version=$(Get-CofferVersion)" -o $Out ./cmd/coffer
}

# A release build of the desktop app (./cmd/coffer-desktop) to $Out: a
# GUI-subsystem program (no console window), version-stamped (run it inside
# Invoke-WithGoEnv; windows/amd64 only, the one vendored loader DLL).
function Invoke-DesktopBuild([string]$Out) {
    Invoke-Go build -trimpath -ldflags "-H windowsgui -X main.Version=$(Get-CofferVersion)" -o $Out ./cmd/coffer-desktop
}

# A release build of ./cmd/coffer-server (the team server and witness) to
# $Out (run it inside Invoke-WithGoEnv).
function Invoke-ServerBuild([string]$Out) {
    Invoke-Go build -trimpath -o $Out ./cmd/coffer-server
}

# Packages with tests tagged swtpm (Makefile SWTPM_PKGS).
$SwtpmPkgs = @('internal/tpm2', 'internal/hw/tpmhw', 'internal/hw/linuxhw')
# The WSL distribution that has swtpm (global constraints: Ubuntu).
$WslDistro = if ($env:COFFER_WSL_DISTRO) { $env:COFFER_WSL_DISTRO } else { 'Ubuntu' }

function Invoke-Wsl {
    Write-Host "wsl -d $WslDistro $($args -join ' ')"
    & wsl.exe -d $WslDistro @args
    if ($LASTEXITCODE -ne 0) { throw "wsl $($args -join ' ') failed (exit $LASTEXITCODE)" }
}

# swtpm-test: cross-compile the swtpm-tagged test binaries and a linux
# testhooks coffer, then run them in WSL against swtpm (a software TPM;
# never the real one). Fails, rather than skipping, when swtpm is missing.
function Invoke-SwtpmTest {
    & wsl.exe -d $WslDistro -- sh -c 'command -v swtpm >/dev/null'
    if ($LASTEXITCODE -ne 0) {
        throw "swtpm is not installed in WSL ($WslDistro): wsl -d $WslDistro -- sudo apt-get install -y swtpm swtpm-tools tpm2-tools"
    }
    $out = Join-Path $PSScriptRoot 'dist\swtpm'
    New-Item -ItemType Directory -Force $out | Out-Null
    Invoke-WithGoEnv 'linux' 'amd64' {
        $pkgArgs = @($SwtpmPkgs | ForEach-Object { "./$_" })
        Invoke-Go vet -tags swtpm @pkgArgs
        Invoke-Go vet -tags 'e2e,testhooks,swtpm' ./e2e/
        foreach ($p in $SwtpmPkgs) {
            Invoke-Go test -c -tags swtpm -o (Join-Path $out (($p -replace '/', '_') + '.test')) "./$p"
        }
        Invoke-Go test -c -tags 'e2e,testhooks,swtpm' -o (Join-Path $out 'e2e.test') ./e2e/
        Invoke-Go build -trimpath -tags testhooks -o (Join-Path $out 'coffer') ./cmd/coffer
    }
    $wslOut = (& wsl.exe -d $WslDistro -- wslpath -a ($out -replace '\\', '/')).Trim()
    foreach ($p in $SwtpmPkgs) {
        # Each test binary runs in its package directory, as go test does.
        $bin = "$wslOut/" + ($p -replace '/', '_') + '.test'
        Invoke-Wsl --cd (Join-Path $PSScriptRoot $p) -- sh -c "chmod +x '$bin' && '$bin' -test.count=1 -test.v"
    }
    Invoke-Wsl --cd (Join-Path $PSScriptRoot 'e2e') -- sh -c "chmod +x '$wslOut/e2e.test' '$wslOut/coffer' && COFFER_E2E_BIN='$wslOut/coffer' '$wslOut/e2e.test' -test.count=1 -test.v -test.run Swtpm"
}

# realhw-test: the real-hardware tests on THIS PC (build tag realhw +
# COFFER_REAL_HW=1). Run only with the user present (ruling R21): the
# Windows Hello steps raise prompts that must be answered as printed. No
# test here sends a wrong authorization to the real TPM (no DA lockout
# tests: they run on swtpm only).
function Invoke-RealHWTest {
    if ($env:OS -ne 'Windows_NT') { throw 'realhw-test runs on Windows (the Linux and macOS real-hardware tests are run by hand; see docs/setup/)' }
    $steps = @(
        @{ Pkg = './internal/tpm2'; Run = '^TestRealGetCapability$'
            Say = 'TPM (TBS): read-only GetCapability. No prompt.' },
        @{ Pkg = './internal/tpm2'; Run = '^(TestRealSaltedSessionUnseal|TestRealPolicyAuthValueSession)$'
            Say = 'TPM (TBS): salted session + PolicyAuthValue on transient noDA objects, flushed after. No prompt. The test fails if LOCKOUT_COUNTER changes.' },
        @{ Pkg = './internal/hw/tpmhw'; Run = '^TestRealDeviceEnrollSecret$'
            Say = 'TPM (TBS): sealed device secret, noDA object, correct auth only. No prompt. The test fails if LOCKOUT_COUNTER changes.' },
        @{ Pkg = './internal/hw/winhw'; Run = '^TestRealHelloEnrollSecretDelete$'; Hello = $true
            Say = 'WINDOWS HELLO: 3 prompts. APPROVE all three: (1) create the Windows Hello key for this vault, (2) and (3) unlock test vault (each a decryption). Only if (2) fails: a 4th, diagnostic prompt "PKCS#1 v1.5 probe", APPROVE it. The test key is deleted afterwards.' },
        @{ Pkg = './internal/hw/winhw'; Run = '^TestRealHelloRequestKey$'; Hello = $true
            Say = 'WINDOWS HELLO: 1 prompt. APPROVE "create the Windows Hello key for an enrollment request". The key is deleted afterwards without a prompt.' },
        @{ Pkg = './internal/hw/winhw'; Run = '^TestRealHelloPresence$'; Hello = $true
            Say = 'WINDOWS HELLO: 4 prompts. (1) APPROVE the key creation, (2) APPROVE "presence test 1", (3) CANCEL "presence test 2", (4) APPROVE "presence test 3".' }
    )
    $saved = [Environment]::GetEnvironmentVariable('COFFER_REAL_HW', 'Process')
    try {
        $env:COFFER_REAL_HW = '1'
        $i = 0
        $asked = $false
        foreach ($s in $steps) {
            $i++
            if ($s.Hello -and -not $asked) {
                $asked = $true
                Write-Host ''
                Write-Host '=== The next steps raise WINDOWS HELLO prompts. Plan:' -ForegroundColor Yellow
                foreach ($h in ($steps | Where-Object { $_.Hello })) { Write-Host "    - $($h.Say)" -ForegroundColor Yellow }
                if (-not $Yes) {
                    [void](Read-Host 'Be at the PC to answer them, then press Enter to start (Ctrl-C to stop)')
                }
            }
            Write-Host ''
            Write-Host "=== realhw step $i/$($steps.Count): $($s.Pkg) $($s.Run)" -ForegroundColor Yellow
            Write-Host "    $($s.Say)" -ForegroundColor Yellow
            Invoke-Go test -tags realhw -count=1 -timeout 60m -v -run $s.Run $s.Pkg
        }
    } finally {
        [Environment]::SetEnvironmentVariable('COFFER_REAL_HW', $saved, 'Process')
    }
    Write-Host ''
    Write-Host 'realhw-test done. The agent-level checks (detached agent raising Windows Hello, Win+L re-lock)' -ForegroundColor Yellow
    Write-Host 'are manual: docs/setup/windows.md, "Checking a machine by hand".' -ForegroundColor Yellow
}

function Invoke-Vet {
    Invoke-Go vet ./...
    Invoke-Go vet -tags 'e2e,testhooks' ./...
}

switch ($Target) {
    'vet' { Invoke-Vet }
    'test' {
        Invoke-Vet
        # go test's default -timeout (10m) is per package binary:
        # internal/agent alone takes ~5-7 min a pass on the CI runners, so
        # -count=3 and -race need more (as in the Makefile; 30m for
        # internal/team/client under the whole ./..., T12-4).
        Invoke-Go test -timeout 30m ./...
        # -short (T12-10): the scale tests run once, in the plain pass.
        Invoke-Go test -timeout 75m -short -count=3 @ConcurrentPkgs
        $cgo = (& go env CGO_ENABLED).Trim()
        $cc = (& go env CC).Trim()
        if ($cgo -eq '1' -and $cc -and (Get-Command $cc -ErrorAction SilentlyContinue)) {
            Invoke-Go test -timeout 60m -short -race ./...
        } else {
            Write-Host "skipping -race: it needs cgo and a C compiler (CGO_ENABLED=$cgo, CC=$cc)"
        }
    }
    'e2e' { Invoke-Go test -timeout 30m -count=1 -v -tags 'e2e,testhooks' ./e2e/ }
    'swtpm-test' { Invoke-SwtpmTest }
    'realhw-test' { Invoke-RealHWTest }
    'cross' {
        foreach ($p in $Platforms) {
            $os, $arch = $p.Split('/')
            $ext = if ($os -eq 'windows') { '.exe' } else { '' }
            Invoke-WithGoEnv $os $arch {
                Invoke-ReleaseBuild "dist/coffer-$os-$arch$ext"
                Invoke-ServerBuild "dist/coffer-server-$os-$arch$ext"
                # The desktop app: windows/amd64 only (only the x64 loader DLL is vendored).
                if ($p -eq 'windows/amd64') { Invoke-DesktopBuild 'dist/coffer-desktop-windows-amd64.exe' }
                Invoke-Go vet ./...
            }
        }
    }
    'testhooks-cross' {
        # Test-hook binaries: for tests only, never shipped (audit C-05).
        foreach ($p in $Platforms) {
            $os, $arch = $p.Split('/')
            $ext = if ($os -eq 'windows') { '.exe' } else { '' }
            Invoke-WithGoEnv $os $arch {
                Invoke-Go build -trimpath -tags testhooks -o "dist-testhooks/coffer-TESTHOOKS-$os-$arch$ext" ./cmd/coffer
            }
        }
    }
    'build' {
        $hostOs = (& go env GOHOSTOS).Trim()
        $ext = if ($hostOs -eq 'windows') { '.exe' } else { '' }
        Invoke-WithGoEnv $hostOs (& go env GOHOSTARCH).Trim() {
            Invoke-ReleaseBuild "coffer$ext"
            Invoke-ServerBuild "coffer-server$ext"
            if ($hostOs -eq 'windows' -and (& go env GOHOSTARCH).Trim() -eq 'amd64') { Invoke-DesktopBuild 'coffer-desktop.exe' }
        }
    }
    'clean' { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue dist, dist-testhooks, coffer.exe, coffer, coffer-server.exe, coffer-server, coffer-desktop.exe }
}
