<#
.SYNOPSIS
  coffer build targets (Windows PowerShell 5.1+). Same targets as the Makefile.
.EXAMPLE
  .\make.ps1 test    # vet + unit tests; -race only if cgo and a C compiler are available
  .\make.ps1 e2e     # end-to-end tests against a testhooks build of the binary
  .\make.ps1 cross   # CGO_ENABLED=0 builds for every release platform, with and without -tags testhooks (dist\)
  .\make.ps1 build   # release binary for this machine (coffer.exe on Windows, coffer elsewhere)
#>
param([ValidateSet('test', 'vet', 'e2e', 'cross', 'build', 'clean')][string]$Target = 'test')

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$Platforms = @('windows/amd64', 'windows/arm64', 'darwin/arm64', 'darwin/amd64', 'linux/amd64', 'linux/arm64')
$ConcurrentPkgs = @('./internal/agent', './internal/sshagent', './internal/policy', './internal/ipc')

function Invoke-Go {
    Write-Host "go $($args -join ' ')"
    & go @args
    if ($LASTEXITCODE -ne 0) { throw "go $($args -join ' ') failed (exit $LASTEXITCODE)" }
}

# Run a script block with GOOS / GOARCH / CGO_ENABLED set, restoring them after.
function Invoke-WithGoEnv([string]$Os, [string]$Arch, [scriptblock]$Body) {
    $saved = @{}
    foreach ($n in 'GOOS', 'GOARCH', 'CGO_ENABLED') { $saved[$n] = [Environment]::GetEnvironmentVariable($n, 'Process') }
    try {
        $env:GOOS = $Os; $env:GOARCH = $Arch; $env:CGO_ENABLED = '0'
        & $Body
    } finally {
        foreach ($n in $saved.Keys) { [Environment]::SetEnvironmentVariable($n, $saved[$n], 'Process') }
    }
}

function Invoke-Vet {
    Invoke-Go vet ./...
    Invoke-Go vet -tags 'e2e,testhooks' ./...
}

switch ($Target) {
    'vet' { Invoke-Vet }
    'test' {
        Invoke-Vet
        Invoke-Go test ./...
        Invoke-Go test -count=3 @ConcurrentPkgs
        $cgo = (& go env CGO_ENABLED).Trim()
        $cc = (& go env CC).Trim()
        if ($cgo -eq '1' -and $cc -and (Get-Command $cc -ErrorAction SilentlyContinue)) {
            Invoke-Go test -race ./...
        } else {
            Write-Host "skipping -race: it needs cgo and a C compiler (CGO_ENABLED=$cgo, CC=$cc)"
        }
    }
    'e2e' { Invoke-Go test -count=1 -v -tags 'e2e,testhooks' ./e2e/ }
    'cross' {
        foreach ($p in $Platforms) {
            $os, $arch = $p.Split('/')
            $ext = if ($os -eq 'windows') { '.exe' } else { '' }
            Invoke-WithGoEnv $os $arch {
                Invoke-Go build -trimpath -o "dist/coffer-$os-$arch$ext" ./cmd/coffer
                Invoke-Go build -trimpath -tags testhooks -o "dist/testhooks/coffer-$os-$arch$ext" ./cmd/coffer
                Invoke-Go vet ./...
            }
        }
    }
    'build' {
        $hostOs = (& go env GOHOSTOS).Trim()
        $out = if ($hostOs -eq 'windows') { 'coffer.exe' } else { 'coffer' }
        Invoke-WithGoEnv $hostOs (& go env GOHOSTARCH).Trim() { Invoke-Go build -trimpath -o $out ./cmd/coffer }
    }
    'clean' { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue dist, coffer.exe, coffer }
}
