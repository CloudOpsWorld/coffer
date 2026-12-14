<#
.SYNOPSIS
  Install coffer from an unpacked release archive (Windows).
.DESCRIPTION
  Copies coffer.exe to %LOCALAPPDATA%\Programs\coffer (or -Destination) and
  adds that folder to the user PATH if it is missing. No administrator rights.

  Check the archive before unpacking it, in the folder holding SHA256SUMS:
    (Get-FileHash .\coffer_<version>_windows_amd64.zip -Algorithm SHA256).Hash
  and compare with the matching line of SHA256SUMS.
.EXAMPLE
  .\install.ps1
.EXAMPLE
  .\install.ps1 -Destination 'D:\Tools\coffer' -NoPath
#>
param(
    [string]$Destination = (Join-Path $env:LOCALAPPDATA 'Programs\coffer'),
    [switch]$NoPath
)
$ErrorActionPreference = 'Stop'

$src = Join-Path $PSScriptRoot 'coffer.exe'
if (-not (Test-Path -LiteralPath $src)) { throw "run install.ps1 from the unpacked archive (no coffer.exe next to it)" }

New-Item -ItemType Directory -Force -Path $Destination | Out-Null
# Copy to a temporary name, then replace: never a half-written binary.
$dst = Join-Path $Destination 'coffer.exe'
$tmp = Join-Path $Destination ('.coffer.install.{0}.exe' -f $PID)
Copy-Item -LiteralPath $src -Destination $tmp -Force
Unblock-File -LiteralPath $tmp
Move-Item -LiteralPath $tmp -Destination $dst -Force
$ver = try { & $dst version 2>$null } catch { 'version unknown' }
Write-Host "installed: $dst ($ver)"

if (-not $NoPath) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @($userPath -split ';' | Where-Object { $_ -ne '' })
    if ($parts -notcontains $Destination) {
        [Environment]::SetEnvironmentVariable('Path', (($parts + $Destination) -join ';'), 'User')
        Write-Host "added $Destination to your user PATH (open a new terminal to use it)"
    }
}
Write-Host 'next: read SETUP.md (in this folder) for the one-time Windows Hello setup.'
