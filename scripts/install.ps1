<#
.SYNOPSIS
  Install (or uninstall) coffer from an unpacked release archive (Windows).
.DESCRIPTION
  Per user, no administrator rights. Copies coffer.exe and, when the archive
  holds it (windows/amd64), the desktop app coffer-desktop.exe with
  Microsoft's WebView2Loader.dll into %LOCALAPPDATA%\Programs\coffer (or
  -Destination), adds that folder to the user PATH, and adds "coffer" to
  the Start menu. -StartAtSignIn also starts the app in the tray at sign-in.

  The desktop app needs the Microsoft Edge WebView2 Runtime (part of
  Windows 11). When it is missing the script says where Microsoft offers
  it; it never downloads anything.

  It also copies itself there, so coffer can be uninstalled without the
  archive:
    powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\Programs\coffer\install.ps1" -Uninstall
  -Uninstall removes what the script installed: the program files, the
  Start menu entry, the sign-in entry and the PATH entry. It never touches
  the vault, its backups or the audit log (they are not in this folder).

  Check the archive before unpacking it, in the folder holding SHA256SUMS:
    (Get-FileHash .\coffer_<version>_windows_amd64.zip -Algorithm SHA256).Hash
  and compare with the matching line of SHA256SUMS (see SETUP.md).

  Windows' default execution policy runs no scripts at all (Restricted on
  client editions); run it as:
    powershell -ExecutionPolicy Bypass -File .\install.ps1
  (-ExecutionPolicy Bypass applies to that one run only).
.EXAMPLE
  .\install.ps1
.EXAMPLE
  .\install.ps1 -StartAtSignIn
.EXAMPLE
  .\install.ps1 -Uninstall
.EXAMPLE
  .\install.ps1 -Destination 'D:\Tools\coffer' -NoPath
#>
param(
    [string]$Destination = (Join-Path $env:LOCALAPPDATA 'Programs\coffer'),
    [switch]$NoPath,
    [switch]$StartAtSignIn,
    [switch]$Uninstall,
    # Where the Start menu shortcut goes, the registry key of the sign-in
    # entry, and the keys that show an installed WebView2 Runtime. The
    # defaults are the real ones; tests pass scratch locations.
    [string]$StartMenuDir = [Environment]::GetFolderPath('Programs'),
    [string]$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    [string[]]$WebView2Keys = @(
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}',
        'HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}',
        'HKCU:\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
    )
)
$ErrorActionPreference = 'Stop'

$Files = @('coffer.exe', 'coffer-desktop.exe', 'WebView2Loader.dll', 'install.ps1')
$Shortcut = Join-Path $StartMenuDir 'coffer.lnk'
$RunName = 'coffer'
$App = Join-Path $Destination 'coffer-desktop.exe'

# A running coffer (the agent or the app) from the install folder holds its
# file open: replacing or deleting it would fail half-way.
# Long form of an existing path: Windows reports process paths long
# (C:\Users\runneradmin\...), while $Destination may come in 8.3 short form
# (C:\Users\RUNNER~1\..., as TEMP often is): compared as given, a running
# coffer would not be seen.
function Get-LongPath([string]$Path) {
    if (-not ('CofferInstall.Native' -as [type])) {
        Add-Type -Namespace CofferInstall -Name Native -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern uint GetLongPathName(string shortPath, System.Text.StringBuilder longPath, uint size);
'@
    }
    $full = [IO.Path]::GetFullPath($Path)
    $sb = New-Object System.Text.StringBuilder 32768
    $n = [CofferInstall.Native]::GetLongPathName($full, $sb, [uint32]$sb.Capacity)
    if ($n -gt 0 -and $n -lt $sb.Capacity) { return $sb.ToString() }
    return $full # not there (nothing can run from it) or not expandable
}

function Assert-NotRunning {
    $prefix = (Get-LongPath $Destination).TrimEnd('\') + '\'
    $busy = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
            $_.Path -and (Get-LongPath $_.Path).StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
        })
    if ($busy.Count -gt 0) {
        $names = ($busy | ForEach-Object { Split-Path -Leaf $_.Path } | Sort-Object -Unique) -join ', '
        throw "coffer is running from $Destination ($names): quit the desktop app (tray icon, Quit) and stop the agent (coffer lock, then end 'coffer.exe' in Task Manager), then run this again"
    }
}

function Test-WebView2Runtime {
    foreach ($k in $WebView2Keys) {
        $pv = (Get-ItemProperty -LiteralPath $k -Name pv -ErrorAction SilentlyContinue).pv
        if ($pv -and $pv -ne '0.0.0.0') { return $true }
    }
    return $false
}

function Set-UserPath([string[]]$Parts) {
    [Environment]::SetEnvironmentVariable('Path', ($Parts -join ';'), 'User')
}

function Get-UserPathParts {
    @([Environment]::GetEnvironmentVariable('Path', 'User') -split ';' | Where-Object { $_ -ne '' })
}

if ($Uninstall) {
    Assert-NotRunning
    foreach ($n in $Files) {
        $p = Join-Path $Destination $n
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force; Write-Host "removed: $p" }
    }
    if (Test-Path -LiteralPath $Shortcut) { Remove-Item -LiteralPath $Shortcut -Force; Write-Host "removed: $Shortcut" }
    if (Get-ItemProperty -LiteralPath $RunKey -Name $RunName -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -LiteralPath $RunKey -Name $RunName
        Write-Host 'removed: the start at sign-in entry'
    }
    if (-not $NoPath) {
        $parts = Get-UserPathParts
        if ($parts -contains $Destination) {
            Set-UserPath @($parts | Where-Object { $_ -ne $Destination })
            Write-Host "removed $Destination from your user PATH"
        }
    }
    if ((Test-Path -LiteralPath $Destination) -and -not (Get-ChildItem -LiteralPath $Destination -Force)) {
        Remove-Item -LiteralPath $Destination -Force
        Write-Host "removed: $Destination"
    }
    # This script may be the installed copy it just removed: PowerShell has
    # already read it, so it runs to the end.
    Write-Host 'coffer is uninstalled. Your vault, its backups and the audit log are untouched;'
    Write-Host 'delete them yourself only if you no longer need them (SETUP.md says where they are).'
    return
}

if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'coffer.exe'))) {
    throw 'run install.ps1 from the unpacked archive (no coffer.exe next to it)'
}
$hasApp = Test-Path -LiteralPath (Join-Path $PSScriptRoot 'coffer-desktop.exe')
if ($hasApp -and -not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'WebView2Loader.dll'))) {
    throw 'the archive has coffer-desktop.exe but no WebView2Loader.dll: download it again'
}

Assert-NotRunning
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
foreach ($n in $Files) {
    $src = Join-Path $PSScriptRoot $n
    if (-not (Test-Path -LiteralPath $src)) { continue }
    # Copy to a temporary name, then replace: never a half-written file.
    $dst = Join-Path $Destination $n
    $tmp = Join-Path $Destination ('.{0}.install.{1}' -f $n, $PID)
    Copy-Item -LiteralPath $src -Destination $tmp -Force
    Unblock-File -LiteralPath $tmp
    Move-Item -LiteralPath $tmp -Destination $dst -Force
}
$cli = Join-Path $Destination 'coffer.exe'
$ver = try { & $cli version 2>$null } catch { 'version unknown' }
Write-Host "installed: $cli ($ver)"

if ($hasApp) {
    Write-Host "installed: $App"
    New-Item -ItemType Directory -Force -Path $StartMenuDir | Out-Null
    $sh = (New-Object -ComObject WScript.Shell).CreateShortcut($Shortcut)
    $sh.TargetPath = $App
    $sh.WorkingDirectory = $Destination
    $sh.Description = 'coffer password manager'
    $sh.Save()
    Write-Host "added coffer to the Start menu ($Shortcut)"
    if ($StartAtSignIn) {
        if (-not (Test-Path -LiteralPath $RunKey)) { New-Item -Force -Path $RunKey | Out-Null }
        Set-ItemProperty -LiteralPath $RunKey -Name $RunName -Value ('"{0}" --hidden' -f $App)
        Write-Host 'coffer starts in the tray when you sign in (.\install.ps1 -Uninstall removes that)'
    }
    if (-not (Test-WebView2Runtime)) {
        Write-Warning ('The desktop app needs the Microsoft Edge WebView2 Runtime, which is not installed. ' +
            'Windows 11 includes it; on Windows 10 install the Evergreen runtime from Microsoft: ' +
            'https://go.microsoft.com/fwlink/p/?LinkId=2124703 (or https://developer.microsoft.com/microsoft-edge/webview2/). ' +
            'The command-line coffer works without it.')
    }
} else {
    Write-Host 'this archive has no desktop app (it ships for Windows x64 only); the command-line coffer is installed'
}

if (-not $NoPath) {
    $parts = Get-UserPathParts
    if ($parts -notcontains $Destination) {
        Set-UserPath ($parts + $Destination)
        Write-Host "added $Destination to your user PATH (open a new terminal to use it)"
    }
}
Write-Host 'next: read SETUP.md (in this folder) for the one-time Windows Hello setup.'
