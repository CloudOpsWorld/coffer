<#
.SYNOPSIS
  Authenticode-sign coffer's Windows release binaries in dist\ (release.yml).
.DESCRIPTION
  Signs dist\coffer-windows-*.exe and dist\coffer-desktop-windows-*.exe
  with a timestamp (RFC 3161, SHA-256), then checks every signature.
  Microsoft's WebView2Loader.dll is never signed: it carries Microsoft's
  signature and the app pins its hash (plan 2026-12-16-alpha-release, A4).

  The back end is chosen by which secrets the environment holds:

  Azure Artifact Signing (formerly Trusted Signing), all six of:
    ARTIFACT_SIGNING_ENDPOINT   e.g. https://weu.codesigning.azure.net/
    ARTIFACT_SIGNING_ACCOUNT    the Artifact Signing account name
    ARTIFACT_SIGNING_PROFILE    the certificate profile name
    AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET
                                an app registration with the "Artifact
                                Signing Certificate Profile Signer" role
  A PFX certificate, both of:
    WINDOWS_PFX_BASE64          the .pfx file, base64
    WINDOWS_PFX_PASSWORD        its password
  None of them: nothing is signed, and the output says signed=false.
  Some but not all of one set: an error (a half-configured signer must not
  silently give an unsigned release).

  Writes signed=true|false and signer=<subject> to -OutputFile
  ($env:GITHUB_OUTPUT in Actions).
.PARAMETER NoTimestamp
  Tests only (a throwaway certificate, no network): sign without a
  timestamp and check only that the signature is ours. Never in a release.
#>
param(
    [string]$Dir = 'dist',
    [string]$OutputFile = $env:GITHUB_OUTPUT,
    [switch]$NoTimestamp
)
$ErrorActionPreference = 'Stop'

# The Artifact Signing client (signtool dlib) from nuget.org: pinned, and
# its dlib must carry a valid Microsoft signature before signtool loads it.
$ArtifactClientVersion = '1.0.151'
$ArtifactTimestamp = 'http://timestamp.acs.microsoft.com'
$PfxTimestamp = 'http://timestamp.digicert.com'

function Write-Out([string]$Name, [string]$Value) {
    Write-Host "$Name=$Value"
    # UTF-8 without a BOM (Windows PowerShell's -Encoding utf8 writes one,
    # which would hide the first key from the runner).
    if ($OutputFile) { [IO.File]::AppendAllText($OutputFile, "$Name=$Value`n", (New-Object Text.UTF8Encoding $false)) }
}

function Test-Set([string[]]$Names) {
    $set = @($Names | Where-Object { [Environment]::GetEnvironmentVariable($_) })
    if ($set.Count -eq 0) { return $false }
    if ($set.Count -ne $Names.Count) {
        $missing = @($Names | Where-Object { -not [Environment]::GetEnvironmentVariable($_) }) -join ', '
        throw "signing is half configured: $missing missing (set all of $($Names -join ', '), or none)"
    }
    return $true
}

$artifact = Test-Set @('ARTIFACT_SIGNING_ENDPOINT', 'ARTIFACT_SIGNING_ACCOUNT', 'ARTIFACT_SIGNING_PROFILE',
    'AZURE_TENANT_ID', 'AZURE_CLIENT_ID', 'AZURE_CLIENT_SECRET')
$pfx = Test-Set @('WINDOWS_PFX_BASE64', 'WINDOWS_PFX_PASSWORD')
if ($artifact -and $pfx) { throw 'both Artifact Signing and PFX secrets are set: keep one' }

$files = @(Get-ChildItem -LiteralPath $Dir -File | Where-Object { $_.Name -like 'coffer-windows-*.exe' -or $_.Name -like 'coffer-desktop-windows-*.exe' } |
        Sort-Object Name | ForEach-Object { $_.FullName })
if (@($files | Where-Object { $_ -match 'WebView2Loader' }).Count) { throw 'WebView2Loader.dll is never signed' }
if ($files.Count -eq 0) { throw "no Windows binaries in $Dir (run make cross first)" }

if (-not $artifact -and -not $pfx) {
    Write-Host 'no signing secrets: the Windows binaries stay UNSIGNED'
    Write-Out 'signed' 'false'
    Write-Out 'signer' ''
    return
}

function Find-SignTool {
    if ($env:SIGNTOOL) { return $env:SIGNTOOL }
    $root = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    $t = Get-ChildItem -Path (Join-Path $root '10.*\x64\signtool.exe') -ErrorAction SilentlyContinue |
        Sort-Object { [version]($_.Directory.Parent.Name) } -Descending | Select-Object -First 1
    if (-not $t) { throw "signtool.exe not found under $root (Windows SDK)" }
    return $t.FullName
}

function Invoke-SignTool([string[]]$ArgList) {
    Write-Host "signtool $($ArgList -join ' ')"
    & $script:signtool @ArgList
    # 0 success, 1 failure, 2 warnings: release automation treats warnings as failures.
    if ($LASTEXITCODE -ne 0) { throw "signtool $($ArgList[0]) failed (exit $LASTEXITCODE)" }
}

$signtool = Find-SignTool
$work = Join-Path ([IO.Path]::GetTempPath()) ('coffer-sign-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
$thumb = $null
try {
    if ($artifact) {
        $pkg = Join-Path $work 'client.zip'
        $url = "https://api.nuget.org/v3-flatcontainer/microsoft.artifactsigning.client/$ArtifactClientVersion/microsoft.artifactsigning.client.$ArtifactClientVersion.nupkg"
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $pkg
        Expand-Archive -LiteralPath $pkg -DestinationPath (Join-Path $work 'client')
        $dlib = Get-ChildItem -Recurse -LiteralPath (Join-Path $work 'client') -Filter 'Azure.CodeSigning.Dlib.dll' |
            Where-Object { $_.Directory.Name -eq 'x64' } | Select-Object -First 1
        if (-not $dlib) { throw "no x64 Azure.CodeSigning.Dlib.dll in Microsoft.ArtifactSigning.Client $ArtifactClientVersion" }
        $sig = Get-AuthenticodeSignature -LiteralPath $dlib.FullName
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
            throw "the Artifact Signing dlib is not validly signed by Microsoft: $($sig.Status) $($sig.SignerCertificate.Subject)"
        }
        $meta = Join-Path $work 'metadata.json'
        # EnvironmentCredential (AZURE_* above) only: no other credential source is tried.
        @{
            Endpoint               = $env:ARTIFACT_SIGNING_ENDPOINT
            CodeSigningAccountName = $env:ARTIFACT_SIGNING_ACCOUNT
            CertificateProfileName = $env:ARTIFACT_SIGNING_PROFILE
            ExcludeCredentials     = @('ManagedIdentityCredential', 'WorkloadIdentityCredential', 'SharedTokenCacheCredential',
                'VisualStudioCredential', 'VisualStudioCodeCredential', 'AzureCliCredential', 'AzurePowerShellCredential',
                'AzureDeveloperCliCredential', 'InteractiveBrowserCredential')
        } | ConvertTo-Json | Set-Content -LiteralPath $meta -Encoding ascii
        Invoke-SignTool (@('sign', '/v', '/fd', 'SHA256', '/tr', $ArtifactTimestamp, '/td', 'SHA256',
                '/dlib', $dlib.FullName, '/dmdf', $meta) + $files)
    } else {
        # Import the PFX into the user store (the password never goes on a
        # command line), sign by thumbprint, and remove it afterwards.
        $pfxFile = Join-Path $work 'sign.pfx'
        [IO.File]::WriteAllBytes($pfxFile, [Convert]::FromBase64String($env:WINDOWS_PFX_BASE64))
        $pw = ConvertTo-SecureString -String $env:WINDOWS_PFX_PASSWORD -AsPlainText -Force
        $cert = Import-PfxCertificate -FilePath $pfxFile -CertStoreLocation Cert:\CurrentUser\My -Password $pw |
            Where-Object { $_.HasPrivateKey } | Select-Object -First 1
        Remove-Item -LiteralPath $pfxFile -Force
        if (-not $cert) { throw 'the PFX holds no certificate with a private key' }
        $thumb = $cert.Thumbprint
        $ts = if ($NoTimestamp) { @() } else { @('/tr', $PfxTimestamp, '/td', 'SHA256') }
        Invoke-SignTool (@('sign', '/v', '/fd', 'SHA256', '/s', 'My', '/sha1', $thumb) + $ts + $files)
    }

    # Check every signature: one signer for all, timestamped, and (in a
    # release) trusted by Windows' default Authenticode policy.
    $signer = $null
    foreach ($f in $files) {
        $s = Get-AuthenticodeSignature -LiteralPath $f
        if (-not $s.SignerCertificate) { throw "$f is not signed" }
        if ($null -eq $signer) { $signer = $s.SignerCertificate.Subject }
        elseif ($s.SignerCertificate.Subject -ne $signer) { throw "$f has another signer: $($s.SignerCertificate.Subject)" }
        if ($NoTimestamp) {
            if ($thumb -and $s.SignerCertificate.Thumbprint -ne $thumb) { throw "$f is not signed by the test certificate" }
        } else {
            if (-not $s.TimeStamperCertificate) { throw "$f has no timestamp" }
            Invoke-SignTool @('verify', '/pa', '/v', $f)
        }
        Write-Host "signed: $(Split-Path -Leaf $f) by $signer"
    }
    Write-Out 'signed' 'true'
    Write-Out 'signer' $signer
} finally {
    if ($thumb) { Remove-Item -LiteralPath "Cert:\CurrentUser\My\$thumb" -ErrorAction SilentlyContinue }
    Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
}
