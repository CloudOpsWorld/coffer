# Checking a coffer download before you run it

Every release on GitHub carries a `SHA256SUMS` file and a signed build
provenance attestation (Sigstore) for every archive in it. Check the
archive **before** you unpack it. Both checks cover the archive as a whole,
so they also cover the programs inside it.

## 1. The checksum

Download the archive for your platform and `SHA256SUMS` into one folder.

**Windows (PowerShell):**

```powershell
(Get-FileHash .\coffer_v0.1.0-alpha.1_windows_amd64.zip -Algorithm SHA256).Hash.ToLower()
Select-String -Path .\SHA256SUMS -Pattern 'windows_amd64.zip'
```

The two hashes must be the same.

**Linux:**

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

**macOS:**

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
```

The command must print `OK` for the archive you downloaded.

A checksum only shows that the file matches `SHA256SUMS` from the same
page. The attestation shows where both came from.

## 2. The build provenance (optional, recommended)

With the GitHub CLI (`gh`, signed in to any GitHub account):

```sh
gh attestation verify coffer_v0.1.0-alpha.1_windows_amd64.zip --repo CloudOpsWorld/coffer
```

It succeeds only if the archive was built by this repository's release
workflow (`.github/workflows/release.yml`) from a tagged commit, and it
names the workflow run and the commit. Use the archive's own file name.

## 3. Unsigned programs: what the OS says

The first alpha may be published **without code signatures**. Its release
notes say whether the Windows programs are signed
([known limitations §64](../security/known-limitations.md#64-alpha-builds-may-be-unsigned)).

- **Windows:** SmartScreen shows "Windows protected your PC" when you start
  an unsigned `coffer.exe` or `coffer-desktop.exe` straight from the
  unpacked download. Check the archive as above first. Then choose **More
  info**, then **Run anyway**. Do this only for an archive whose checksum
  and attestation both matched. `install.ps1` removes the download mark
  from the files it installs, so the installed programs show no such
  warning. **Smart App Control**, when it is On (Windows 11), blocks
  unsigned programs outright: an unsigned coffer does not run there.
  A signed build shows the publisher's name in its file properties
  (**Properties**, then **Digital Signatures**). It can still show
  SmartScreen for a while after a new certificate is first used.
  `WebView2Loader.dll` is always signed by Microsoft.
- **macOS:** the binaries are not signed or notarized (no Apple Developer
  ID yet), so Gatekeeper blocks them ("cannot be opened because the
  developer cannot be verified"). After checking the archive, clear the
  download quarantine flag on the unpacked folder:
  `xattr -dr com.apple.quarantine coffer_v0.1.0-alpha.1_darwin_arm64`.
  See [macOS setup](macos.md) for what unsigned builds cannot do.
- **Linux:** no OS warning. Run the checks above.

## Installing

Each archive holds an installer and that platform's setup guide
(`SETUP.md`). See [Windows](windows.md#0-install), [macOS](macos.md) and
[Linux](linux.md).
