# First alpha: what ships, how it is packaged and installed

Target: **`v0.1.0-alpha.1`**, a GitHub pre-release (any tag with a `-`
suffix is published as a pre-release by `release.yml`).

## What the alpha contains

| Platform | What ships |
|---|---|
| Windows x64 | the CLI and agent (`coffer.exe`), the desktop app (`coffer-desktop.exe` + Microsoft's `WebView2Loader.dll`) |
| Windows arm64 | the CLI and agent only (only the x64 loader DLL is vendored) |
| macOS (arm64, amd64) | the CLI and agent only, unsigned (no Developer ID yet) |
| Linux (amd64, arm64) | the CLI and agent; `coffer-server` for team hosting |

Not in the alpha: one-use unlock (desktop part 2, follows), team screens
(part 3, waits on team ops), the macOS and Linux desktop hosts (parts 5–6:
WKWebView and WebKitGTK from Go with no cgo and no third-party library is
unproven; a spike decides it first).

## How it is built and published (already in place)

- `ci.yml`: vet, unit, race, e2e and TPM tests on Linux, Windows and macOS,
  plus the desktop engine tests on Windows.
- `release.yml`, on a `v*` tag: the full CI, `make cross` from `vendor/`
  with the pinned toolchain, `scripts/package.sh` into reproducible
  archives, `SHA256SUMS`, then (after a maintainer approves in the
  `release` environment) a Sigstore build-provenance attestation and the
  GitHub release.
- No release has run yet: no tag was ever pushed.

## What the release stream must add for the alpha

1. Build `coffer-desktop.exe` in `make cross` (windows/amd64 only) and ship
   it with `WebView2Loader.dll` in the Windows x64 archive.
2. `install.ps1`: install the desktop app next to the CLI (per user,
   `%LOCALAPPDATA%\Programs\coffer`), a Start-menu shortcut, an optional
   sign-in start entry, and a clean uninstall; check for the WebView2
   runtime and say how to get it when it is missing.
3. A Windows installer (MSI, built in CI with no third-party tool the
   constraints forbid; or, if none fits, the zip plus `install.ps1` for the
   alpha, recorded as a ruling).
4. Authenticode signing of the `.exe` files and the installer in
   `release.yml`, **only when signing secrets are configured**; without
   them the build is unsigned and the release notes say so.
5. A `workflow_dispatch` dry run that produces the archives as an artifact,
   checked before the first tag.
6. Install and verify docs: `docs/setup/*.md` (checksums, `gh attestation
   verify`, SmartScreen and Gatekeeper warnings for unsigned builds).

## How a person installs the alpha

- **Windows:** download `coffer_v0.1.0-alpha.1_windows_amd64.zip` (or the
  installer), check it against `SHA256SUMS` (and optionally `gh attestation
  verify`), unzip, run `install.ps1`. It installs per user (no admin), puts
  `coffer` on PATH and adds coffer to the Start menu. An unsigned build shows a
  SmartScreen warning ("More info", "Run anyway").
- **macOS:** download the `darwin` tarball, verify, run `install.sh`; an
  unsigned binary needs the quarantine flag cleared, as the setup guide
  says.
- **Linux:** download the tarball, verify, run `install.sh`.

## Decisions only the owner can make

- Push access for the agents' GitHub account (today it can only read).
- Code signing for Windows: a certificate (for example Azure Trusted
  Signing) stored as repository secrets, or an unsigned alpha.
- The `release` environment with required reviewers (needed by
  `release.yml`'s publish job).
- Cutting the tag itself.
