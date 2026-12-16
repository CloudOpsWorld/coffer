# Releasing coffer (maintainers)

`.github/workflows/release.yml` builds, signs (when configured), packages
and publishes a release from a `v*` tag:

```
test (ci.yml) -> build (linux) -> sign (windows) -> package (linux) -> publish
```

- **build:** `make cross` from `vendor/` with the pinned Go. It builds
  every platform's `coffer`, `coffer-server` and, for windows/amd64 only,
  `coffer-desktop`.
- **sign:** `scripts/sign-windows.ps1` Authenticode-signs
  `coffer-windows-*.exe` and `coffer-desktop-windows-amd64.exe` when the
  signing secrets exist. It never signs `WebView2Loader.dll`: Microsoft
  signs it and the app pins its hash.
- **package:** `scripts/package.sh` makes the archives and `SHA256SUMS`
  from the signed binaries, and lists each archive's contents in the log.
- **publish:** after a maintainer approves, a Sigstore provenance
  attestation for every archive, then the GitHub release. A tag with a `-`
  (for example `v0.1.0-alpha.1`) becomes a pre-release. The release notes
  say whether the Windows programs are signed.

## One-time setup (repository settings)

1. **Environment `release`** (Settings, Environments): required reviewers
   (at least one maintainer). Deployment branches and tags: **selected**,
   tag pattern `v*` only. The publish job waits here for approval.
2. **Tag ruleset** (Settings, Rules, Rulesets, new tag ruleset): target
   `v*`. Restrict creations, updates and deletions to maintainers (bypass
   list: the maintainers or the admin role).
3. **Signing** (optional; without it every Windows build is unsigned):
   environment **`signing`**, with required reviewers and the tag pattern
   `v*` only, like `release`. Put the secrets in this environment, **never
   as repository secrets**: a repository secret would reach the dry run,
   which any branch can start. Give it one set of secrets:

   **Azure Artifact Signing** (formerly Trusted Signing; the key stays in
   Microsoft's HSMs):

   | Secret | Value |
   |---|---|
   | `ARTIFACT_SIGNING_ENDPOINT` | The account's region endpoint, e.g. `https://weu.codesigning.azure.net/` (it must match the account's region) |
   | `ARTIFACT_SIGNING_ACCOUNT` | The Artifact Signing account name |
   | `ARTIFACT_SIGNING_PROFILE` | The certificate profile name (Public Trust) |
   | `AZURE_TENANT_ID` | The Entra tenant |
   | `AZURE_CLIENT_ID` | An app registration (service principal) |
   | `AZURE_CLIENT_SECRET` | Its client secret |

   Give the app registration the **Artifact Signing Certificate Profile
   Signer** role on the certificate profile. At the time of writing,
   Microsoft offers Public Trust identity validation to organisations in
   the USA, Canada, the EU and the UK, and to individual developers in the
   USA and Canada only. Check eligibility first.

   **A PFX file** (only for a certificate you already hold whose key may
   be exported; since 2023, CAs issue new code-signing keys only on
   hardware tokens or in cloud HSMs):

   | Secret | Value |
   |---|---|
   | `WINDOWS_PFX_BASE64` | `[Convert]::ToBase64String([IO.File]::ReadAllBytes('cert.pfx'))` |
   | `WINDOWS_PFX_PASSWORD` | The PFX password |

   Setting both sets, or only part of one, fails the sign job. It never
   falls back to an unsigned release.

With signing configured, a release needs two approvals: one for the sign
job, one for publish.

## Dry run (before the first tag, and after release-pipeline changes)

Actions, **release**, **Run workflow** on the branch to check (`main`).
It runs the full CI, builds, runs the sign job **unsigned** (the dry run
never enters the `signing` environment), packages the archives as version
`dev-<commit>`, and uploads them as the `release` artifact. It publishes
nothing.

Check:

- The sign job ran with no environment and printed `signed=false`. This
  also shows that the conditional `environment:` expression is accepted
  for a non-tag run.
- The package job's log lists the archives' contents.
  `coffer_dev-<sha>_windows_amd64.zip` holds `coffer.exe`,
  `coffer-desktop.exe`, `WebView2Loader.dll`,
  `WebView2Loader-LICENSE.txt`, `WebView2Loader-NOTICE.txt`, `install.ps1`,
  `SETUP.md` and `KNOWN-LIMITATIONS.md`. The `windows_arm64` zip has no
  desktop app.
- Download the artifact on a Windows PC. Unpack the amd64 zip, run
  `powershell -ExecutionPolicy Bypass -File .\install.ps1`, start
  **coffer** from the Start menu, then run `.\install.ps1 -Uninstall`.

## Cutting a release

From an up-to-date `main` that passed CI:

```sh
git tag -a v0.1.0-alpha.1 -m "coffer v0.1.0-alpha.1"
git push origin v0.1.0-alpha.1
```

Approve the sign job, if signing is set up, and then the publish job in
the workflow run. Then check the release page: it should have the
archives, `SHA256SUMS`, the pre-release mark and the signing notice. Also
check that `gh attestation verify <archive> --repo CloudOpsWorld/coffer`
succeeds ([verifying a release](verifying-a-release.md)).

A failed run publishes nothing. Fix the problem on `main`, delete the tag
(`git push origin :refs/tags/v0.1.0-alpha.1`) and tag again, or tag the
next version (`-alpha.2`).
