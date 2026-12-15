# coffer on macOS: setup (preliminary)

**Status: the macOS hardware backend has not been compiled or run yet.**
It was written on a machine without the macOS SDK. Until
`scripts/mac-test.sh` has passed on a Mac, treat everything on this page as
the design, not as verified behaviour
([known limitations §16](../security/known-limitations.md#16-macos-keychain-counter-macos-code-untested),
[verification status](../security/verification-status.md)).

When it works, coffer on macOS uses:

- the **Secure Enclave** for the vault's device key (Touch ID or the device
  passcode to use it), **signed builds only** (below);
- **LocalAuthentication** (Touch ID or password dialog) for confirmations;
- a **Keychain** item as the rollback counter (`keychain (software)`: not
  hardware-monotonic);
- sleep and screen-lock notifications, which lock the vault.

The frameworks involved are listed in
[runtime OS components](../security/runtime-os-components.md#macos).

## Install

1. Download `coffer_<version>_darwin_arm64.tar.gz` (Apple silicon) or
   `darwin_amd64` (Intel) and `SHA256SUMS`, and check the archive
   ([checking a download](verifying-a-release.md)).
2. Unpack it and clear the download quarantine flag. The binary is not
   signed or notarized (no Apple Developer ID yet), so otherwise
   Gatekeeper refuses to start it ("cannot be opened because the developer
   cannot be verified"):

   ```sh
   tar -xzf coffer_<version>_darwin_arm64.tar.gz
   xattr -dr com.apple.quarantine coffer_<version>_darwin_arm64
   ./coffer_<version>_darwin_arm64/install.sh
   ```

   `install.sh` puts `coffer` in `~/.local/bin` (`--prefix DIR` for
   another folder). There is no macOS desktop app yet.

## Unsigned builds are passphrase-only

A persistent Secure Enclave key needs a signed application with the
`keychain-access-groups` entitlement. That comes with the signed `.app` in
Plan 3. Until then every build is unsigned ("ephemeral-dev" mode): macOS
refuses the persistent key (`errSecMissingEntitlement`), and coffer falls
back to the passphrase-only device slot. `coffer status` shows the
fallback, and the `init` audit entry records it
([known limitations §17](../security/known-limitations.md#17-unsigned-macos-builds-are-passphrase-only)).
Confirmations still use LocalAuthentication and the counter the Keychain.
Once a signed build is installed, `coffer device upgrade` moves the vault
to the Secure Enclave.

A build with `CGO_ENABLED=0` contains no macOS backend at all:
passphrase-only, soft counter, terminal prompt.

## Testing on a Mac: `scripts/mac-test.sh`

Needs the Xcode Command Line Tools (`xcode-select --install`) and Go 1.25
or newer. It uses no network (`GOPROXY=off`, vendored modules) and no
`sudo`.

```sh
sh scripts/mac-test.sh                      # everything, including the prompting step
SKIP_REALHW=1 sh scripts/mac-test.sh        # without Touch ID / password dialogs
COFFER_MANUAL_LOCK=1 sh scripts/mac-test.sh # also check screen-lock events by hand
```

It checks formatting, the `CGO_ENABLED=0` build (and that the macOS
backend is excluded from it), `go vet` and `go build` with cgo, the macOS
backend's unit tests (no prompts), the whole test suite, and then the
real-hardware tests, which raise Touch ID or password dialogs: answer each
one as the `PROMPT n/m` line printed just before it says. With
`COFFER_MANUAL_LOCK=1`, lock the screen (Ctrl-Cmd-Q) within 60 seconds when
it prints `LOCK THE SCREEN NOW`, then unlock.

At the end it prints a summary to paste back to the maintainers: macOS
version, architecture, Go version, the backend's mode (`ephemeral-dev` or
`signed`), whether the Secure Enclave is available and whether a
persistent key was accepted, and PASS/FAIL per step with failure excerpts.
The real-hardware tests delete the keys and the test Keychain item they
create.
