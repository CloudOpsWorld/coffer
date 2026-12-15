# coffer: verification status (Plan 2)

For auditors. This page says which tests have **actually run**, against
what, and with what result. A path whose tests have only been written is
marked as such. It is updated when a pending run is done; the limits that
apply even when everything passes are in
[known limitations](known-limitations.md).

Last updated: 2026-12-14 (team sharing, core slice).

## What the columns mean

- **Unit (fake)**: `go test ./...` on Windows, against in-process fakes (a
  fake TPM, a fake D-Bus peer, a fake NCrypt table, in-memory stores). It
  runs on every change and needs no hardware.
- **Linux (WSL)**: the same code cross-compiled for Linux and run in WSL
  (Ubuntu), including tests against the real D-Bus daemon and logind of
  WSL. WSL has no TPM, no fingerprint reader and no desktop.
- **swtpm**: tests against the swtpm software TPM (build tag `swtpm`;
  `make swtpm-test` / `.\make.ps1 swtpm-test`).
- **Real hardware**: tests on a real chip or OS prompt (build tag `realhw`
  plus `COFFER_REAL_HW=1`), run only with the user present. Never with
  wrong authorizations (no dictionary-attack tests on a real TPM).

## Status

| Component / path | Unit (fake) | Linux (WSL) | swtpm | Real hardware / real session |
|---|---|---|---|---|
| TPM 2.0 client (`internal/tpm2`): marshalling, sessions, seal/unseal, NV | PASS | PASS (unit tests) | **PENDING** (swtpm not installed; tests compile and skip) | Windows PC, Intel TPM via TBS: `TestRealGetCapability`, `TestRealSaltedSessionUnseal`, `TestRealPolicyAuthValueSession` **PASS**, TPM lockout counter 0 before and after |
| Linux TPM device key (`tpm2-linux`, sealed object) | PASS (fake TPM) | PASS (unit tests) | **PENDING** | Same Windows PC, Intel TPM via TBS: `TestRealDeviceEnrollSecret` **PASS** (correct auth only, noDA object, lockout counter 0). **Not run on a Linux machine's TPM** |
| Linux TPM NV counter (per-user index, owner tag) | PASS (fake multi-index TPM) | PASS (unit tests) | **PENDING** | **NOT RUN** (Windows TBS blocks NV define; no Linux TPM run) |
| TPM dictionary-attack lockout handling, presence PIN | PASS (fake; incl. MAX_AUTH_FAIL 0 = permanent, lockout interval 0 = DA disabled, `TestLockoutStatusRules`, `TestPINLockoutMaxTriesZero`) | PASS (unit tests) | **PENDING** | never on real hardware (by rule) |
| End to end on a TPM (`e2e/e2e_swtpm_test.go`: init … restore, rollback refusal, lockout) | — | compiles and skips | **PENDING** | — |
| D-Bus client (`internal/dbus`) | PASS | PASS, incl. real dbus-daemon (name listing, properties, signals) | — | — |
| logind session and lock/sleep events | PASS (fake bus: Lock, LockedHint, Active, session removal/new/switch, fail-closed re-resolution) | PASS against WSL's logind (own session resolved, lock-event subscription; `SetLockedHint(true)` on the own session gives a screen-lock event, `TestRealLockedHint`) | — | **NOT RUN** on a desktop session (a real desktop locker never exercised) |
| fprintd presence | PASS (fake bus: match, no-match, spoofed signals, timeouts) | only "fprintd not installed → unavailable" | — | **NOT RUN** (no fingerprint reader) |
| pinentry | PASS (fake pinentry program) | PASS (fake pinentry) | — | **NOT RUN** (`TestRealPinentry` needs a desktop session) |
| Linux selection, auto-start rules | PASS | PASS (no TPM, no fprintd: no detached agent, exit 5 with guidance) | — | — |
| Windows Hello device key and presence (`windows-hello`) | PASS (fake NCrypt) | — | — | **PASS** on the reference PC (2026-12-13, `.\make.ps1 realhw-test` with the user present): `TestRealHelloEnrollSecretDelete` (key creation, two decryptions giving the identical 32-byte secret, ~5 s each), `TestRealHelloRequestKey`, `TestRealHelloPresence` (approve, cancel → denied, approve again: no gesture caching). Signing failed with `TPM_20_E_ATTRIBUTES` (0x80280082) and OAEP decryption with `NTE_INVALID_PARAMETER` (0x80090027), so the backend decrypts RSAES-PKCS1-v1_5 (ruling R17 amended). Every prompt came to the front except the last presence prompt (owner window foreground false: no foreground grant in the test process; it was still answered) |
| Windows DPAPI counter | PASS (real DPAPI; no prompt, so it runs in `go test`) | — | — | covered by the unit run (real DPAPI) |
| Counter store ids, `restore --force` over an unreadable store (C1) | PASS (`internal/hw/storectr`; `internal/vault` `TestUnreadableCounterStoreRestore`; real DPAPI: `internal/hw/platform` `TestUnreadableDPAPICounterRestore`: junk `counter2.dpapi` → open refused with restore advice → `restore --force` → file moved aside → the old copy refused) | PASS (storectr, vault) | — | Keychain variant **NOT COMPILED** (macOS) |
| Interrupted counter move, restore ordering (I2) | PASS (`internal/vault` `TestCancelledEnrollSetsUpNoCounter`, `TestInterruptedRebaseStaysOpenable` (failure at set-up, write and increment), `TestMoveRecordRefusedAfterCompletedMove`; `internal/agent` `TestDeviceUpgradeCounterFailureRetry`) | PASS | — | — |
| Lost lock-event stream fails closed (I1), lock event during unlock (M2) | PASS (`internal/agent` `TestRelockOnEvent`, `TestEventsLostWhileLocked`, `TestLockEventDuringUnlock`; `internal/hw/linuxhw` `TestLockEventsResubscribeFailureCloses`) | PASS | — | **NOT RUN** on a desktop session |
| Lockout and unusable-device errors (I3) | PASS (fakes: `internal/agent` `TestUnlockLockoutAndDeviceUnavailable`, `TestUseLockoutAndPasswdErrorsAudited`; `internal/cli` `TestReportLockoutAndDeviceUnavailable` (exit code 6); `internal/hw/winhw` `TestCancelIsDenied` (Hello presence lockout); `internal/hw/tpmhw` lockout text) | PASS | **PENDING** (TPM lockout) | never on real hardware (by rule) |
| Agent shutdown from a client that leaves (I4) | PASS, `TestShutdownStopsEvenIfClientGone` with `-count=100`; `internal/ipc` `TestClientGoneBeforeAcceptIsDropped` | PASS | — | — |
| Windows lock/sleep events | PASS (synthetic messages to a real hidden window) | — | — | **Screen lock PASS** on the reference PC (2026-12-13): a detached agent auto-started by `coffer unlock` (Windows Hello vault, throwaway `COFFER_HOME`) reported `state: locked` within seconds of Win+L; the watcher alone also received `screen-lock`. Sleep (PBT_APMSUSPEND) **PENDING** |
| Detached agent raising Windows Hello | — | — | — | **PENDING** (manual check) |
| macOS backend (Secure Enclave, LocalAuthentication, Keychain, events) | **NOT COMPILED** (no macOS SDK here; pure-Go parts type-checked with stubs) | — | — | **PENDING** (`scripts/mac-test.sh` on a Mac, [macOS setup](../setup/macos.md)) |
| Core (vault, audit, backup, transfer, agent, CLI), soft backends | PASS | PASS | — | e2e suite PASS on Windows and in WSL (testhooks build, soft and fake hardware) |
| Vault items v2 (typed items, item locks, per-item history, TOTP; [limitations §33-§40](known-limitations.md)) | PASS (`go test ./...`, `go vet ./...`, linux and darwin cross-builds) | not re-run for this project | — | The race detector and the Linux-only tests (including the symlink and FIFO side-log tests, `internal/audit` `sideopen_unix_test.go`): PASS in WSL Ubuntu, `go test -race ./...` (2026-12-14; Race detector row). **NOT RUN**: the macOS code (not compiled) |
| Team sharing core slice (`internal/team/...`, `coffer team`, `coffer-server`; [limitations §42-§53](known-limitations.md#44-team-sharing-what-the-design-cannot-prevent-spec-13)) | PASS (`go test -count=1 ./...` and `-tags e2e,testhooks ./...`, `go vet ./...`, linux and darwin `CGO_ENABLED=0` builds; 2026-12-14) | PASS: `go test -race -count=1 ./...` in WSL Ubuntu (go1.25.4, cgo) | — | No hardware involved. Not run against a remote host: every process on one machine over loopback |
| Team sharing end to end (`e2e/team_test.go`): real `coffer` agents (three vaults), a real `coffer-server` and witness on loopback: founding by two founders, a member invited and admitted by both, a scope, a `sensitive` item, request, approve (window shortened to the approver's), use, edit (the old-version grant refused), revoke (cached and one-use), a witness outage (no head published; clients say "waiting for witnesses"), the member's removal (refused at TLS); `TestTeamSilenceE2E` (0 bytes, closed within 4 s) | PASS on Windows (2026-12-14) | PASS in WSL Ubuntu with `-race`, the agents and the server also built with `-race` (2026-12-14) | — | — |
| Desktop app engine and page (`internal/desktop/webview2`, `ui`; tag `webview2`): lockdown read back, navigation, new-window, download and permission refusal, 403 for any other origin, `Recreate` ending the renderer, the content lint and the page tests (safe DOM, injection, list, search, keys, lock, vault, detail, edit, history, audit, status, quick access) | PASS (lint, bridge, resources) | — | — | PASS on Windows 11 with the Evergreen runtime (2026-12-15), `go test -tags webview2 ./internal/desktop/...` |
| Desktop app host (`internal/desktop/winhost`; tag `webview2`): single instance, hotkey taken and free, capture affinity read back, clipboard cleared on quit and on lock, a lock while a value is revealed (renderer gone, page at `#lock`, copy cleared), fail-closed event resync, quick access | — | — | — | PASS on Windows 11 (2026-12-15) |
| Desktop fluency (spec §9) | — | — | — | Measured in tests on the development PC (Windows 11, 2026-12-15). Search at 5,000 items: p95 3.5 ms, max 6.1 ms over 200 keystrokes, against a 16 ms budget (`TestSearchFluency`). Quick access from hotkey to paint: worst 27 ms of 3, against 150 ms (`TestQuickShowsFast`). Window launch ≤ 1 s and the hotkey on the reference laptop by hand: **PENDING** |
| Desktop capture exclusion | — | — | — | GDI capture shows what is behind the window (spike W3). Windows Graphics Capture (Snipping Tool, Xbox Game Bar, a Teams share): **PENDING** (manual check) |
| Desktop app with a real agent and Windows Hello (unlock, copy, reveal, a prompt in front of the app: spike W5), the file dialogs | — | — | — | **PENDING** (manual check) |
| Desktop app on macOS and Linux | — | — | — | Not built yet (parts 5–6); `coffer-desktop` exits with a message there |
| Race detector | — | PASS in WSL Ubuntu: `go test -race -count=1 ./...` (every package) and the e2e suite with race-built binaries (2026-12-14) | — | Windows and macOS: **NOT RUN** (no cgo toolchain on the Windows host; no Mac) |

## Pending runs, in order

1. Install swtpm in WSL (`wsl -d Ubuntu -- sudo apt-get install -y swtpm
   swtpm-tools tpm2-tools`), then `.\make.ps1 swtpm-test`: the TPM client,
   device key, NV counter, PIN and lockout tests, and the TPM end-to-end
   test.
2. With the user at the PC: `.\make.ps1 realhw-test` (Windows Hello), then
   the manual checks in [Windows setup](../setup/windows.md#checking-a-machine-by-hand).
3. On a Mac: `scripts/mac-test.sh`. The AppKit watcher test
   (`TestWatchStartClose`) now runs only in its realhw step (it must not
   run off the main thread in a plain `go test`).
4. On a Linux desktop with a TPM (and ideally a fingerprint reader): the
   steps in [Linux setup](../setup/linux.md), and
   `COFFER_REAL_HW=1 go test -tags realhw -run TestRealPinentry ./internal/hw/linuxhw/`.
