# coffer: runtime OS components

For auditors. coffer's only third-party code is the Go standard library and
the vendored `golang.org/x/crypto`, `golang.org/x/sys` and `golang.org/x/term`
(the SBOM). At run time it also uses programs, services and libraries that
**the operating system supplies**. They are part of the OS baseline that is
assessed anyway: coffer never bundles, installs or updates them, and it
links none of them into its binary except the macOS system frameworks
(cgo). The one exception is the desktop app (`coffer-desktop`, Windows):
it ships Microsoft's signed `WebView2Loader.dll` next to its executable,
listed under [Windows](#windows). This page lists each one, what coffer uses it for, how it is
reached, and what happens if it is missing.

Every channel in the per-OS tables below is local: a Unix socket, a pipe
to a child process, a device node, or a call into a system library. The
only network code is team sharing's, described in
[Network (team sharing)](#network-team-sharing); it uses no OS network
component beyond the kernel's TCP sockets, through the Go standard
library.

Related: [known limitations](known-limitations.md),
[verification status](verification-status.md) (which of these paths have
been tested on real systems), and the setup pages for
[Linux](../setup/linux.md), [Windows](../setup/windows.md) and
[macOS](../setup/macos.md).

## Network (team sharing)

Ruling R16 ("no network code") was amended by the team-sharing project
(spec §15, ruling R6). The guard `nonet_test.go` enforces the amended rule
on every `go test ./...` run:

- **Where network code may exist.** Only in `internal/team/transport`,
  `internal/team/server` and `cmd/coffer-server` (TLS, TCP dial and
  listen), `internal/team/client` (TLS and TCP dial only, no listen) and
  `internal/team/witness` (TCP dial through the transport package only).
  Everywhere else a source scan (`nonet_test.go`, every non-test `.go`
  file, all build tags) finds no `crypto/tls` import, no `net.Dial*` /
  `net.Listen*` / `net.Dialer` / `net.ListenConfig` / `net.File*` (wrapping
  an existing socket descriptor is banned too) outside the local IPC
  packages (`internal/ipc`, `internal/dbus`: Unix sockets only), no raw
  socket system calls, and no name resolution anywhere (`net.Lookup*`,
  `net.Resolver`). One test-only exception: the `internal/tpm2` files built
  only with the `swtpm` tag (the software-TPM simulator harness, never in a
  release build) may dial the simulator's Unix socket.
- **What the personal binary links.** An import-graph check (for Windows,
  Linux and macOS, with and without test hooks) allows exactly one edge
  from the personal binary into network code: `internal/agent` importing
  `internal/team/client`, which may reach `crypto/tls` and
  `internal/team/transport` but not the server. So `coffer` dials only
  through the team client, and only from the agent; the personal vault,
  the agent socket, SSH and git paths open no connections.
- **No HTTP anywhere.** `net/http`, `net/smtp` and `net/rpc` are refused
  in every package, the team ones included.

What the network code uses:

| Component | Used for | How coffer reaches it | Notes |
|---|---|---|---|
| TCP sockets (kernel) | The team client and the witness dial the team server; `coffer-server serve` listens on one port | Go standard library `net` (TCP only). Addresses are literal `IP:port` (ruling R22): host names are refused and no DNS query is ever made | The server's port is set at `coffer-server init` (`--listen`; a wildcard address also needs `--public`). Before TLS the client sends a 96-byte knock; a wrong or missing knock gets no byte back and the connection is closed within 4 s (measured 3.0 s; spec §10.2; tested end to end, `TestTeamSilenceE2E`) |
| TLS 1.3, Go standard library `crypto/tls` | Every team connection | `MinVersion` = `MaxVersion` = TLS 1.3; `CurvePreferences` = `X25519MLKEM768` only (post-quantum hybrid key exchange); ALPN `coffer/1`; session tickets disabled (a resumed session would skip the peer check); both sides present a self-issued Ed25519 certificate | **No certificate authority and no system roots.** The client sets `InsecureSkipVerify` to turn off CA-chain and host-name checks only, and checks the server's key itself in `VerifyConnection` on every handshake: it must be the node key pinned for the team. The server requires a client certificate and checks its key against the verified team state: before the genesis anyone who passed the knock is admitted, for the bootstrap token and the genesis entry only; after it, members and witnesses; removed members are always refused; any other key only into a restricted session that may send one join request, while an invite is open. After the handshake both sides exchange a value bound to the knock and the TLS session (RFC 5705 exporter). The settings are checked by the transport package before any listener or dial uses them |

Signatures in certificates are Ed25519 (classical); the key exchange is
hybrid post-quantum ([known limitations §53](known-limitations.md#53-smaller-team-sharing-limits)).
The server's node and storage keys are files, not TPM-sealed
([§42](known-limitations.md#42-team-server-keys-are-files-not-tpm-sealed)).

## Linux

The Linux binary is static (`CGO_ENABLED=0`) and loads no shared library.

| Component | Used for | How coffer reaches it | If missing or unusable |
|---|---|---|---|
| Kernel TPM resource manager, `/dev/tpmrm0` | Device key (TPM sealed object, backend `tpm2-linux`); per-user NV rollback counter; presence-PIN object | Raw TPM 2.0 commands written to the device node, by coffer's own TPM client (`internal/tpm2`; parameter encryption with a salted session). Needs group `tss` or a udev rule ([Linux setup](../setup/linux.md)) | Passphrase-only device slot and soft counter, each shown as a `fallback:` line in `coffer status`; a permission error adds a hint to join group `tss`. Any TPM that answers, virtual ones included, is reported as `hardware` ([§23](known-limitations.md#23-linux-hardware-means-any-tpm-including-a-virtual-one)) |
| D-Bus system bus daemon, `/run/dbus/system_bus_socket` | Transport to fprintd and logind | coffer's own D-Bus client (`internal/dbus`), SASL EXTERNAL over that fixed Unix socket. `DBUS_SYSTEM_BUS_ADDRESS` is ignored, so the environment cannot redirect it | No fingerprint presence and no lock events |
| systemd-logind (`org.freedesktop.login1`) | Which session coffer runs in (fingerprint prompts only for an active, local x11/wayland/tty session); `Session.Lock`, the session's `LockedHint` (true) and `Active` (false) properties (`PropertiesChanged`), `Manager.SessionNew` / `SessionRemoved` (the session is resolved again; a logout or a move off the watched session re-locks) and `Manager.PrepareForSleep(true)`, which re-lock the vault | D-Bus method calls and signal subscriptions; signals are accepted only from logind's unique bus name. No sleep delay inhibitor is taken (no fd passing) | No fingerprint presence (the session cannot be checked); no re-lock on screen lock or sleep (the idle timeout still applies); see [known limitations §20](known-limitations.md#20-gaps-in-re-lock-on-screen-lock-and-sleep) |
| fprintd (`net.reactivated.Fprint`) | Presence: a fingerprint match confirms a use or change. It holds no key material ([§18](known-limitations.md#18-fprintd-and-the-pin-are-presence-only)) | D-Bus: `GetDefaultDevice`, `ListEnrolledFingers`, `Claim`, `VerifyStart`, `VerifyStatus` signal, `VerifyStop`, `Release`. A 60-second unanswered prompt is a denial | The presence chain goes on to the TPM PIN, then to the terminal prompt |
| pinentry (`/usr/bin/pinentry`, `/usr/local/bin/pinentry`, `/run/current-system/sw/bin/pinentry`) | Asking for the presence PIN (`coffer device pin`, and confirmations when no fingerprint is used) | Executed as a child process, never through a shell, speaking the Assuan protocol (`SETDESC`, `SETPROMPT`, `GETPIN`, `SETTIMEOUT` 60 s) on stdin/stdout. Only these absolute paths are tried: `$PATH` is never searched, so a directory early in `PATH` cannot plant a fake dialog | PIN presence is unavailable ("install pinentry"); the chain falls back to the terminal prompt |
| `wl-copy` / `wl-paste` (Wayland), `xclip` (X11) | `coffer copy` (clipboard, cleared after 30 s) | Executed by name, found through `$PATH`. Unlike pinentry, a same-user program planted early in `PATH` under that name would receive the secret (residual risk; the same user can read the clipboard anyway) | `coffer copy` is disabled with a message; `get` and `run` still work. The secret is offered as plain text only: no `x-kde-passwordManagerHint`, so clipboard managers (Klipper, GPaste, ...) may record it (known limitations §28) |

## Windows

System DLLs are loaded by name from the System32 directory only
(`windows.NewLazySystemDLL`), never from the current or application
directory.

| Component | Used for | How coffer reaches it | If missing or unusable |
|---|---|---|---|
| `ncrypt.dll`, Microsoft Passport Key Storage Provider (Windows Hello) | Device key (backend `windows-hello`): a per-vault RSA-2048 key `coffer-vault-<vault id>-<random>`; a random 32-byte device secret is encrypted to its public key at enrollment (RSA-OAEP, SHA-256) and decrypted by the key at every unlock, so every unlock is a Windows Hello gesture. A pending enrollment request (`coffer enroll-request`) has its own temporary key `coffer-enroll-<hex>-<random>`, deleted when the request completes, expires or is cleared. Presence: the per-user key `coffer-presence-v2`, which decrypts a fresh random challenge for every confirmation | NCrypt API calls (`NCryptCreatePersistedKey`, `NCryptExportKey` of the public key, `NCryptDecrypt`, ...) with the key's cache type set to "authentication mandatory" and gesture-required on each decryption; the prompt text is the `Use Context` property ([Windows setup](../setup/windows.md)) | Passphrase-only device slot and the terminal prompt, each shown as a `fallback:` line |
| `tbs.dll`, TPM Base Services | Only `Tbsi_GetDeviceInfo`: whether a TPM 2.0 is present, one input to the `hardware` strength claim ([§19](known-limitations.md#19-windows-hello-strength-is-inferred)). The release build sends no TPM commands of its own on Windows | DLL call | Windows Hello keys are reported as `software` |
| DPAPI (`crypt32.dll`: `CryptProtectData` / `CryptUnprotectData`, user scope) | The machine rollback counter, `counter2.dpapi` in the data directory ([§15](known-limitations.md#15-windows-rollback-counter-is-a-dpapi-file)) | `golang.org/x/sys/windows` | The vault refuses to open and names the restore remedy (an unreadable counter is never read as 0) |
| `wtsapi32.dll` | Screen-lock events: `WTSRegisterSessionNotification` → `WTS_SESSION_LOCK` re-locks the vault | A hidden top-level window owned by coffer | No re-lock on screen lock (warning at agent start; idle timeout still applies) |
| `user32.dll` | Hidden windows (prompt owner, event window); `RegisterSuspendResumeNotification` and `WM_POWERBROADCAST`/`PBT_APMSUSPEND` (re-lock on sleep); `SetForegroundWindow` on the prompt's owner window, which the coffer client allows for the agent's process only with `AllowSetForegroundWindow(<agent pid>)` (a detached agent's Windows Hello prompt comes to the front; no grant to every process, `ASFW_ANY`); clipboard (`coffer copy`: CF_UNICODETEXT plus the registered formats `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory`=0 and `CanUploadToCloudClipboard`=0, so the secret stays out of clipboard history and Cloud Clipboard) | DLL calls | No re-lock on sleep; prompts may open behind other windows |
| `kernel32.dll` | Locked memory (`VirtualLock`), clipboard memory | `golang.org/x/sys/windows` and DLL calls | — (always present) |
| OpenSSH for Windows agent pipe name `\\.\pipe\openssh-ssh-agent` | coffer's SSH agent serves this pipe so Windows OpenSSH clients use it | Named pipe (local only) | If the OpenSSH Authentication Agent service holds it, coffer's SSH agent is off and `coffer status` says why |
| Microsoft Edge WebView2 Runtime (Evergreen) | The desktop app's page engine (`coffer-desktop` only; the CLI and agent never load it) | Found through the registry (`HKLM`/`HKCU` `...\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`) and started by `WebView2Loader.dll` with a private user data folder per window (`%LOCALAPPDATA%\coffer\webview2` and `webview2-quick`, wiped at each start). The page is served from memory under `https://app.coffer.invalid/`; every other request is refused | The app does not start and says the runtime is missing. Windows 11 includes it; on Windows 10 it is a Microsoft download. Its own updates come from Microsoft's update service ([§61](known-limitations.md#61-desktop-app-the-engines-own-network-traffic)) |
| `WebView2Loader.dll` (Microsoft, shipped with `coffer-desktop`, BSD-3-Clause; `third_party/webview2`) | Loads the WebView2 Runtime | Loaded by full path from the executable's directory, after its SHA-256 is checked against the value built into the app and its Authenticode signature is verified (`WinVerifyTrust`); the file is held open while it is checked and loaded | The app refuses to start: "the WebView2 loader is not the one this build ships" |
| `user32.dll` (desktop app) | Main and quick-access windows (`SetWindowDisplayAffinity` capture exclusion), the tray icon menu, the global hotkey (`RegisterHotKey`, Ctrl+Shift+Space), single instance | DLL calls | A taken hotkey: quick access stays in the tray menu (note in Status). Capture exclusion that cannot be set is shown in Status |
| `shell32.dll`, `ole32.dll` (desktop app) | The tray icon (`Shell_NotifyIconW`), opening a link in the default browser (`ShellExecuteW`, `http`/`https` only), the native file dialogs (`IFileOpenDialog`, `IFileSaveDialog`) | DLL and COM calls | No tray icon (note in Status); links do not open |

## macOS

**Not yet compiled or run** (see [macOS setup](../setup/macos.md) and
[known limitations §16](known-limitations.md#16-macos-keychain-counter-macos-code-untested)).
The macOS backend (`internal/hw/machw`) is the only cgo code in coffer; it
links these system frameworks. A build without cgo links none of them and
uses the passphrase-only device slot and the soft counter.

| Component | Used for | How coffer reaches it | If missing or unusable |
|---|---|---|---|
| `Security.framework` | Secure Enclave device key (backend `macos-se`; P-256 ECDH, key protected by Touch ID or the device passcode; keychain label `coffer-vault-<vault id>-<random>`, and `coffer-enroll-<hex>-<random>` for a pending enrollment request's temporary key); Keychain counter (generic-password item `coffer-counter` / `machine`); reading the build's own entitlements | `SecKeyCreateRandomKey`, `SecKeyCopyKeyExchangeResult`, `SecItem*`, `SecTaskCopyValueForEntitlement` | An unsigned build cannot create a persistent Secure Enclave key: passphrase-only ([§17](known-limitations.md#17-unsigned-macos-builds-are-passphrase-only)) |
| `LocalAuthentication.framework` | Presence (Touch ID or passcode dialog with the "coffer: ..." reason), and the reason text of Secure Enclave key use | `LAContext evaluatePolicy:deviceOwnerAuthentication` | The terminal prompt |
| `IOKit.framework` | Re-lock on sleep (`IORegisterForSystemPower`, `kIOMessageSystemWillSleep`) | Callback on a private dispatch queue | No re-lock on sleep |
| `CoreGraphics.framework` | Screen-lock detection: `CGSessionCopyCurrentDictionary`, key `CGSSessionScreenIsLocked` (undocumented), polled every 2 s | Function call | No re-lock on screen lock |
| `AppKit.framework`, `Foundation.framework` | `com.apple.screenIsLocked` and `NSWorkspaceWillSleepNotification` observers (main-thread run loop of `coffer agent`) | Notification centers | Covered by the IOKit and CoreGraphics paths above |
| `pbcopy` / `pbpaste` | `coffer copy` | Executed by name, found through `$PATH` (same residual as on Linux) | `coffer copy` is disabled with a message. pbcopy sets no `org.nspasteboard.ConcealedType` and cannot keep the item local, so clipboard managers and Universal Clipboard (Handoff) may get it (known limitations §28) |
