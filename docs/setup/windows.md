# coffer on Windows: setup

coffer runs as a standard user; it never needs administrator rights. On
Windows it uses:

- **Windows Hello** for the vault's device key and for confirmations: each
  unlock, use and change of a secret shows a Windows Hello prompt (PIN,
  face or fingerprint);
- a **DPAPI-protected rollback counter** file;
- the **session-lock and suspend notifications**: the vault locks when you
  lock the screen (Win+L) or the machine sleeps.

The components and their failure modes are listed in
[runtime OS components](../security/runtime-os-components.md); the limits
in [known limitations](../security/known-limitations.md). The Windows Hello
real-hardware tests and the manual lock checks below are **still pending**
([verification status](../security/verification-status.md)).

To try team sharing on one PC with dummy secrets, see [team-trial.md](team-trial.md).

## 0. Install

1. Download `coffer_<version>_windows_amd64.zip` (`windows_arm64` on an
   ARM PC; that one has no desktop app) and `SHA256SUMS` from the
   release page. **Check the zip first:** see
   [checking a download](verifying-a-release.md).
2. Unpack it. From the unpacked folder, run the installer in PowerShell:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1
   ```

   Windows' default execution policy runs no scripts at all.
   `-ExecutionPolicy Bypass` allows this one run only and changes no
   setting.

   It installs for your account only (no administrator rights) into
   `%LOCALAPPDATA%\Programs\coffer`: `coffer.exe` (the CLI and the agent)
   and, on x64, the desktop app `coffer-desktop.exe` with Microsoft's
   `WebView2Loader.dll`. It adds that folder to your user PATH and adds
   **coffer** to the Start menu. Options:

   | Option | Effect |
   |---|---|
   | `-StartAtSignIn` | Starts the desktop app in the tray when you sign in |
   | `-Destination <folder>` | Installs somewhere else |
   | `-NoPath` | Leaves your PATH alone |
   | `-Uninstall` | Removes the programs, the Start menu entry, the sign-in entry and the PATH entry. Your vault, backups and audit log stay (in `%APPDATA%\coffer` and wherever you put backups). |

   The installer copies itself into the install folder, so you can
   uninstall without the archive:

   ```powershell
   powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\Programs\coffer\install.ps1" -Uninstall
   ```

   To update, quit the desktop app (tray icon, then Quit), stop the
   agent, and run the new archive's `install.ps1`. The installer stops
   with a message while coffer runs from the install folder.
3. The desktop app needs the **Microsoft Edge WebView2 Runtime**. Windows
   11 includes it. If it is missing, the installer says so and names
   Microsoft's download page; the CLI works without it.
4. **Unsigned builds:** the release notes say whether the Windows programs
   are signed
   ([known limitations §64](../security/known-limitations.md#64-alpha-builds-may-be-unsigned)).
   - The installer removes the download mark from the files it installs, so
     programs started from the install folder or the Start menu show no
     SmartScreen warning. Starting `coffer.exe` or `coffer-desktop.exe`
     straight from the unpacked download does show "Windows protected your
     PC". After checking the zip, choose **More info**, then **Run anyway**.
   - **Smart App Control** (Windows 11, **Windows Security**, **App & browser
     control**) blocks unsigned programs when it is **On**, with no way to
     allow one program. An unsigned coffer does not run there. Wait for a
     signed release, or use a PC where Smart App Control is Off or in
     Evaluation. Turning it off cannot easily be undone.

The install folder belongs to your account. Any program running as you
can change the files in it
([known limitations §65](../security/known-limitations.md#65-the-alpha-installs-per-user)).

## 1. Windows Hello is required for hardware protection

Set up Windows Hello for your account: **Settings → Accounts → Sign-in
options**, then a PIN (Windows Hello), and optionally face or fingerprint.
A Windows Hello PIN is enough. coffer uses the Microsoft Passport key
storage provider, which keeps Windows Hello keys in the TPM when the
machine has one.

Check with `coffer status`:

```
device: windows-hello, hardware
presence: Windows Hello
counter: dpapi (software)
```

If Windows Hello is not set up (or not usable, for example in some remote
desktop sessions), coffer falls back: the device slot is passphrase-only,
confirmations ask for the vault passphrase on the terminal of `coffer
agent` (weaker than Windows Hello: see known limitations §1), and
`coffer status` shows a `fallback:` line for each. After you set up
Windows Hello, run

```powershell
coffer unlock
coffer device upgrade
```

to move the vault to a Windows Hello key (current passphrase, then a
confirmation and the new key's Windows Hello prompt; recorded as
`device-upgrade` in the audit log). Make a fresh backup afterwards.

**`hardware` is an inference.** coffer reports `hardware` when the machine
has a TPM 2.0 and the Windows Hello provider is hardware-backed. Windows can
still create a software key unless the Windows Hello for Business policy
"Use a hardware security device" (`RequireSecurityDevice`) is set
([known limitations §19](../security/known-limitations.md#19-windows-hello-strength-is-inferred)).

## 2. The rollback counter (DPAPI)

coffer keeps one rollback counter per user in `%APPDATA%\coffer\counter2.dpapi`,
encrypted with DPAPI for your account. It detects an older copy of the
vault file (a sync tool or a restore from a file backup) and refuses to
open it. It is software, not TPM: Windows does not let a standard user
create a TPM counter
([known limitations §15](../security/known-limitations.md#15-windows-rollback-counter-is-a-dpapi-file)).

- Do not delete or copy `counter2.dpapi` by hand. A vault whose counter is
  missing or unreadable is refused, with the remedy:
  `coffer restore --force <backup>` and the recovery key.
- DPAPI ties the file to your Windows account's keys. If an administrator
  **resets** your local account password (as opposed to you changing it),
  or the profile is copied to another machine, the counter becomes
  unreadable and a restore is needed. Keep a current backup
  (`coffer backup --out FILE`) and your recovery key.

## 3. What the prompts look like

Every coffer prompt is the standard Windows Security dialog ("Windows
Hello" / "Making sure it's you") with coffer's text:

```
coffer: <reason> <item> for <program>
```

for example `coffer: reveal secret gh for C:\Program Files\Git\mingw64\bin\git.exe (bash.exe → Code.exe)`:
the program that asked, then its parent programs. Other reasons are
`use ssh key`, `update item: ...`, `change vault passphrase`, `write backup
to ...` and so on. The text is cleaned of control characters and cut to
Windows' 256-character limit; the reason and the program names are always
kept, and only the item name and the directory are shortened (with "…").
The program name is what the requesting program claims to be: read it as a
label, not as proof
([known limitations §7](../security/known-limitations.md#7-requester-identity-pid-reuse-and-borrowed-sockets)).

| When | Prompts |
|---|---|
| `coffer init`, `restore`, `enroll-complete` | creating the vault's key ("coffer: create the Windows Hello key for this vault"), then using it once to seal the vault (usually two prompts) |
| `coffer enroll-request` | creating a key for the request ("coffer: create the Windows Hello key for an enrollment request"), then using it once to seal the pending request; `enroll-complete` uses it once more and deletes it |
| `coffer unlock` | one (the device key decrypts the vault's device secret; this is part of the unlock) |
| the first confirmation ever | two: creating the per-user `coffer-presence-v2` key, then the confirmation |
| using a secret (`get`, `run`, `copy`, git, SSH signature) | one, unless the item has a grace period that is still running |
| changing a secret (`add`, `edit`, `rm`, `backup`, ...) | one, always |
| `coffer passwd`, `coffer device upgrade` | the confirmation naming the change, then the new device key's own prompts: more than one dialog for one change |

The prompt comes from the background agent, which coffer starts by itself
when needed; it is brought to the front. **Cancel** is a refusal: the
command fails with "denied" and the audit log records `denied`. What
Windows reports for a prompt left unanswered until it gives up has not been
measured since the backend changed from signing to decryption; it may show
as an error instead of "denied". The agent shows one Windows Hello prompt
at a time. When a command gives up waiting for a confirmation, the agent
closes that prompt's owner window, but Windows may keep the prompt open
until it is answered or times out; meanwhile an unlock or enrollment waits
at most 60 seconds and then fails with "another Windows Hello prompt of the
coffer agent is still open". Too many wrong
Windows Hello PINs lock Windows Hello for a while (TPM lockout); coffer
then reports the lockout.

## 4. Screen lock and sleep

While the agent runs, Win+L and sleep lock the vault (`coffer status` then
says `state:  locked`; the audit log has a `lock` entry with
`method="screen-lock"` or `method="sleep"`). On machines with Modern
Standby, connected standby without a lock may not be reported
([known limitations §20](../security/known-limitations.md#20-gaps-in-re-lock-on-screen-lock-and-sleep));
the idle timeout still applies.

## 5. Desktop app

`coffer-desktop.exe` is the desktop app. It works with the same vault and
the same agent as the CLI, and it holds no key: every secret comes from
the agent, which still asks Windows Hello for each use. Details are in
[the desktop app spec](../superpowers/specs/2026-12-15-desktop-app-design.md);
its limits are in [known limitations §60–§63](../security/known-limitations.md#60-desktop-app-what-the-page-holds-in-memory).

**Install.** `install.ps1` installs it with the CLI ([§0](#0-install)) and
adds it to the Start menu. By hand, put `coffer-desktop.exe` and
`WebView2Loader.dll` in the same folder as `coffer.exe`. The app needs the
Microsoft Edge WebView2 Runtime. Windows 11 includes it. On Windows 10,
install the Evergreen runtime from Microsoft if the app says it is
missing.

**First run.**

1. Start `coffer-desktop.exe`. With `--hidden` it starts in the tray.
2. If there is no vault yet, the app says so. Make one with `coffer init`
   in a terminal.
3. Otherwise it shows the lock screen with your vault's file name. Enter
   the passphrase. Windows Hello then asks as it does for `coffer unlock`.
4. The app starts the agent (`coffer.exe`, next to it) if it is not
   running.

**Using it.**

- **Search** as you type. Use ↑/↓ to select and Enter (or Ctrl+C) to copy
  the main field. Ctrl+Shift+C copies the password, Ctrl+F jumps to
  search, Esc clears it.
- **Copied values** are cleared from the clipboard after 30 s, on lock and
  when the app quits. They stay out of clipboard history and Cloud
  Clipboard.
- **Revealed values** hide after 30 s, when the window loses focus, and
  on a lock.
- **Quick access:** Ctrl+Shift+Space opens a small window over the one you
  are in. Type, then press Enter to copy the main field. Tab chooses
  another field, Ctrl+T shows the one-time code, and Esc closes it. The
  window also closes after a copy and when you click elsewhere. Use
  `--hotkey` to choose another shortcut. If another program holds the
  shortcut, quick access is in the tray menu, and Status says so.
- **Tray icon:** Open, Quick access, Lock now, Quit. Closing the window
  leaves the app in the tray.
- **Lock:** Win+L, sleep, the idle timeout, `coffer lock` and Lock now
  all lock the vault. The page restarts at the lock screen, and a copied
  value is cleared.
- **Screen capture:** the app's windows are excluded from screenshots,
  recordings and screen sharing. Status → "Allow screen capture…" turns
  that off until the app restarts. The change is written to the audit
  log.

**What the app does not do.** It does not create, restore or move a
vault, change the passphrase or recovery key, set up the presence PIN or a
device upgrade, or found or join a team. Use the CLI for those (the lock
screen names `coffer init` when there is no vault): `coffer init`, `coffer restore`,
`coffer enroll-request` / `enroll-approve` / `enroll-complete`,
`coffer passwd`, `coffer rotate-recovery`, `coffer rekey`,
`coffer device pin`, `coffer device upgrade`, `coffer team ...`. It has no
browser autofill.

A log of the app's own errors (never a secret) is in
`%LOCALAPPDATA%\coffer\desktop.log`.

## Checking a machine by hand

For maintainers, with the user at the keyboard. Use a release build and a
throwaway data directory. The agent pipe name is derived from
`COFFER_HOME`, so this does not touch a real vault or agent. Two things are
shared with a real setup: the per-user Windows Hello presence key
`coffer-presence-v2` is used (and created if missing), and the SSH agent pipe
`\\.\pipe\openssh-ssh-agent` is global, so `unlock` auto-starts an agent
that takes it if it is free; start the agent yourself with
`& $c agent --no-ssh` in another window if that matters (the check then
does not exercise the detached auto-start).

```powershell
go build -o $env:TEMP\coffer-rh\coffer.exe .\cmd\coffer
$env:COFFER_HOME = "$env:TEMP\coffer-rh\home"
$c = "$env:TEMP\coffer-rh\coffer.exe"

& $c status       # device: windows-hello, hardware / presence: Windows Hello / counter: dpapi (software)
& $c init         # passphrase twice, Windows Hello prompts (create the key, use it), recovery key
& $c agent stop
& $c unlock       # a detached agent starts; passphrase, then a Windows Hello prompt in front
& $c add gh --type token
& $c get gh --reveal          # a Windows Hello confirmation naming "gh"
& $c audit show --last 3      # unlock method: "windows-hello backend, hardware; rollback counter dpapi (software)"

# Win+L, wait 5 s, sign back in
& $c status                   # state:  locked
& $c audit show --last 1      # lock ... method="screen-lock"

& $c agent stop; Remove-Item -Recurse $env:TEMP\coffer-rh
```

The test vault's Windows Hello key stays in the key storage provider;
coffer has no command to delete the key of a discarded vault. Its name is
`coffer-vault-<32 hex vault id>-<16 hex>` (a pending enrollment request's key
is `coffer-enroll-…`; coffer deletes it when the request completes, expires
or is cleared, and never deletes a `coffer-vault-…` key in its place). List the keys with
`certutil -csp "Microsoft Passport Key Storage Provider" -key` and delete
that one key with `certutil -csp "Microsoft Passport Key Storage Provider" -delkey <name>`
(add `-user` if your keys are not listed). Do not delete `coffer-presence-v2`
or other vaults' keys. A key named `coffer-presence` (without `-v2`) or a
`coffer-vault-…` key from a build before the decryption-based backend is
unused and can be deleted the same way: those builds signed with the key,
which does not work on every machine (NGC signing returned
`TPM_20_E_ATTRIBUTES`), and today's coffer refuses their device handles.

The automated real-hardware tests (Windows Hello key and presence, TPM
sessions; never wrong PINs) run with `.\make.ps1 realhw-test`, which prints
before each step which Windows Hello prompts to expect and how to answer
them.
