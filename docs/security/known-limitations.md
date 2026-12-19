# coffer: known security limitations

For auditors. This page lists what coffer does not protect against, or
protects only partly. For each item it states the limit, what reduces it
today, and whether a later plan fixes it.

- **Plan 1** was the software-only core: passphrase-only device slots, a
  plain-file rollback counter, and a y/N prompt on the agent's terminal
  (now a passphrase prompt: §1).
- **Plan 2** (this release) adds the platform hardware:
  - Windows: Windows Hello device key and presence, a DPAPI rollback
    counter, re-lock on screen lock and sleep.
  - Linux: a TPM 2.0 sealed device key, a per-user TPM NV rollback counter,
    fingerprint (fprintd) or TPM-checked PIN (pinentry) presence, re-lock
    through logind.
  - macOS: Secure Enclave key, LocalAuthentication presence, Keychain
    counter. **This code has not yet been compiled or run**; see §16 and
    §17.
- **Plan 3** adds packaging (a signed macOS `.app`), CI and the auditor
  pack.
- **Team sharing** (core slice: `coffer team`, `coffer-server`) adds the
  first network code; its limits are §42 to §53. Threshold approvals
  (team sharing plan 2: `k` ≥ 2, Shamir shares, re-share, approval
  policies) add §54 to §59. The desktop app (part 1, Windows) adds §60
  to §63. Groups (team sharing plan 3) add §80 to §84.
- **Team sharing plan 6** (detection: the shard chain and receipts,
  alerts, decoys, rotation lists and signed audit reports) adds §85 to
  §89. Detection tells the admins about an act; it never stops one, and
  every alert is server-enforced only (§86).

The OS programs and libraries coffer relies on at run time are listed in
[runtime-os-components.md](runtime-os-components.md). Per-OS setup:
[Linux](../setup/linux.md), [Windows](../setup/windows.md),
[macOS](../setup/macos.md). Which tests have actually run, and on what
hardware, is in [verification-status.md](verification-status.md): several
Plan 2 paths (swtpm, Windows Hello, macOS, real Linux desktop sessions)
have not been run yet.

This file was `plan1-known-limitations.md`. Sections keep their Plan 1
numbers (code comments cite them); Plan 2 items start at §14.

## Status summary

| § | Topic | Plan 2 status |
|---|---|---|
| 1 | Presence prompts need an open terminal | fixed in Plan 2 (Linux: only with a fingerprint or a PIN); the terminal prompt asks for the passphrase (audit C-01), residual stated |
| 2 | Passphrase-only mode | fixed in Plan 2 where hardware is usable; still the fallback |
| 3 | Device transfer file | partly fixed in Plan 2 (pending seed sealed by hardware) |
| 4 | Rollback counter is a plain file | fixed in Plan 2 on Linux when the TPM is accessible (TPM NV); still software on Windows (§15) and macOS (§16) |
| 5 | Counter advance on every audit event | fixed in Plan 2 (R20); trade-off in §14 |
| 6 | Limits of memory wiping in Go | still open |
| 7 | Requester identity | still open |
| 8 | Unkeyed audit entries while locked | still open |
| 9 | Short enrollment-request fingerprint | still open |
| 10 | Expiry uses the clocks only | still open |
| 11 | Restore and audit-log ownership | still open (behaviour to know) |
| 12 | Race detector: Linux only | partly fixed: run on Linux (WSL), 2026-12-14; not on Windows or macOS |
| 13 | Windows file locking | still open |
| 14 | Audit rollback window | new in Plan 2 |
| 15 | Windows rollback counter is a DPAPI file | new in Plan 2 |
| 16 | macOS Keychain counter; macOS code untested | new in Plan 2 |
| 17 | Unsigned macOS builds are passphrase-only | new in Plan 2 |
| 18 | fprintd and the PIN are presence only | new in Plan 2 |
| 19 | Windows Hello strength is inferred | new in Plan 2 |
| 20 | Gaps in re-lock on screen lock and sleep | new in Plan 2 |
| 21 | Linux NV counter: operational effects | new in Plan 2 |
| 22 | Smaller gaps in messages and audit | new in Plan 2 |
| 23 | Linux "hardware" means any TPM, including a virtual one | new in Plan 2 |
| 24 | Interrupted counter move | new in Plan 2 |
| 25 | Recovery-key rotation and older backups | new in Plan 2 (behaviour to know) |
| 26 | SSH session binding, forwarding and grace | new in audit F-B; grace per host key (V-AB-01); forwarding detection needs local OpenSSH ≥ 8.9 |
| 27 | Agent findings declined or partly fixed (audit B) | new in audit F-B |
| 28 | Clipboard history, sync and managers | audit C-02/C-06: fixed on Windows; macOS and Linux open |
| 29 | Recovery key output | audit C-07: fixed (no recovery key to a pipe); owner-only file on Windows (V-CDE-02) |
| 30 | git credential helper: item paths | audit C-20: fixed |
| 31 | CLI findings declined or partly fixed (audit C) | new in audit F-C |
| 32 | Windows Hello and macOS backend findings declined or partly fixed (audit E) | new in audit F-E |
| 33 | Item lock replay by a VDK holder | new in items v2 (accepted residual, Q8) |
| 34 | Item-lock guessing | new in items v2 |
| 35 | No escrow for item lock passwords | new in items v2 (by design) |
| 36 | Locked items are not usable by SSH or git | new in items v2 (by design, Q1) |
| 37 | History reach | new in items v2 |
| 38 | No downgrade to an older coffer | new in items v2 (release note); extended for the later item types |
| 39 | Size limits | new in items v2; PGP keys added |
| 40 | Field names are in the audit log | new in items v2 |
| 41 | What a lock wipes, and when | new (residual r4); team secrets in §52 |
| 42 | Team server keys are files, not TPM-sealed | new in team sharing (spec §10.5 deferred) |
| 43 | Team witnesses | new in team sharing |
| 44 | Team sharing: what the design cannot prevent (spec §13) | new in team sharing (residual risks, by design) |
| 45 | With `k` = 1, one admin plus the server host can open `standard` and `sensitive` items | new in team sharing; `k` ≥ 2 configurable per scope and tier since threshold approvals (`k` = 1 stays the default) |
| 46 | One server process holds every server role | new in team sharing (shards, standbys, front nodes deferred) |
| 47 | An invite code is a secret | new in team sharing (behaviour to know) |
| 48 | A removed member can still knock | new in team sharing (by design, spec §10.2) |
| 49 | Grants on the member's device: revocation, expiry and versions | new in team sharing |
| 50 | Connection limits per source address | new in team sharing |
| 51 | Clocks | new in team sharing |
| 52 | Team secrets in the agent, and what a lock wipes | new in team sharing (extends §41) |
| 53 | Smaller team-sharing limits | new in team sharing; request and approval reasons encrypted to their recipients: **fixed in this release** (rulings R40, R40a) |
| 54 | Threshold approvals: what the server and clients check | new in threshold approvals |
| 55 | Re-share is not verifiable | new in threshold approvals (by design of the re-share scheme) |
| 56 | A removed admin keeps the shares they held | new in threshold approvals |
| 57 | Policy changes: raising `k` ends grants; weakening needs plan 4 | new in threshold approvals (weakening: plan 4, security keys) |
| 58 | The re-share gate is server-enforced only | new in threshold approvals (by design) |
| 59 | Smaller threshold-approval limits | new in threshold approvals |
| 80 | Groups: what the server and clients check | new in groups (team sharing plan 3) |
| 81 | Group keys are made by members | new in groups (a malicious member's junk wraps: detection and alerts: plan 6 (§85, §86)) |
| 82 | Removing a member from a group | new in groups (not held against the server host for versions granted while they were in; rotation lists: plan 6 (§88)) |
| 83 | Group grant terms | new in groups (by design) |
| 84 | Smaller group limits | new in groups (log replay cost: plan 7) |
| 85 | The shard chain: what it proves | new in team sharing plan 6 (detection, not prevention; one chain on one server until plan 7) |
| 86 | Alerts | new in team sharing plan 6 (server-enforced only; thresholds tighten only until plan 4) |
| 87 | Decoys | new in team sharing plan 6 (the server host can tell decoys, by design) |
| 88 | Rotation lists | new in team sharing plan 6 (detection, not rotation: re-versioning stays `coffer team edit`) |
| 89 | Detection: not in this release | the emergency stop and the `top` alert (plan 4), per-shard chains and TPM sealing (plan 7), the share, accept, opt-in and admin-open events (plan 5) |

## 1. Presence prompts need an open terminal

**Status: fixed in Plan 2** (on Linux, only with an enrolled fingerprint or
PIN).

**Limit (Plan 1).** The only presence backend was a y/N prompt on the
terminal of the `coffer agent` process. An agent started in the background
has no terminal and cannot ask.

**Plan 2.** Windows Hello and macOS LocalAuthentication prompts come from a
detached agent, so clients start one when needed. On Linux, a detached
agent is started only if it has a usable method: a fingerprint enrolled in
fprintd (checked with `ListEnrolledFingers`) or a presence PIN set with
`coffer device pin` (TPM-checked, asked through pinentry, 6 to 64
characters). Otherwise the guidance names both, and the terminal prompt
still applies. A fingerprint reader whose fprintd is present but cannot be
reached later (another session active) makes confirmations fail with
"cannot ask" (exit 5). If the OS method is unusable (no Windows Hello set
up, no TPM), `coffer status` shows a `fallback:` line and the terminal
prompt is used.

**Mitigation (when the terminal prompt applies).** Clients never start a
background agent when presence needs a terminal. Commands that need
confirmation fail with exit code 5 and tell the user to run `coffer agent`
in a terminal window and leave it open. A refusal of this kind is recorded
with audit decision `unavailable`, never `denied`.

**Wrong hint in a prompt race (M-new-1, fixed in Plan 2 Task 2).** In
Plan 1, an item edited or deleted while its use prompt was open was
reported as "presence unavailable" (exit 5, with the "run `coffer agent` in
a terminal" guidance). It is now a conflict: the client gets "item changed
during confirmation; retry", and the audit decision is `revoked`. It was
never reported as `denied`, and no secret was revealed. End of input
(Ctrl-D, or the terminal closing) at the soft terminal prompt is a "no":
`denied`, not `unavailable`. `unavailable` remains only for a missing
terminal or a read error. M-new-1 is closed.

**The terminal prompt asks for the vault passphrase** (audit C-01, rulings
C-01/P3). A y/N keystroke was not a human gesture: another process of the
same user could type it. On Windows it can `AttachConsole` to the agent's
console and `WriteConsoleInputW("y\r")` (shown by the audit's proof of
concept); on Linux it can use `TIOCSTI` on kernels that still allow it.
The prompt now works like this:
- It shows one line built like an OS prompt (`coffer: <Reason> <Item>
  for <Requester>`, every field cleaned of control, format and bidi
  characters, the requester kept), then asks for the vault passphrase
  with echo off.
- Input typed or injected before each attempt is discarded first
  (`FlushConsoleInputBuffer` on Windows, `tcflush(TCIFLUSH)` /
  `TIOCFLUSH` on Unix).
- The agent checks the passphrase against the open vault; a locked vault
  fails closed (`unavailable`). Empty input or end of input is `denied`.
  At most 3 attempts per prompt; every input is wiped after the check.
- Wrong passphrases are counted across prompts, for the agent process's
  life. From the third in a row, the next attempt is allowed only after
  30 seconds, doubling with each further wrong one up to 15 minutes; a
  refused prompt is `denied` and says how long to wait. A right
  passphrase resets the count. Restarting the agent resets it too (the
  vault's own passphrase limits, and on `tpm2-linux` the TPM's
  dictionary-attack lockout, still apply).
- One prompt runs at a time (a second request waits, or gives up when its
  client goes away), so concurrent requests cannot each get the full
  number of attempts.
- Ctrl-C on the agent during the prompt puts the terminal back as it was
  (echo on).
- A prompt that ends early (its client went away or timed out) leaves no
  reader on the terminal (verification finding V-CDE-01). The read never
  blocks: it waits on the terminal and a cancel signal together (Unix:
  `poll(2)`, on macOS `select(2)`, with a cancel pipe; Windows:
  `WaitForMultipleObjects` on the console and a cancel event, then
  `ReadConsoleInputW` of what is queued), so the next prompt gets all of
  the user's input, echo is not turned back on under it, and no thread
  stays blocked. Before, a stale reader took part of the next passphrase
  (shown on a Linux pty and a Windows console). On other Unix systems
  the terminal prompt is not offered (`unavailable`). The macOS path is
  compiled but not yet run.

**Residual: this is weaker than an OS prompt.** The terminal belongs to
the user, and so does every other process of that user. Blind injection
no longer approves anything, because the injector must know the
passphrase. What remains:
- **The passphrase can be observed as it is typed.** Measured on Windows
  11 (conhost console created for the target, as `coffer agent` started
  from a console window gets; Windows Terminal / ConPTY was not tested):
  the prompt reads the console input buffer of the console the agent is
  attached to (`CONIN$`). A second process of the same user that calls
  `AttachConsole(<agent pid>)` and opens `CONIN$` gets full access to
  that same buffer.
  - `PeekConsoleInputW` in a loop saw nothing in our runs, because the
    agent's pending read takes each key at once.
  - `ReadConsoleInputW` in a tight loop competes with the agent's read
    and took a share of the keys (2 to 4 of 13 in our runs).
  - Taking keys and writing them straight back (`WriteConsoleInputW`) let
    the agent still receive the whole passphrase, so the user sees
    nothing wrong.

  A more patient process can get more of the passphrase. The agent also
  cannot tell which processes are attached: `GetConsoleProcessList` lists
  them only while they are attached. On Unix a process can read the same
  pts and race the agent for input, as on Windows. Any same-user process
  can also read the agent's memory (ptrace on Linux where Yama allows it,
  `ReadProcessMemory` on Windows), so this adds a route rather than
  creating one. The same applies to every passphrase coffer asks for in a
  terminal (`unlock`, `passwd`, and so on), not only to this prompt.
- **The prompt can be redrawn.** A process that can write to the terminal
  (escape sequences on a pts; `WriteConsoleOutput` on Windows) can
  overwrite the line coffer printed. The user then types the passphrase
  for an item or requester they never saw. The passphrase proves that
  someone typed it; it does not prove that they saw the real request.
- **Denial of service.** Wrong passphrases typed by another process lead
  to the backoff above. On `tpm2-linux` they also count toward the
  chip-wide TPM dictionary-attack lockout (§22).

Where an OS method exists (Windows Hello, LocalAuthentication, fprintd,
the TPM-checked PIN through pinentry), use it: `coffer status` shows a
`fallback:` line when the terminal prompt is in use. The Windows build
offers Hello presence only when Windows Hello is set up for the user.

## 2. Passphrase-only mode

**Status: fixed in Plan 2 where hardware is usable;** passphrase-only stays
the fallback.

**Limit.** A vault on the `none` device backend derives its device slot key
from the passphrase alone (Argon2id, 256 MiB, t=3, p=4). Anyone who gets a
copy of `vault.coffer` can guess the passphrase offline. Argon2id slows
guessing but does not stop it.

**Plan 2.** New vaults use the machine's hardware backend: `windows-hello`
(Windows), `tpm2-linux` (Linux) or `macos-se` (macOS, signed builds only,
§17). The device slot then needs both the hardware and the passphrase, so a
copy of `vault.coffer` alone can no longer be attacked offline. How the
hardware takes part differs (see §6 for what reaches memory):
- `windows-hello` and `macos-se`: a non-exportable key decrypts the
  vault's device secret (Windows) or computes an ECDH value (macOS) inside
  the device, behind a Windows Hello or Touch ID / passcode gesture. On
  Windows the 32-byte secret is random, encrypted at enrollment to the
  Windows Hello key's RSA public key (RSAES-PKCS1-v1_5) and stored in
  the vault header; signing with Windows Hello keys failed on the
  reference PC (`TPM_20_E_ATTRIBUTES`), so coffer decrypts, as
  KeePassWinHello does. The Passport key storage provider refused OAEP
  decryption on the reference PC (`NTE_INVALID_PARAMETER`, 0x80090027), so
  coffer uses PKCS#1 v1.5 padding. Its padding-oracle weakness needs many
  chosen-ciphertext decryptions; each decryption here needs a fresh
  Windows Hello gesture, so no practical oracle exists.
- `tpm2-linux`: 32 random bytes sealed in a TPM data object whose
  authorization is derived from the passphrase. A wrong passphrase is
  refused by the TPM and counts toward its dictionary-attack (DA) lockout.
  That limit holds only while the TPM's DA parameters are sane and its
  lockout authorization is set: on many Linux machines lockoutAuth is empty
  (for example after a TPM clear), and then any process with TPM access can
  reset the DA counter (`TPM2_DictionaryAttackLockReset`) and keep guessing
  at TPM speed (each guess still costs one Argon2id). The object is not
  bound to PCRs: any OS or boot state on that machine with TPM access can
  unseal it given the passphrase.
  The salted session that protects the passphrase-derived authorization
  on the TPM bus trusts the storage key public area that an
  unauthenticated `TPM2_CreatePrimary` returns, and the SRK name it is
  compared with comes from the unauthenticated vault header. An active
  interposer on the TPM bus (an SPI/LPC interposer, the
  BitLocker-sniffing class of attack) that also tampers with the header
  can substitute its own key, and the next unlock's HMAC then gives it an
  offline passphrase-guessing oracle (one Argon2id per guess) outside the
  TPM's DA limit (audit D-07, declined: a trusted reference needs the SRK
  name in the authenticated header or the counter kind, which is vault
  code, or EK certificate validation, which needs vendor CA roots; see §4
  and §23). A passive bus sniffer learns nothing.

Passphrase-only remains in use:
- on machines without usable hardware, or when the user is not allowed to
  use it (Linux: not in group `tss`), with a `fallback:` line in `coffer
  status` and the reason in the `init` audit entry;
- for vaults created by Plan 1 or before the hardware was usable. These
  are **not** moved automatically. `coffer status` suggests
  `coffer device upgrade`, which re-enrolls the device slot (current
  passphrase plus a presence confirmation) and is audited as
  `device-upgrade` with the old and new protection.

**Mitigation.**
- The weaker configuration is on record. `init` writes a keyed `enroll`
  audit entry whose method is `none backend, passphrase-only (weak)`.
  Every `unlock`, `restore` and `enroll-complete` entry records the
  protection actually used.
- `init`, `unlock`, `status` and `enroll-complete` warn the user.
- Backups and transfer files contain no device slot (see 3).

**No silent fallback** (audit C-12). If the hardware backend cannot
create a key at `init`, `restore`, `enroll-request` or `enroll-complete`
(Windows Hello not set up or refusing, a TPM error), coffer asks on the
terminal before it continues passphrase-only; without a terminal it stops
unless `--allow-weak` is given. A machine with no hardware backend at all
is passphrase-only from the start and says so (above).

**Passphrase policy** (audit C-04). A new vault passphrase (`init`,
`restore`, `enroll-complete`, `passwd`) must have at least 12 characters.
coffer does not estimate strength beyond length (no dictionary or
zxcvbn-style check: it would need a new dependency or a word list), and
the same minimum applies with and without a hardware key. Twelve
characters of a dictionary phrase is still guessable offline on a
passphrase-only vault: choose several random words.

## 3. Device transfer file

**Status: partly fixed in Plan 2** (the pending seed); the transfer file
itself is unchanged by design.

**Limit.** `enroll-approve --out FILE` writes a file that the user carries
to the new machine. Anyone who holds that file and the new machine's
pending request key can open the vault.

**Mitigation.**
- The file holds only two slots: the recovery slot and the transfer slot.
  The body is re-sealed for that header. The old machine's device slot is
  not in it, so the passphrase cannot be guessed from it. Opening it needs
  the transfer private key, which never leaves the new machine and is
  protected by X-Wing (ML-KEM-768 + X25519), or the recovery key.
- The transfer slot expires 15 minutes after approval.
- The file carries none of the old machine's audit-log keys (only a
  throw-away one; the new machine starts its own log), so whoever opens it
  gets the vault's secrets but cannot forge the old machine's audit log
  (audit finding A-10).
- The user must type the vault fingerprint on the new machine, and the
  approval is confirmed on the old one by fingerprint.

**Residual risk.** Until `enroll-complete`, the new machine keeps its
pending request seed (`pending-enroll`) in the data directory. In Plan 1
the key that seals it sat next to it, protected only by file permissions.
Since Plan 2 (Task 11), on a machine with a hardware backend the seed key
comes from a temporary hardware key (Windows Hello decryption, or a TPM
sealed object), so a copy of the data directory is not enough; the
temporary key is deleted on completion, replacement or expiry. With the
passphrase-only fallback the Plan 1 behaviour remains. Delete the transfer
file after `enroll-complete`.

`pending-enroll.key` is not authenticated, yet it names the hardware key
coffer deletes when a request expires or is replaced (audit finding A-02).
The request key is enrolled by the same backend as the vault's device key,
so a planted file could name the vault's own key. coffer therefore never
deletes a key that is the device key of the vault in the data directory,
compared by the key the backend would delete (`KeyID`: the Windows Hello
key name, the Secure Enclave label), not by handle bytes; it also refuses
(and leaves the request key behind) when either handle cannot be
identified or the vault file cannot be read. The backend name must be well
formed. The pending files are wiped and removed through one handle opened
without following links (Windows: no reparse-point following; Unix:
`O_NOFOLLOW` and `fstat`), so a link planted there is removed, never
written through (A-12). That includes a hard link: a file with a link
count above one is not zero-filled, only its entry is removed (V-AB-03). The request key also has a name of its own:
Windows Hello and the Secure Enclave name it `coffer-enroll-…` (vault keys
are `coffer-vault-…`), and coffer deletes it only through
`DeleteRequestKey`, which refuses every handle that is not such a key
(audit E handoff). So a planted file cannot name any vault key of the user
for deletion, not even another data directory's. The TPM backend
(`tpm2-linux`) keeps no key beyond the handle, so there the guard above
(byte equality with this vault's handle) is all there is; the
passphrase-only fallback has no key at all. Every request key carries the
same pending vault id, so a planted file can still name the pending request
key of *another* data directory and delete it: no vault key is lost, but
that enrollment has to be requested again. The attacker needs write
access to the data directory, which same-user code has anyway.

## 4. Rollback counter is a plain file

**Status: fixed in Plan 2 on Linux when the TPM is accessible** (TPM NV
counter; without TPM access, for example not in group `tss`, the soft file
below is still used). On Windows (§15) and macOS (§16) the counter is
protected by the OS but is still software. A virtual TPM's counter can be
rolled back with the VM (§23).

**Limit (Plan 1, and the soft fallback today).** The soft rollback counter
is a plain file in the data directory: `counter.json` (one counter per
vault) in Plan 1, and since Plan 2 Task 3 `counter2.json` (one counter per
machine, `{"value": N}`, ruling R20; `counter.json` is then only read, to
migrate a Plan 1 vault). The user can write to it, and so can any process
running as that user. Malware running as the user can therefore roll back
the vault file and the counter together. The counter directory is not
fsynced after a write.

**Mitigation.** It does detect accidental rollback, such as a sync client
or an old copy put back. Restore is an explicit, audited rollback. A
rollback refusal names both counter values and the remedy.

**Plan 2.** The machine counter is the DPAPI file (Windows, software
strength), the Keychain (macOS) or a TPM NV counter (Linux), and the vault
header records which one (`counter_kind`, authenticated). On Linux each
user owns exactly one NV counter index in 0x01AC0000-0x01AC0FFF (TCG owner
range), recognised as theirs by its public area: coffer's counter template
with authPolicy = SHA-256("coffer nv owner v1" || uid). The policy is only
an owner tag (reads and increments stay AUTHREAD / AUTHWRITE with the empty
authValue, bound to the checked index name, which covers the tag). coffer
searches from 0x01AC0000 + (SHA-256(uid) mod 0x1000) upward, wrapping,
until it meets the user's index or a free slot; every other index (another
user's, anything foreign) is skipped and never touched. A new vault, a
restore, an adopted transfer and `coffer device upgrade` reuse the user's
index (the header takes the counter's value + 1, then the counter steps);
only if there is none is one defined at the free slot found. The header
names the index, and only it is used afterwards (this supersedes ruling
R19's single machine-wide index). Once the user's index exists, a vault
file still guarded by the soft counter is an older copy and is refused as a
rollback (restore advice). A counter that a vault's header names but that
is missing or reset is reported (`hw.ErrHardwareGone`, restore with the
recovery key) and never re-created. The DPAPI and Keychain counters are
created (first increment) before the first vault write that names them, so
a missing store is always "gone", while a crash between a vault write and
its increment is caught up on the next open. Each DPAPI or Keychain store
carries a random 8-byte store id, which the header records in
`counter_kind` (`dpapi:<16 hex>`, `keychain:<16 hex>`); a vault refuses a
store whose id differs. Headers from before the ids (`dpapi`,
`keychain`) keep opening against the existing store, which is marked as
such the first time an id is given to it. The soft counter has no id: its
kind is the empty predecessor kind, and a same-user-writable JSON file
gains nothing from one. A vault moves off the soft
counter only through `coffer device upgrade` (explicit, audited); after it
the soft counter is stepped once more (retired), and a failed step is
retried by every save and shown in the `device-upgrade` audit entry.

**Residual (accepted).** The NV index is defined under the owner
hierarchy with empty owner authorization, so a process running as the
user with TPM access (group `tss`) can undefine it (or the TPM can be
cleared). With the user's index gone, coffer cannot tell "deleted" from
"never set up": a soft-era copy of the vault, put back together with a
rolled-back soft counter file, then opens under the soft counter (never by
re-creating the hardware counter). The same holds for the DPAPI and
Keychain stores, which the user can delete. With the same privilege,
undefining an index that lies between a user's start slot and their index
makes the search stop at that hole: the user's index is then not found
(the same effect as deleting it, and the next new vault or restore defines
a second index). The owner tag is computable by anyone, so a `tss` member
can also plant an index tagged for another user: that user's soft-guarded
vault is then refused as a rollback (a denial of service). Recovering with
`coffer restore` then binds the restored vault to the planted index, which
its planter can undefine later (the vault then reports the counter gone and
needs another restore). Closing these needs an index the user cannot
delete or forge (policy-delete or the platform hierarchy); it is not
planned.

**Residual: the index swap can cost a DA attempt** (audit D-04). Reads and
increments are bound to the name of the public area coffer checked, so an
index swapped in between the check and the command is refused. But the
TPM decides whether that refusal counts toward its dictionary-attack
lockout from the index it holds at that moment, not from coffer's NO_DA
index: a `tss` member who swaps in a DA-protected index with an empty
authValue makes each such refusal one chip-wide DA failure. The error
says so. (Any `tss` member can cause DA failures directly anyway.)

**Residual: an active TPM-bus interposer can forge counter responses**
(audit D-07, declined). The bound NV commands run in a session salted to
the storage key that an unauthenticated `TPM2_CreatePrimary` returns, and
for the counter no reference SRK name is checked at all; the index
authValue is empty. An interposer that answers `CreatePrimary` with its
own key therefore knows the whole HMAC key and can return an old counter
value with a valid response HMAC, so a vault file put back by someone with
both physical access to the TPM bus and to the disk passes the rollback
check. Closing it needs the SRK name recorded at provisioning in the
authenticated header (or the counter kind) and checked by the counter, or
EK-based trust; that is a change in the vault and platform code, not done
in Plan 2.

## 5. Counter advance on every audit event

**Status: fixed in Plan 2** (ruling R20); the trade-off is §14.

**Limit (Plan 1).** Every keyed audit event saved the vault and advanced
the counter: every secret use, every SSH signature and every lock. With a
TPM NV counter, a burst of SSH signatures would mean a burst of NV writes,
and NV memory wears out.

**Resolution.** The counter is one per machine and steps by exactly one,
only at structural saves; an audit-only save does not move it (ruling I6
anticipated this trade-off).

## 6. Limits of memory wiping in Go

**Status: still open.**

**Limit.** Secrets are handled as `[]byte` and wiped after use. Vault keys
sit in one `VirtualLock`/`mlock`ed buffer. Crash dumps are limited per OS
(audit finding A-09):
- **Linux:** the agent is marked non-dumpable (`PR_SET_DUMPABLE=0`): no
  core file, and other same-user processes cannot ptrace it.
- **macOS:** the core-file size limit is set to 0 (soft and hard), so no
  core file is written; ReportCrash reports carry no memory. Same-user
  debugging is limited by the OS (hardened runtime, Plan 3), not by coffer.
- **Windows:** there is no per-process switch that stops every dump. The
  fault dialog is suppressed (`SetErrorMode`, as the Go runtime already
  does), Go itself writes no dump unless `GOTRACEBACK=wer`, and the locked
  key buffer is excluded from Windows Error Reporting dumps
  (`WerRegisterExcludedMemoryBlock`). Other secrets in the heap are not
  excluded, and a dump taken with a debugger by the same user or an
  administrator sees all of the process memory.

Go still cannot guarantee that no copy survives:
- The garbage collector may move or copy data before it is wiped.
- `coffer run` passes secrets to the child process as environment
  variables. These are Go strings that cannot be wiped, and the child and
  the OS keep their own copies.
- The recovery key's display form (`recovery.Key.String`) is a string.
- The X-Wing private key type cannot be wiped. Neither can the ephemeral
  P-256 key of a macOS Secure Enclave enrollment (`crypto/ecdh`).
- Previous audit-log keys are not in locked memory.
- Locking works at page granularity and has no reference counting.
- Parsed SSH private keys (audit B-12). A stored key is parsed from a PEM
  decode coffer owns and wipes after every parse (its own openssh-key-v1
  parser), and the parsed key is wiped after each signature, but the
  standard library keeps copies coffer cannot reach: `crypto/rsa`'s
  precomputed key (its internal FIPS module values: primes, CRT
  exponents, Montgomery forms) and `crypto/ecdsa`'s internal FIPS
  private key. The `big.Int` words of an RSA key are wiped best-effort
  (a `big.Int` may have been reallocated). The ed25519 key is a plain
  byte slice and is wiped.
- Field values of kind `url` and `email` are checked by the standard
  library parsers (`net/url`, `net/mail`) when a field is saved. coffer
  hands them the value without copying it (and checks `date` values
  itself, in place), but the parsers allocate parts of the value of their
  own (unescaped components, the rebuilt address) that coffer cannot
  wipe. This matters when such a field is `secret` or `locked`.
- coffer's TPM client does wipe its own copies: the authValue copies a
  TPM session keeps are cleared when the command is done, and the command
  buffers holding the sealed device secret and the authValue are built at
  their final size so no outgrown copy is left (audit D-06). The Go
  runtime limits above still apply to them.

**Mitigation.** Exposure windows are kept short. Secrets never go into
logs, errors or JSON encoder buffers; the wire encoding splices them in by
hand.

**Plan 2.** What reaches process memory depends on the backend:
- `windows-hello`, `macos-se`: the private key is non-exportable and never
  leaves Windows Hello or the Secure Enclave. Its output (the decrypted
  32-byte device secret or an ECDH value), and the `hw_secret` derived from
  it, pass through the agent's memory while a slot is opened. On Windows
  the device secret is also generated in coffer's memory once, at
  enrollment, before it is encrypted to the key's public key and wiped:
  unlike a signature-based design, the secret exists outside Windows Hello
  at that moment, and anyone who captured it then could open the device
  slot later without a Windows Hello gesture (the passphrase is still
  needed).
- `tpm2-linux`: the device secret itself, 32 bytes, is **unsealed into the
  agent's memory** at every unlock (protected on the way by TPM parameter
  encryption, then wiped after use under the rules above). The TPM protects
  it at rest and gates its release by the passphrase-derived authorization
  and the DA lockout (§2); it does not keep it inside the TPM. A memory dump
  of the agent at the right moment reveals it, as it would reveal the vault
  keys themselves.

The Go runtime limits remain.

## 7. Requester identity: PID reuse and borrowed sockets

**Status: still open.**

**Limit.** The agent identifies a requester by the peer PID the OS
reports, and the executable path of that PID.
- A process can exit, and its PID can be reused, between the connection
  and the lookup.
- On Unix, a same-user process can pass a connected socket to another
  process (SCM_RIGHTS). The peer credentials stay those of the process
  that connected.
- A requester chooses its own executable name, and that name can imitate
  the parent-chain text shown in a prompt (Plan 2 Task 8). Prompt fields
  are cleaned and length-capped (Reason ≤ 48, Requester ≤ 96 UTF-16 units,
  only the item name is cut), but the text itself is the requester's.

So the executable shown in a prompt or in the audit log is a best-effort
label, not proof. Everything runs as the same user, so this is not a
privilege boundary.

**Grace identity is the executable path** (audit P4). A grace grant is
keyed on (item, executable path, action), and only an SSH signature may
create or use one: a grant from `ssh` signing never covers revealing,
copying, using or exporting the key or any secret. A different program of
the same user that runs as that executable can still use the grant. On
Linux a same-user process can start `/usr/bin/ssh` with `LD_PRELOAD` (or
attach with ptrace where `ptrace_scope` allows) and make it ask for
signatures inside an open grace window without a prompt; the executable
path is the same. Signatures are limited to the keys the user put on a
grace policy, and every graced signature is a keyed audit entry
(`grace; ...`). Use `confirm-every-use` for keys where this matters.

**Mitigation.**
- An unknown executable is never granted a grace period; every use is
  confirmed.
- Grace applies to SSH signing only, and only on a connection with a
  valid, non-forwarded session binding (§26).
- Changes always need confirmation (R15).
- Prompts show the parent chain.

**Plan 2.** The OS prompts (Windows Hello, LocalAuthentication, fprintd,
pinentry) prove that a person approved, not which program asked; none of
them attests the caller. Not fully fixable while the agent runs as the
same user.

## 8. Unkeyed audit entries while the vault is locked

**Status: still open.**

**Limit.** The vault keys are not available while the vault is locked.
Events written then are chained by SHA-256 only, without a MAC: refusals,
failed unlocks and shutdown. Refusals made before any prompt are written
the same way while the vault is unlocked. The next keyed entry seals them
into the MAC chain. Until then, a same-user process can rewrite or remove
these tail entries without detection. This includes the time across an
agent restart.

A seal protects these entries from later edits and removal, but it does
not authenticate them: a same-user process could also have **added** an
unkeyed entry before the seal, and the seal would cover it like the
agent's own. So:
- Verification (`coffer audit verify`, the seal at unlock, history) rejects
  an unkeyed entry for an item unless it is a refusal (`denied`), the only
  item entry the agent writes unkeyed. A forged unkeyed reveal, copy or
  change of an item therefore makes the log fail verification, and the
  next unlock quarantines and rebases it, as any log that fails
  verification.
- An added unkeyed refusal, or an added unkeyed entry that names no item
  (for example a `lock` or `unlock-failed`), still verifies.
- `coffer history` never shows an unkeyed entry as verified, sealed or not
  (§37).

**Mitigation.**
- The next unlock seals the tail.
- Refusals that need no prompt (locked vault, item not found, refused
  SSH keys, invalid changes) are rate-limited per (requester, reason):
  at most 10 entries per requester and 60 in all per minute, with at most
  60 requester buckets per minute (later requesters share one
  "other requesters" bucket), so a noisy requester cannot use up the
  budget of another (audit B-08). When a cap is hit, one
  `refusals-suppressed` entry says so. At the end of the minute, and on
  lock or shutdown, every bucket's suppressed count is written as one
  entry: requester, reason, number suppressed and the number of distinct
  items or keys (counted by an 8-byte hash, at most 256 per bucket, so
  memory stays bounded). Individual suppressed refusals are not on
  record; their totals are.
- Keyed entries are authenticated by the log key. Unkeyed entries that a
  keyed entry follows are protected from edits and removal, not
  authenticated (see above).
- Since Plan 2, a re-lock caused by screen lock or sleep is a keyed entry
  (method `screen-lock` or `sleep`), written before the keys are dropped.

## 9. Short enrollment-request fingerprint

**Status: still open.**

**Limit.** The request fingerprint the user compares on both machines is 8
base32 characters, which is 40 bits. Creating a second request that
matches a given fingerprint takes about 2^40 work.

**Mitigation.**
- The attacker also has to get their code approved inside the 15-minute
  window.
- The new machine also checks the vault fingerprint.
- The approval needs presence on the old machine.

**Fixed by.** A possible later change: a longer fingerprint, or a
word-based display.

## 10. Expiry uses the clocks only

**Status: still open.**

**Limit.**
- The transfer slot's expiry is set by the old machine's clock and
  checked against the new machine's clock. Skew between the two shifts
  the window by up to the skew; 15 minutes of skew can make it unusable.
- A pending request expires by the new machine's clock only. Nothing
  enforces it against a user who moves the clock.

**Mitigation.** The lifetime is short. Expired requests are removed.

**Idle timeout and grace windows** (audit B-14). The agent's idle
re-lock and the grace windows compare wall-clock times, and every request
that uses the vault first locks it if the idle timeout has passed, so time
spent suspended counts (Go's monotonic clock stops during suspend on
Linux and macOS, and a timer can fire late). Consequence: a user who sets
the clock back extends both; moving it forward ends them early.

**The idle clock starts when an unlock completes.** An unlock still under
way is bounded separately: from the moment it has the vault open and its
audit log checked, it has 1 minute, whatever the idle timeout, to write
its own audit entry and save. No client activity extends that. Past it (a
disk that does not answer) the vault is wiped without waiting for the
write, and the unlock answers "locked" once the write returns; the user
unlocks again. The audit log gives the lock's reason as "unlock did not
finish in time". This bound, too, is compared by the wall clock.

**On macOS a Keychain dialog can use up that minute.** The save reads the
rollback counter from the login keychain (§16). For an unsigned or
rebuilt coffer, macOS can ask the user for access to it. The vault's open
reads the same counter first, so the dialog normally appears before the
minute starts; a second one can appear during the save if the user chose
"Allow" instead of "Always Allow", or if the login keychain was locked in
between. If it stays open for more than a minute the vault is wiped, and
the unlock answers "locked" once the dialog is closed. What to do: unlock
again, and choose "Always Allow". This comes from reading the code; it has
not been tested on a Mac.

## 11. Restore and audit-log ownership

**Status: still open** (behaviour to know about).

The log file does not store a vault id. On restore, coffer therefore
decides whose log it is by checking whether any keyed entry verifies under
the restored vault's log keys.
- **Another vault's log.** It is moved aside, and its name and SHA-256 are
  recorded in the restore entry. A new log starts with no warning.
- **This vault's log, verifying.** coffer keeps appending to it.
- **This vault's log, failing verification.** It is quarantined and
  rebased, and `audit verify` warns.

**Residual risk.** If someone re-MACs every entry of this vault's own log,
it looks like a foreign log. It is then moved aside: kept, with its
SHA-256 recorded, but no tamper warning is shown.

`restore --force` never overwrites a file. It moves the existing vault
aside as `vault.coffer.replaced-<time>`, and it refuses a different vault
unless `--replace-different-vault` is given.

**Same-vault `restore --force` (M-new-2).** If the file moved aside is the
same vault as the backup, the restore advances this machine's rollback
counter one step past that file's counter (R20). This machine therefore
refuses to open the moved-aside file again. The restore output says "kept
for inspection; this machine will refuse to open it again". In Plan 1 it
said "(not deleted)", which suggested the file could still be used. Its
items are in the restored vault up to the backup's generation. Changes
made after the backup stay only in the moved-aside file, which this
machine no longer opens. Since Plan 2 (R20) the counter is one per machine,
so a moved-aside file from a different vault (`--replace-different-vault`)
is refused here too: every restore takes the next step of the same counter.

**Restore after hardware loss (Plan 2).** A vault whose header names a
hardware counter that is gone (TPM cleared, NV index undefined, DPAPI
master key lost, Keychain item deleted) is refused with
`hw.ErrHardwareGone`, and the remedy is `coffer restore --force <backup>`
with the recovery key. coffer never re-creates the counter on its own.

## 12. Race detector: Linux only

**Status: partly fixed** (2026-12-14).

**Limit.** The agent is concurrent (locks, gate generations, refusal
limiter, SSH pumps, OS event watchers), and so are the team client,
server and witness. Ruling R11: the Windows build machine has no cgo
toolchain, so `-race` cannot run there.

**Done.** `go test -race -count=1 ./...` (every package) and the end-to-end
suite with race-built `coffer` and `coffer-server` binaries passed in WSL
Ubuntu (go1.25.4, cgo) on 2026-12-14
([verification status](verification-status.md)).

**Still open.** The Windows-only and macOS-only code (Windows Hello,
DPAPI, the Windows event window; the macOS backend) has never run under
`-race`. Plan 3 CI should run `-race` on every OS where cgo is
available.

## 13. Windows file locking

**Status: still open.**

**Limit.** Antivirus scanners, indexers and sync clients briefly open files
that coffer has just written.

**Mitigation.** Renames are retried for up to about 2 seconds on
`ERROR_ACCESS_DENIED` and `ERROR_SHARING_VIOLATION`. A longer hold still
fails the save. The secret is then withheld, or the vault locks without
saving, so a failure never loses audit data. Windows has no directory
fsync, so every rename (the vault, the audit log's companions and the
DPAPI counter file `counter2.dpapi`) is a `MoveFileEx` with
`MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`, which returns only
once the rename is on disk. A counter that is still one step behind the
vault header after a crash is treated as a crashed save and caught up;
one that is further behind is refused as a rollback, and `coffer restore
--force` recovers (§15). A crash can leave `.counter-*.tmp` files behind;
nothing removes them.

**Named-pipe clients that leave at once.** A client that connects to the
agent's pipe, writes a request and disconnects before the agent has
accepted the connection is dropped on purpose: its process may already
be gone and its pid reused, so it cannot be identified safely. coffer's own
clients wait for the answer (`coffer agent stop` included).

## 14. Audit rollback window

**Status: new in Plan 2** (consequence of R20).

**Limit.** Since Plan 2 (ruling R20) the rollback counter steps only at
structural saves: item changes, passphrase, device, recovery-key and key
changes, transfer slots, restore, adoption and vault creation. A save that
only anchors a new audit-log head (every secret use, SSH signature, lock
or unlock entry) writes the file at the same counter value. An attacker
with write access to the data directory can therefore roll the vault file
back to an earlier copy from after the last structural save **and**
truncate `audit.log` to match that copy's log head. The file opens, the
truncated log verifies against the rolled-back anchor, and the audit
entries made since that copy are gone without a warning.

**Bound.** The window ends at the next structural change: its save steps
the counter, and from then on every copy from before it is refused at
open (`ErrRollback`, naming both counter values and the restore remedy).
Entries can be hidden only back to the last structural save, never across
one, and item contents cannot be rolled back at all. One exception: the
file is written before the counter steps, so while a structural save's
counter increment is failing (the save reports an error, the file is at
c+1 and the counter still at c), the copy from before that change is still
accepted. The next open or save that reaches the counter catches it up and
closes this.

**Why (ruling I6, §5).** A hardware counter (TPM NV) wears with every
write and only steps by one, so it cannot follow every audit event.
Advancing it only on structural changes keeps NV writes rare. Anchoring
the log head itself in rollback-protected storage would close the window;
this is not planned yet.

**Mitigation.** A copy of the log kept outside the data directory (log
shipping, backups) shows the hidden entries. Any structural change, such
as a `put`, closes the window.

## 15. Windows rollback counter is a DPAPI file

**Status: new in Plan 2** (ruling R18).

**Limit.** On Windows the machine counter is `counter2.dpapi` in the data
directory (`%APPDATA%\coffer`): a user-scope DPAPI blob
(CryptProtectData, entropy "coffer counter v1") holding the value. It is
reported as `dpapi (software)`. A TPM NV counter was the plan, but Windows
TBS blocks `TPM2_NV_DefineSpace` for standard users (probe result
`TPM_E_COMMAND_BLOCKED`, 0x80280400), and coffer never runs elevated.
- Any process running as the user can delete the file or put back an
  older copy of it, together with an older vault file. The rollback bound
  is therefore the same as the soft counter's (§4).
- What DPAPI adds is narrow: without the user's DPAPI master key nobody
  can forge a new value, and a modified or truncated file is refused,
  never read as 0.
- `CryptUnprotectData` also accepts machine-scope blobs, and the entropy is
  a public constant, so another local account that can write the data
  directory could plant a valid blob. Only the profile's ACL prevents this.
- If the user's DPAPI master key becomes unusable (an administrator
  password *reset* of a local account, or a profile copied to another
  machine), or the file is corrupted, the counter can no longer be read.
  coffer refuses to open the vault and names the remedy: `coffer restore
  --force <backup>` with the recovery key. That restore moves the
  unreadable file aside (`counter2.dpapi.unreadable-<UTC time>`; it is
  never deleted), creates a new counter store with a new store id (§4),
  says so on its output and records it in the restore audit entry. A copy
  of a vault that names the old store id (or a header written before the
  ids) is refused from then on as an older copy (`hw.ErrCounterReplaced`):
  putting the old file back does not revive old vault copies.
- The counter is one per machine, but coffer's file lock covers one vault
  path. Creating the store therefore never replaces an existing file: if
  two coffer processes working on different vaults create it at the same
  moment, the second one fails ("try again") instead of silently replacing
  the first one's store id (audit E-10). Updates of an existing store are
  not serialised across vault paths: two processes stepping the counter at
  the same moment can lose one step, which only widens the rollback window
  of §14 by one.

**Possible upgrade.** A one-time elevated NV define, so that the TPM holds
the counter; not planned yet.

## 16. macOS Keychain counter; macOS code untested

**Status: new in Plan 2.**

**Limit.** On macOS the machine counter is a generic-password Keychain item
(service `coffer-counter`, account `machine`, login keychain), reported as
`keychain (software)`. Keychain items are not hardware-monotonic: a
process running as the user can delete or rewrite the item, with the same
bound as §4. A deleted item makes a vault that names it report the counter
gone (restore with the recovery key). As on Windows (§15) the item carries
a store id, and `coffer restore --force` renames an unreadable item aside
(account `machine.unreadable-<UTC time>`) instead of deleting it.

**The macOS backend has never been compiled or run.** It was written on a
machine without the macOS SDK (`internal/hw/machw`, cgo). Until the user
runs `scripts/mac-test.sh` on a Mac (see [macOS setup](../setup/macos.md)),
no macOS behaviour described here is verified. Known points in that code:
the screen-lock signal comes from polling an undocumented session key
(`CGSSessionScreenIsLocked`); sleep is acknowledged to the OS before the
agent has re-locked (§20); and the Secure Enclave and LocalAuthentication
dialogs are serialised separately, so two coffer dialogs can be on screen
at once.

## 17. Unsigned macOS builds are passphrase-only

**Status: new in Plan 2** (ruling T10; fixed by the signed `.app` in Plan 3).

**Limit.** A persistent Secure Enclave key needs a signed application with
the `keychain-access-groups` entitlement. An unsigned build (every build
until Plan 3) gets `errSecMissingEntitlement` when it tries to create one.
coffer then falls back to the passphrase-only device slot (§2), records the
fallback in `coffer status` and the `init` audit entry, and never uses a
process-lifetime key (which would make the vault unopenable after a
restart). A build without cgo (`CGO_ENABLED=0`) is passphrase-only with the
soft counter as well.

**Mitigation.** Once a signed build is installed, `coffer device upgrade`
moves the vault to the Secure Enclave.

## 18. fprintd and the PIN are presence only

**Status: new in Plan 2.**

**Limit.** On Linux, a fingerprint match (fprintd) and the TPM-checked PIN
confirm that a person is present. Neither holds or releases key material:
the vault's device key is the TPM sealed object, opened with the
passphrase. A fingerprint match is a yes/no answer from the fprintd system
service, which coffer trusts.
- **Session.** fprintd is asked only if coffer's own logind session (or the
  user's display session) is active, local and of type x11, wayland or
  tty. The requester's session is not checked (no requester PID reaches
  the presence check), so a process of the same user logged in over SSH
  can make the fingerprint prompt appear locally; the local user must
  still touch the reader.
- **Timeout.** A fingerprint prompt not answered within 60 seconds counts
  as denied (no fallback to the PIN); the user retries.
- **The PIN file is not bound to the user.** The PIN object
  (`presence-pin.tpm2` in the data directory) is a TPM sealed object in a
  user-writable file. `coffer device pin` requires the current vault
  passphrase and a presence confirmation, but a same-user process can
  replace the file with one for a PIN it knows. The TPM's
  dictionary-attack lockout limits guessing of a PIN (subject to the same
  lockoutAuth caveat as §2); it does not prove whose PIN it is.
- A cancelled confirmation can leave its pinentry dialog on screen until
  it times out (60 seconds); its answer is then discarded.

**Mitigation.** Presence is one factor of several: a secret is released
only by an agent whose vault was unlocked with the passphrase, every
decision is audited, and same-user malware is outside the threat model's
boundary anyway (§7).

## 19. Windows Hello strength is inferred

(For the Linux counterpart, see §23.)

**Status: new in Plan 2** (ruling T8).

**Limit.** coffer reports the `windows-hello` backend as `hardware` when
the TPM Base Services report a TPM 2.0 and the Windows Hello key storage
provider reports a hardware implementation. NCrypt gives no per-key
signal: Windows Hello creates keys in the TPM when one is usable, but can
fall back to software keys unless the "use a hardware security device"
policy is set. coffer does not request TPM key attestation, so on such a
machine `hardware` may be claimed for a software key.

**Mitigation.** Organisations that need the guarantee set the Windows Hello
for Business policy `RequireSecurityDevice`. Key attestation is a possible
Plan 3 addition.

## 20. Gaps in re-lock on screen lock and sleep

**Status: new in Plan 2.**

**Limit.** The agent locks the vault (a keyed `lock` audit entry with
method `screen-lock` or `sleep`) when the OS reports a screen lock or an
imminent sleep. It can miss them:
- **Windows connected standby.** On a Modern Standby machine that goes to
  connected standby without suspending, no suspend message is sent. The
  session lock that normally comes with screen-off is then the only signal,
  and whether that happens depends on the user's sign-in-on-wake setting.
  Fast user switching and remote-desktop disconnects are not treated as a
  lock.
- **Stopped watchers fail closed.** Any process on the same desktop can
  close the Windows watcher's hidden window (WM_CLOSE / WM_QUIT); at logon
  the session-notification registration can also give up after 2 minutes;
  on Linux a subscription can end, or fail to be renewed after logind
  restarts. In each case the event channel closes, and the agent locks the
  vault with a keyed `lock` entry `lock-events-lost` (an unkeyed entry
  `lock-events-lost (vault already locked)` if it was locked). From then
  on `coffer status` shows "lock events: not watched any more" and every
  unlock entry records it under `fallbacks:`; screen lock and sleep are not
  watched again until the agent restarts (`coffer agent stop`). So an
  attacker on the desktop can force a re-lock, but cannot silently switch
  re-locking off. If the event source cannot be started at all, the agent
  prints a `WARNING: lock events: not watched` line and `coffer status`
  shows it as a `fallback:` line. Stopping the Windows watcher gives up
  after 5 seconds (with an error in agent.log) if its thread does not take
  the stop message, so a flood of window messages cannot hang the agent's
  exit.
- **What Linux watches** (audit D-01, D-03). From logind's unique bus
  name only: `Session.Lock` of coffer's session (`loginctl lock-session`);
  the session's `LockedHint` becoming true (how GNOME, KDE and most
  desktops report their own lock: Super+L, idle lock, lid close); its
  `Active` becoming false (a switch to another session or VT); the removal
  of coffer's session (logout); and `PrepareForSleep(true)`. The session
  is resolved again on every `SessionNew` of coffer's user and on the
  removal of the watched session, failing closed: moving off a watched
  session, a newly watched session that is already locked, and a
  resolution that fails while a session is watched (the old subscriptions
  are kept) all re-lock. So does a `LockedHint` or `Active` that has to be
  read again from logind (only invalidated in a change, a newly watched
  session, a restarted logind) and cannot be read (V-CDE-03). A desktop whose locker neither calls logind's
  `Lock` nor sets `LockedHint` is not seen (only the idle timeout then
  applies). Without any session of coffer's user, only sleep and new
  sessions are watched.
- **Linux sleep is not delayed** (audit D-02, declined). logind starts a
  suspend or hibernation at once after `PrepareForSleep(true)` unless a
  client holds a `delay` inhibitor lock, and that lock is a unix file
  descriptor returned by `Manager.Inhibit`. coffer's D-Bus client never
  negotiates fd passing (any bus peer could then push descriptors at it),
  and releasing the lock only after the re-lock has been audited would
  need an acknowledgement from the agent that the lock-event interface
  (`hw.Events`, a plain channel) does not have. So the agent's re-lock
  races the freezing of user processes: the machine can suspend, or write
  a hibernation image, while the vault is still unlocked, and `mlock` does
  not keep pages out of a hibernation image. Mitigations: an encrypted
  swap/hibernation device, or locking the screen (which re-locks the
  vault) before closing the lid. Fixing it needs fd passing for the one
  Inhibit reply plus an agent acknowledgement; not planned yet.
- **Events during an unlock.** A lock event that arrives while an unlock
  is opening the vault (key derivation, a device prompt) makes that unlock
  fail (`unlock-failed`, decision `locked`); the user unlocks again.
- **Windows sleep is not delayed** (audit E-06, declined). The watcher
  window answers `PBT_APMSUSPEND` at once after queuing the event, so
  Windows may suspend before the agent's goroutine has closed the vault:
  the keys can stay in RAM through the sleep, and the keyed `sleep` lock
  entry is written after resume. Holding the suspend until the vault is
  closed needs an acknowledgement from the agent, which the lock-event
  interface (`hw.Events`, a plain channel) does not have; the same gap is
  declined for Linux above. Mitigation: lock the screen (Win+L, which
  re-locks the vault) before closing the lid; BitLocker protects a
  hibernation image.
- **Windows logon gap** (audit E-08, declined). When the agent starts
  before Remote Desktop Services is ready (an agent started early at
  logon), the session-notification registration is retried once a second
  for up to 2 minutes; screen locks in that window are not seen, and
  `coffer status` does not say so. Blocking the watcher's start for up to
  2 minutes would hold up the agent itself (a client waits 10 seconds for
  an auto-started agent), and reporting the state needs an agent change.
  The gap exists only while RDS starts; the idle timeout still applies.
- **macOS** (untested, §16): sleep is acknowledged to the OS right away, so
  the machine may sleep before the agent has re-locked; screen lock is
  detected by polling every 2 seconds.
- Duplicate events are possible (they lock twice, harmlessly).

**Mitigation.** The idle timeout still locks the vault. Every lock that
happens is a keyed audit entry, so an auditor can see whether re-locks
occurred.

## 21. Linux NV counter: operational effects

**Status: new in Plan 2.**

- **One counter per user.** All vaults of a user (any `COFFER_HOME`) share
  the user's NV index. Setting it up from one vault (`init`, `restore`, an
  adopted transfer, or `coffer device upgrade` in another data directory)
  makes every other vault of that user that is still on the soft counter
  unopenable: it is refused as "an older copy", although it may be
  current. Recovery is `coffer restore --force <backup>`. The spec allows
  one vault per machine (§3 of the design).
- **Indices are not reclaimed.** A user who re-initialises keeps their
  index; there are 4096 slots in coffer's block.
- **Availability.** On Linux every open of a soft-guarded vault reads the
  TPM to check whether the user's index exists. A transient TPM error makes
  the open fail ("read counter") rather than open unchecked.
- **A counter probe that fails once.** If the user's index exists but this
  one process cannot reach the TPM (a transient error, the session not yet
  in group `tss`), the selection falls back to the soft counter with a
  `fallback:` note, and `coffer init`, `coffer restore` or `coffer
  enroll-complete` then write a soft-guarded vault. The next process that reaches
  the TPM refuses that vault as "an older copy". Repeating the operation
  with the TPM reachable recovers. (Final-review M1; refusing these
  commands on a failed probe needs the selection to tell "no TPM" from a
  transient failure on every platform, and was not done.)
- **Retirement held in memory.** After `coffer device upgrade`, the final
  step of the soft counter is retried by every save until it succeeds, but
  only while the agent runs; a pending step is lost on exit and its later
  outcome is not audited. This does not weaken the check: soft files are
  refused anyway once the user's index exists.

## 22. Smaller gaps in messages and audit

**Status: new in Plan 2.**

- **Lockout and an unusable device are reported as such.** A hardware
  lockout (TPM dictionary-attack lockout, Windows Hello lockout, the
  presence PIN) reaches the client as "locked out" with the wait when it is
  known, exits with code 6, and is audited with decision `lockout`. An
  unlock whose device backend cannot be used says so ("device
  unavailable", decision `device-unavailable`) rather than blaming a
  missing terminal. Every refused `passwd` (lockout, device error, a slot
  changed meanwhile) is on record.
- **Every CLI command builds the platform selection.** The CLI computes
  the full backend selection before it dials the agent; on Linux that can
  start fprintd through D-Bus activation on every `coffer get`, even with an
  agent running (final-review M4; a performance and noise issue, not a
  security one; not changed).
- **A tampered TPM handle reads as "TPM cleared".** The device slot's
  handle comes from the unauthenticated header. A modified handle and a
  really cleared TPM give the same "hardware gone" error and restore
  advice; coffer never deletes or re-enrolls anything because of it.
- **Tampered passphrase-KDF parameters** (audit finding A-04). The
  Argon2id parameters and salt in the header are used before anything is
  authenticated, because they derive the key. They are bounded to at most
  1 GiB of memory, 8 passes and 16 lanes (coffer writes 256 MiB, 3, 4), so
  an edit cannot make an unlock allocate gigabytes or run for minutes; it
  can still make an unlock slower, up to those bounds. On `tpm2-linux` a
  changed salt (or any parameter) makes the correct passphrase derive a
  wrong authValue: the TPM refuses it, the user is told "wrong
  passphrase", and every such attempt counts toward the chip-wide
  dictionary-attack lockout (below). The edit needs write access to the
  vault file; restoring the file from a backup undoes it.
- **Key operations need the current passphrase** (audit B-02). `passwd`
  and `rotate-recovery` send the current vault passphrase, which the
  agent checks before the presence prompt (a wrong one is `denied` and
  counts toward the passphrase lockout). On `tpm2-linux` this check is a
  TPM authorization, so wrong entries also count toward the chip-wide
  dictionary-attack lockout. `passwd` therefore asks the device backend
  once more (one more Windows Hello or Secure Enclave dialog). `enroll-
  approve`'s wire format is unchanged: it is confirmed by presence and
  the device fingerprint the user compares.
- **Passphrase presence** (audit P3). Where no OS presence method is
  available, the agent's terminal fallback asks for the vault passphrase
  (echo off, at most 3 attempts, then `denied`) instead of a y/N answer;
  it fails closed (`unavailable`) when the vault is locked. Details and
  the residual risk: §1.
- **Exit codes of `coffer run`** (audit C-10). `coffer run` passes the
  command's exit code through, so its own failures use 125 (coffer
  failed: denied, locked, no such item, usage; the message says which),
  126 (the command cannot be run) and 127 (not found), as env(1) does.
  A command that itself exits 125 to 127 is still ambiguous. `coffer
  help` lists all exit codes.
- **Several dialogs for one change.** `passwd` and `coffer device upgrade`
  show the named presence confirmation and then the backend's own key
  prompts (Windows Hello, Secure Enclave: creating the new key and using
  it): two or more OS dialogs for one approved change.
- **Lockout is chip-wide on the TPM.** Wrong passphrases for a `tpm2-linux`
  vault and wrong presence PINs count toward the same TPM dictionary-attack
  lockout, which other TPM users on the machine share; the messages say so
  and do not blame either one (audit D-08). After the lockout coffer says
  how long to wait; nothing can be retried before that. A TPM whose
  `MAX_AUTH_FAIL` is 0 refuses every DA-protected object for good: coffer
  says that no wait helps (a TPM administrator must change the DA
  parameters) and does not ask for a PIN it cannot check. A TPM with a
  lockout interval of 0 has DA disabled and is never reported as locked
  out.

## 23. Linux "hardware" means any TPM, including a virtual one

**Status: new in Plan 2.**

**Limit.** On Linux, coffer reports the `tpm2-linux` device key and the
`tpm-nv` counter as `hardware` whenever a TPM 2.0 answers at
`/dev/tpmrm0`. It does not tell a discrete TPM from a firmware TPM, a
hypervisor's virtual TPM or swtpm running for a VM, and it requests no
attestation. A virtual TPM's state lives in files of the host: whoever
controls the host or the VM's snapshots can copy it, and restoring a
snapshot rolls back the NV counter together with the vault file, so the
rollback protection (§4) is only as strong as the control of the VM's
snapshots. The device key also depends on the TPM's own DA and lockout
configuration (§2). Detecting a virtual TPM is not attempted. Nor is the
TPM itself authenticated: coffer trusts the storage key the TPM (or
whatever answers on its bus) returns, so an active bus interposer can
forge NV counter responses and probe the passphrase (§2, §4; audit D-07).

**Mitigation.** Treat `hardware` on a virtual machine as "software
controlled by the hypervisor administrator". The manufacturer is visible
with `tpm2_getcap properties-fixed` (TPM_PT_MANUFACTURER). Attestation of
the TPM is a possible later addition; the Windows counterpart (an inferred
`hardware` label) is §19.

## 24. Interrupted counter move

**Status: new in Plan 2** (final-review I2).

**What happens.** `coffer device upgrade` moves a vault guarded by the soft
counter to the machine counter (DPAPI, Keychain or TPM NV), and moves the
device slot to the hardware key if needed. The steps run in this order:
1. The new device key is enrolled.
2. The new counter is set up (a DPAPI or Keychain store with a new store
   id, or the user's NV index).
3. A save under the soft counter records the move in the header, as
   `counter_move` = `<counter kind>@<the new counter's value>`.
4. The vault is written under the new counter, which then steps.
5. The soft counter is retired (§4).

`coffer restore` follows the same order: device key, then counter, then
the write. A cancelled enrollment prompt therefore leaves the live vault
and its counter untouched.

**If it stops part-way.**
- The rebasing write (step 4) can fail, or the machine can crash after
  step 3. The file that records the move still opens under the soft
  counter, but only while the new counter is still at the recorded value.
- The agent keeps the vault unlocked on the earlier counter. It writes a
  `device-upgrade` entry with decision `incomplete` and asks the user to
  run `coffer device upgrade` again. Until then, every unlock entry says
  "an earlier move to the … counter did not complete".
- Once a move has completed and the new counter has moved on, a copy of
  the recording file is refused as an older copy. A move record without a
  value is never accepted.

**Residuals.**
- While a move is pending the vault is guarded only by the soft counter,
  as before the move started (§4).
- A failure after step 2 but before step 3 moves a DPAPI or Keychain store
  that this save just created aside again (best effort).
- A crash in that window, or any failure after a TPM NV index was set up,
  leaves a soft-guarded file without a record. Because the new counter
  exists, that file is refused as an older copy, as in §21. `coffer restore
  --force` recovers.

## 25. Recovery-key rotation and older backups

**Status: behaviour to know** (audit finding A-01).

**What rotation does.** `coffer rotate-recovery` makes a new recovery key
and also rekeys the vault, as `coffer rekey` does: a new vault data key
(VDK) and a new audit-log key, every item secret re-sealed, the device and
recovery slots wrapped anew, pending transfer slots dropped, and a
rollback-counter checkpoint. The audit log is handed over to the new log
key as for `rekey` (a `log-key-rotated` entry under the old key).

**Why.** A backup (and a transfer file) is the vault body sealed under the
VDK, with the VDK wrapped to the recovery key's public key and the file
signed with a key derived from the recovery key. Before this fix, rotation
only re-wrapped the same VDK: the old recovery key plus any older backup
gave the VDK, and with it every later vault file and backup.

**Residual risk.** Rotation cannot reach files that already exist.
Backups made before this rotation still open with the old recovery key
only, and expose the secrets as they were at that time, so destroy them or
guard them like the old key, and make a new backup now; the new key cannot
restore them, and nothing saved from now on can be read with the old key.

**If the requester goes away** (verification finding V-AB-02). A client
that disconnects after approving but before the rotation starts gets
nothing rotated (audited `denied`, decision `cancelled`). If it
disconnects after the rotation is saved, the rotation stands and the
audit entry reads `rotated; key not delivered (requester gone)`: the vault
then has a recovery key nobody holds, so run `coffer rotate-recovery`
again. A disconnect in the last moment, after that entry is written and
before the answer is sent, is not detected. If the audit-log hand-off
fails after the rotation is saved, the vault is locked, the rotation is
recorded (unkeyed) as in effect together with the hand-off error, and the
next unlock completes the hand-off.

## 26. SSH session binding, forwarding and grace

**Status: new in audit F-B (P5); grace keyed on the host key since the
verification round (V-AB-01).**

The SSH agent implements OpenSSH's `session-bind@openssh.com` extension
(OpenSSH 8.9 and later send it on every connection). The agent checks the
host key's signature over the session id and records, per connection,
the host key and whether the connection is forwarded.

- **Grace needs a binding.** A grace window applies only to a connection
  with at least one valid session binding where no binding is forwarded.
  A connection that stays unbound (an older `ssh`, `ssh-add`, any other
  client) is never graced: every signature is confirmed, and the prompt
  reads `ssh sign (host unknown)`.
- **Grace is per destination host key.** A grace grant is keyed on (item,
  requester executable, action, bound host key fingerprint). Approving a
  signature for host A never lets a connection bound to host B sign
  silently, and the prompt that earns a grant names the host key it
  covers.
- **Forwarding detection needs OpenSSH 8.9 or later on the local
  machine.** Only the *local* `ssh` adds the forwarding binding to a
  forwarded agent channel. With an older local client (for example
  Windows 10 inbox OpenSSH 8.1, Ubuntu 20.04, Debian 11, RHEL 8, macOS
  12), a forwarded connection arrives unbound, and the far end can then
  bind it itself, without the forwarding flag, to any host key it holds
  or can get a signature from. Coffer cannot tell that binding from a
  local one: it is treated as a direct connection to that host key. The
  far end then gets at most the grace of that one host key: the first
  signature is prompted ("ssh sign to host SHA256:..." with no
  FORWARDED), and once the user approves it, later signatures for that
  host key, also over other connections, are silent for the grace window.
  Use a local OpenSSH 8.9 or later with `ssh -A`, or keep forwarded keys
  on policy `confirm`.
- **Forwarded use always prompts**, and the prompt and audit entry name
  the destination host key fingerprint (`FORWARDED ssh sign to host
  SHA256:...`).
- **An invalid binding** (bad signature, a second binding after an
  authentication binding, a session id bound to another key, more than 16
  bindings) refuses every later signature on that connection, audited as
  `bad-session-bind`.
- **Destination restrictions are refused.** Keys cannot be added to the
  agent at all, and the `restrict-destination-v00@openssh.com` constraint
  is answered with SSH_AGENT_FAILURE, so a user who relies on `ssh-add -h`
  is told it is not supported rather than getting an unrestricted key.
- **Only signing reaches the protocol library.** Requests other than
  listing keys, signing and extensions are answered with failure before
  they are parsed (audit B-11).

**Residual.** The binding proves which server a connection is
authenticating to, not which local program sent the request (§7), and
with a pre-8.9 local client it does not prove that the connection is
local (see above). A
forwarding chain shows only the last hop's host key. On Windows the
well-known pipe owner is checked when the agent cannot take it (audit
B-15), but `ssh.exe` does not check it itself.

## 27. Agent findings declined or partly fixed (audit B)

**Status: new in audit F-B.**

- **Windows SSH pipe squatting** (B-15, partly fixed). If another
  process holds `\\.\pipe\openssh-ssh-agent`, coffer cannot take it
  (an auto-started agent then runs without SSH). The agent now reads the
  pipe's owner. Only the user, LocalSystem and the OpenSSH agent
  service's own SID (`S-1-5-80-2277354432-...`) are expected. An owner
  of Administrators (the default for objects the OpenSSH service creates,
  but also for any elevated process) is reported as a warning naming it;
  any other owner (another user, LocalService, NetworkService, any other
  service) or an unreadable owner is reported as foreign. The warning
  goes to `agent.log`, `coffer status` and every unlock entry.
  coffer cannot stop `ssh.exe` from using a squatted pipe.
- **Unix socket replacement** (B-13). Fixed with a lock file next to the
  socket (`<socket>.lock`, flock); on Unix systems without flock
  (Solaris, AIX) the liveness check alone decides, with its race.

## 28. Clipboard history, sync and managers

**Status: new in audit F-C** (finding C-02).

`coffer copy` puts the secret on the system clipboard and clears it after
30 seconds. Ctrl-C, closing the terminal (SIGHUP; on Windows the console
close event) or SIGTERM clears it at once, if it still holds the secret
(audit C-06). If the `coffer copy` process is killed outright (SIGKILL,
Task Manager), or the machine loses power, the secret stays on the
clipboard until something else is copied. What else can keep a copy
depends on the OS:
- **Windows: fixed.** In the same clipboard session as the text, coffer
  places the registered formats `ExcludeClipboardContentFromMonitorProcessing`,
  `CanIncludeInClipboardHistory` (DWORD 0) and `CanUploadToCloudClipboard`
  (DWORD 0) (Microsoft Learn, "Clipboard Formats"). Windows clipboard
  history (Win+V) and Cloud Clipboard then skip the item. If a marker
  cannot be set, nothing is copied. Third-party clipboard tools honour
  these formats only if they choose to.
- **macOS: open.** coffer uses `pbcopy`, which cannot mark the item
  `org.nspasteboard.ConcealedType` or `TransientType`, or keep it off
  Universal Clipboard. A clipboard manager may record the secret, and with
  Handoff on, it reaches the user's other Apple devices. Doing this needs
  `NSPasteboard` from a cgo build (Plan 3); until then, prefer `coffer get`
  or `coffer run`, or turn Handoff off.
- **Linux: open.** `xclip` and `wl-copy` offer one MIME type per call, so
  coffer cannot add `x-kde-passwordManagerHint=secret` next to the text.
  Klipper, GPaste and similar managers may record the secret. Exclude
  coffer in the manager's settings or prefer `coffer get` / `coffer run`.

Everywhere, every program of the user can read the clipboard while the
secret is on it.

## 29. Recovery key output

**Status: new in audit F-C** (finding C-07).

`coffer init` and `coffer rotate-recovery` print the recovery key only to
a terminal. When standard output is not a terminal (`> file`, `| tee`,
CI logs), they refuse before anything is created or rotated, unless
`--recovery-key-out FILE` names a new file outside the data directory;
the key is then written there with mode 0600 (created exclusively, never
over an existing file or link) and not printed. On Windows the file gets
its own protected DACL with one entry, full access for the user
(V-CDE-02), so a shared or synced folder's ACL is not inherited. Delete
that file once the key is written down.

**Residual.** A terminal that records its output (`script(1)`, terminal
session logging, a scroll-back buffer saved to disk, screen sharing) still
keeps the key; coffer cannot detect that. A synced folder (OneDrive and
the like) still uploads the file whatever its ACL: write it to a local
folder.

## 30. git credential helper: item paths

*Status: fixed for path matching (audit C-20); the host-only default of
git remains.*

`coffer git-credential get` matches an item's `url` host, port and scheme
exactly. An item url with a path (`https://git.corp.example/team`) answers
only requests under that path, at a `/` boundary (a trailing `.git` is
ignored), and the longest matching path wins. Git sends the path only with
`credential.useHttpPath`; without it, when several items for the host
differ by path, coffer answers nothing and prints a hint to set it, rather
than guess which repository's token git should get. With one candidate it
answers as before, so a single per-host token keeps working.

## 31. CLI findings declined or partly fixed (audit C)

- **Look-alike characters in prompts (C-15, declined in part).** Presence
  prompts and audit lines now turn invisible letters (Hangul fillers, the
  braille blank) and stray or stacked combining marks into `?`. They do
  not map look-alike letters from other scripts (Cyrillic `а` for Latin
  `a`, and the like): an item or requester name may legitimately be in any
  script, and a confusables table would be large and still incomplete. A
  name that mixes scripts to look like another one is shown as written.
  The item name is not quoted in the prompt (the prompt format
  `coffer: <reason> <item> for <requester>` is fixed by the agent's
  rules), and names are not rejected at `add`/`put` either: an existing
  vault may hold such names, and refusing them would not change how an
  older name is shown. **Residual:** an item named
  `deploy-key for git.exe` is shown as
  `coffer: open deploy-key for git.exe for <real requester>`. The real
  requester, which the agent fills in, is always the **last** `for`
  part of the line: read the prompt to its end. Invisible padding that
  could push it out of sight is now shown as `?`.
- **Passphrase strength (C-04, partly).** New passphrases need at least 12
  characters (§2). There is no strength estimator, and a passphrase-only
  vault has no stricter minimum.
- **Clipboard on macOS and Linux (C-02, open).** §28.

## 32. Windows Hello and macOS backend findings declined or partly fixed (audit E)

**Status: new in audit F-E.**

- **Windows sleep and the logon gap (E-06, E-08, declined).** See §20.
- **Abandoned Windows Hello prompt (E-04, partly).** NCrypt calls cannot
  be cancelled. When a command gives up waiting for a confirmation, the
  agent destroys the prompt's owner window, but whether Windows then
  closes the dialog is not measured; until NCryptDecrypt returns, an
  unlock or enrollment waits at most 60 seconds and then fails with
  "another Windows Hello prompt of the coffer agent is still open".
- **Prompt focus (E-05).** The agent no longer lets every process take the
  foreground (`AllowSetForegroundWindow(ASFW_ANY)`). Only the coffer client
  allows the agent's own process. Whether the Windows Hello dialog still
  comes to the front without that grant is checked on real hardware; if it
  does not, Windows shows it without focus and flashes its taskbar button.
- **What "Windows Hello unavailable" covers (E-03).** Only an unusable
  Windows Hello (provider missing, device not ready, PIN change required,
  a Remote Desktop session) is reported as unavailable, the condition for
  which the CLI may offer a passphrase-only vault (with consent, §2). Other
  NCrypt faults are plain errors. A presence confirmation still reports any
  failure as "presence unavailable" (it fails closed: nothing is revealed).
- **macOS fixes untested (E-11 to E-14).** The lock-event pipe, the power
  watcher's shutdown order, the Secure Enclave key cleanup and probe, and
  the Keychain move-aside name were changed without a Mac (§16):
  `scripts/mac-test.sh` compiles and runs them.

## 33. Item lock replay by a VDK holder

**Status: new in items v2** (accepted residual, spec Q8).

**Limit.** An item lock's salt, `lockVersion` and blob live inside the
vault body, which is sealed under the VDK. The blob's AAD binds the vault
ID, the item ID and `lockVersion`, so a blob cannot be moved to another
item or vault. But nothing outside the VDK records which `lockVersion` is
current. Someone who holds the VDK (for example from the memory of an
unlocked agent) and a copy of an older vault file can put the older salt and
blob back together. The older lock password then opens the item again.

**What this means.** Changing a lock password that has leaked does not
protect the item against an attacker who already has both the VDK and the
old blob. The new password protects only blobs the attacker does not have.
Anchoring the version outside the VDK would need a hardware monotonic
counter per item; this release does not add one. Backups and transfer files
carry old blobs by design (they are the vault body sealed under the VDK), so
rotating a leaked item lock password does not reach them either (see §25 for
the same effect on the recovery key).

**What reduces it.** The whole-file rollback counter (§4, §15, §16) refuses
an older vault file on this machine, and the replay needs the VDK, which an
attacker normally gets only from a running, unlocked agent.

## 34. Item-lock guessing

**Status: new in items v2.**

**Through coffer.**
- Every guess needs a presence gesture first (spec Q5), then the lock
  password. A wrong password after an approved gesture writes two entries:
  the presence approval and a `lock-failed`.
- Failures are counted **per item, in the agent's memory**. The wait before
  the next try doubles from 1 s (1, 2, 4, ... 256 s). The 10th failure in a
  row blocks the item until the vault is unlocked again with the
  passphrase. The longest wait that can actually happen is therefore 256 s;
  the 15 minute cap in the design (spec section 6) is never reached.
- The counter resets on a successful lock password, on an unlock with the
  passphrase, and when the agent restarts (it is not stored anywhere). Someone
  who can restart the agent and pass its presence gestures can therefore
  start the count over; each guess still costs a gesture and is audited.
- A request in backoff or blocked is refused before any prompt and exits
  with code 6 (`coffer help`: "item lock backoff or block").
- Those refusals are audited like other refusals before a prompt: they are
  rate-limited and unkeyed (§8, §37), so a burst is written once and the
  rest only counted ("+N similar suppressed"), not recorded one by one.
- A lock password is at most 1024 bytes. A longer one is refused as a bad
  request before any prompt, on every path (reveal, copy, TOTP, edits and
  item-lock ops): it costs no gesture and is not counted as a failure.

**Offline.** Someone who holds the VDK (see §33) and the blob can guess
without coffer. The only bound is the cost of Argon2id with t=4, m=256 MiB,
p=4 per guess. That is much higher than the vault KDF, but a short or common
lock password still falls to a determined attacker with enough memory and
time. The minimum is 12 characters.

**No check against the vault passphrase (Q2, Q9).** The agent does not keep
the passphrase, and testing a candidate against the device slot would raise
hardware prompts or count toward the TPM lockout. A stored verifier would be
a new offline guessing target. So a user can set the item lock password to
the vault passphrase; the prompt tells them not to. There is also no history
of older lock passwords, so an old one can be reused.

**Memory.** Argon2id's 256 MiB working memory is allocated inside
`golang.org/x/crypto/argon2`. coffer cannot wipe it (see §6). Only one
item-lock derivation runs at a time per agent, and the key and password
buffers that coffer holds are wiped after the operation.

## 35. No escrow for item lock passwords

**Status: new in items v2** (by design).

**Limit.** There is no copy of an item lock key or password, and no
recovery path: not the vault passphrase, the recovery key, a backup or
coffer itself can open a locked field. If the lock password is forgotten,
the locked fields are lost. That includes copies in older backups and in
transfer files, which hold the same blob. The user types `I understand`
every time a lock is set or changed, and `add` of a type with locked fields
asks for it too.

**Deleting needs no lock password.** Deleting an item with an item lock
needs a presence gesture only, like deleting any other item: an item whose
lock password is forgotten must stay deletable. The lock protects the
locked values from being read, not the item from being deleted. One
gesture therefore destroys its locked fields for good (only backups still
hold them, under the same lock). The prompt says `DELETE <type> item with
item lock`, so the gesture is not given blind. Changing or removing one
locked field through an edit, by contrast, needs the lock password.

**What reduces it.** Nothing, on purpose: any escrow would let someone other
than the password holder open the item. Keep the password in another
password manager or on paper, and keep it **different from the vault
passphrase** (a lost vault passphrase is recovered with the recovery key;
a lost lock password is not).

## 36. Locked items are not usable by SSH or git

**Status: new in items v2** (by design, spec Q1).

**Limit.** A `locked` field is released only through the control socket,
because only there can the lock password travel. The SSH agent socket and
the git credential helper have no password channel, so:
- an `ssh-key` item whose private key is `locked` is not offered as an SSH
  identity, and a signature asked for it by fingerprint is refused;
- a `login` item whose password is `locked` is not returned to git, and
  items that are not `login` or `api-token` are refused for git before any
  prompt.

Both refusals are audited, and `coffer status` and `show` say why the item
is unavailable. A one-use unlock from the desktop app is a question for
project 2.

**Grace.** Grace stays as before (§26): it applies only to session-bound SSH
signatures of `ssh-key` items whose private key is `secret`. A `locked`
field never gets grace, and neither does any other use of a `locked` field:
every reveal, copy or TOTP code of one needs a fresh presence gesture and the
lock password.

**Plain fields are not prompted.** A `plain` field, including a `plain`
TOTP seed, is released with no presence prompt and writes **no audit
entry**: its value is already shown by `show` and in lists. History therefore
lists releases of `secret` and `locked` fields only. A user who wants every
release of a field audited keeps it at `secret` or `locked`.

**Pre-prompt checks.** Requests that are certain to fail are refused before
the prompt (so users are not trained to approve blindly). For `secret` and
`locked` values these checks judge the field's **kind** only, never the
value, so that a refusal cannot serve as an oracle for a value. One
consequence: changing the type of a `secret` field to a kind that is not at
least as permissive as the old one (for example to `email`, `url` or `pin`)
is refused before the prompt even when the stored value would fit.

## 37. History reach

**Status: new in items v2.**

`coffer history` reads the verified audit chain for one item ID (so it
survives renames and works for a deleted item's ID). Its reach is limited:

- **Other machines.** The audit log is per machine. Events on other machines
  that hold a copy of the vault are out of reach. History marks this only
  where the log shows it: a restored or adopted vault (a restore or
  enroll-complete entry) gets a gap marker for the time before. A machine
  that merely holds a copy gets no marker.
- **Side logs that do not verify are not shown.** The current log is read
  after verification. A side log (`.tampered-*`, `.before-restore-*`,
  `.previous-*`) is shown only if its SHA-256 equals one recorded in a
  **keyed** entry of the current log: a log-rebased entry (anywhere in the
  log), or a restore or enroll entry that starts the log (entry 1, or the one
  right after a quarantine marker and its rebase entry). The log-quarantined
  entry itself anchors nothing. Otherwise history shows a gap marker naming the file
  and the reason, and shows none of its entries. Several unanchored side
  logs are collapsed into one marker with their count. There is no
  transitive anchoring: a side log that is only anchored by another side
  log is not shown.
- **Unkeyed entries are listed apart.** Only entries written under the log
  key are shown as verified. Unkeyed entries of an item are refusals
  written while the vault was locked (§8) or before any prompt while it was
  unlocked (for example the item-lock backoff and block refusals of §34);
  verification rejects any other unkeyed item entry (§8). They are never
  shown as verified, even after a later keyed entry seals them: the seal
  stops later edits, it does not say who wrote them. They follow a gap
  marker, are labelled unverified (those a keyed entry follows are also
  marked sealed, in a group of their own), are listed after the log's
  verified events rather than in time order, and have their own bounded share
  of the output, so they cannot push verified events out. The marker counts
  all of them, also those beyond the share.
- **Side-log reads are capped.** At most 256 MiB of one side log is read; a
  larger one is reported as a gap. One history request reads at most 1 GiB
  from all side logs together (an anchored side log is read twice and
  counts twice), so copies or hard links of a large file cannot multiply
  the per-file cap; side logs left unread then are named by a gap marker.
- **Oversized entries are clipped.** Readers accept lines of up to 1 MiB,
  but the agent writes text fields of at most 4 KiB. History keeps at most
  that much of each text field of an event (marked `…[truncated]`), so
  forged oversized lines cannot inflate the agent's memory or the answer.
- **Only regular files are read.** The log and side logs are opened only if
  they are regular files, never through a symlink, and never waiting on a
  FIFO. A FIFO, device or directory at the log path makes history,
  `audit show`, `audit verify` and unlock fail with an error instead of
  hanging the agent.
- **A large log makes history slow, never locking.** The audit log has no
  size cap, and any process of the same user can grow it (unkeyed entries
  that name no item verify, §8). History and `audit verify` read the whole
  log, so their time grows with it. They read it outside the agent's lock:
  under the lock they only open the log and note its size, copy the log
  keys and head, and then read just that prefix (entries appended
  meanwhile are not read). A lock (screen lock, sleep, idle, `coffer lock`,
  shutdown) therefore takes effect at once whatever the log's size; a read
  under way stops at its next block, answers "locked" and wipes its copies
  of the keys. One such read runs at a time: another history or verify
  request meanwhile is refused at once as "busy" (not queued, and not
  audited, as it reads and releases nothing). Unlock also reads the whole
  log (to check and seal it), also outside the agent's lock and before the
  vault is usable; a lock request stops it and refuses the unlock, and the
  opened vault is closed before anything else is written. Once the old log
  has been moved aside (quarantine), a lock request alone does not stop the
  unlock from starting the new log; that new log is read only up to 64 KiB
  (it holds a few entries), and a larger file found there makes the unlock
  fail. But a lock wipes the vault being unlocked at once (§41): then the
  new log is not anchored and the unlock is refused. The agent keeps its
  own record of that move (in memory: the side file's name and SHA-256 and
  the vault head). At the next unlock, if the log is still exactly that
  new, never-anchored log (no keyed entry but its own rebase), the vault
  head is unchanged and the first side file is still there with that
  SHA-256, the new log is moved aside too and the log is rebased on the
  FIRST side file, which so keeps its anchor and its history. The
  identity is never taken from the log itself (its first entry is not
  keyed): a planted log is quarantined as usual. After an agent restart the
  record is gone: the next unlock then rebases on the second side file and
  the first one is reported by history as not anchored. Every move is
  noted in agent.log at once and reported by the next successful unlock
  (the newest as its own, the others as earlier), also when the move
  itself or the unlock entry after it failed.
  A `coffer lock`, a screen lock or sleep, the loss of the lock-event
  watcher and a shutdown count the lock before they wait for the agent's
  lock (idle locking needs no count: it fires only once an unlock has
  installed its vault, and an unlock still under way then finds that
  vault wiped and answers "locked", §10). Writing an
  entry never re-reads the log (the running log keeps the newest sequence
  number and MAC in memory). While the vault is locked the agent opens the
  log at its last line only (the next unlock checks all of it), and reads
  nothing from the vault file for it; a log that
  does not end in a complete line is then not written to, and those
  locked-time entries are dropped (noted in agent.log) until the next
  unlock repairs it. Only `audit show` still reads the log under the
  agent's lock, and only a bounded tail.
- **Truncation of the newest entries.** Keyed entries after the vault's
  persisted head can be cut off while the agent is stopped, and verification
  does not notice (a neighbour of §14, which covers the rollback of the vault
  file together with its log). History inherits this: the newest events of
  an item may be missing without a marker. `coffer help` says so, in the
  `history` line.
- **Long answers are trimmed.** The agent keeps a history answer within its
  response limit. When it is too large, it drops unverified events first
  (oldest first), then the oldest verified ones, never a gap marker, and
  sets a "truncated" flag in the answer.
- **Suppressed refusals are counted, not listed.** A refusal a requester can
  trigger at will (a request refused before any prompt) is rate-limited. The
  entries that were not written are only counted, in the next entry as
  "(+N similar suppressed)". History cannot list them per item.
- **Plain releases are not recorded** (§36).
- **The history read itself is not audited.** Reading history needs the
  unlocked vault and no presence gesture and writes no entry.
  The output holds item names, field names, requesters and times, never
  values.

## 38. No downgrade to an older coffer

**Status: new in items v2** (release and upgrade note).

- **The vault body.** The first save after upgrade writes the v2 body (a
  structural counter checkpoint, as in Plan 1). An older coffer cannot read
  it. The header format is unchanged.
- **The audit log.** Every entry the new binary writes carries `v`: 2 (and
  may carry `field` and `action`). An older coffer's reader rejects those
  unknown fields from the first new entry on, so the **whole log** becomes
  unreadable to it, not only the new entries: it treats the log as tampered and would **quarantine** it and
  start a new one. Nothing is lost on disk, but the history is then split
  and the older binary would show it as damage.
- **What to do.** Keep a backup (and a copy of the audit log) taken before
  upgrading. To go back, restore that backup with the older binary; changes
  made after the upgrade are not in it. Do not run both versions against the
  same data directory.
- **Backups and transfers** made after the upgrade hold v2 bodies and
  cannot be restored or enrolled by an older binary.
- **Later item types and kinds.** The types `pgp-key`,
  `cloud-credential`, `oauth-client`, `encryption-key`,
  `disk-recovery-key`, `crypto-wallet` and `vpn`, and the field kinds
  `pgp-private-key` and `pgp-public-key`, were added without a body format
  version change. A coffer that predates them refuses to open a vault that
  holds an item of such a type, or a field of such a kind (also a
  `--custom` field on an older type). It refuses the whole vault, not only
  that item, with "malformed or tampered vault file" ("item record" or
  "field record"). The vault is not changed or moved aside: the older
  binary only fails to unlock and records an unlock failure. The same applies to backups and transfers
  that hold such an item. The message says "tampered", but nothing was
  tampered with. Upgrade the older coffer, or delete those items with the
  newer one first. `TestBodyRefusesUnknownTypeOrKind` is a stand-in for
  this: it feeds today's body check made-up type and kind ids and expects
  that refusal. It does not run an older binary, so it shows how the check
  treats ids it does not know, not what any released version does.

## 39. Size limits

**Status: new in items v2.**

Field values are limited to 64 KiB, except `file` fields: 1 MiB each and
16 MiB for all of a vault's files, because the whole vault is decrypted into
memory. A field name is at most 64 bytes, an item has at most 128 fields,
and an item lock blob at most 2 MiB. The limits are checked when writing
and never when opening, so a vault written before them (a migrated v1 item
with many fields) still opens. The control socket carries **one** large file
per request: a request with two files near the limit is refused, and
`coffer add` and `coffer edit` say so (add large files one per edit).

A `pgp-private-key` or `pgp-public-key` value is limited to 64 KiB like
every other non-file kind. An exported public key that carries many
third-party signatures can be larger. Export it with
`gpg --export --armor --export-options export-minimal`, or store it in a
`file` field (up to 1 MiB) instead. The armor is checked, but the OpenPGP
packets inside it are not parsed. Only the first octet's packet-tag bit is
checked.

## 40. Field names are in the audit log

**Status: new in items v2.**

Audit entries (v2) carry the name of the field that was revealed, copied or
used, and the action. That is how history shows "who copied `cvv` when".
The names are sanitized and capped like other audit text. **Values, TOTP
codes and lock passwords are never written**, to the log, to errors or to
command lines. The log is readable by anyone with access to the data
directory (it is not encrypted), so a custom field name should not itself
be a secret. Item names are in the log in the same way.

## 41. What a lock wipes, and when

**Status: new (residual r4).**

**Guarantee.** A lock (`coffer lock`, screen lock, sleep, idle, the loss of
the lock-event watcher, `coffer shutdown` or a stop of the service) wipes,
before any vault or audit-log file I/O of its own and without waiting for
any I/O in progress:
- the vault's keys (VDK, key-encryption key, item keys, the log keys and
  previous log keys) and its field records (plain values and sealed
  secret fields are zeroed), of the unlocked vault and of a vault an
  unlock is opening, also one whose key derivation the lock interrupted;
- the copies of the log keys held by a whole-log read (history, `audit
  verify`) or an unlock's log check, which then stop;
- the secret a request carries (a put's values, item lock passwords,
  passphrases, a PIN) for as long as its operation runs. The operation
  reads it only as a private copy for one step, zeroed when that step
  ends (the step bound is under "Limits"). A step that has not started
  when the lock lands does not run: the operation stops with "locked"
  before it changes anything. A change the operation already made (saved) stands and is
  answered as a success, with an audit error if its audit entry could not
  be written; a new recovery key is the exception (see below). A device
  PIN is enrolled only if no lock happened since the operation began, and
  a passphrase check whose vault a lock wiped during its key derivation
  stops before it asks the device (no TPM attempt is counted for it);
- a prepared device key-encryption key (passphrase change, device
  upgrade), and a new recovery key (see below);
- a prepared item change (a put with an item lock, an item lock set,
  change or removal: its values and its sealed lock) and a revealed
  locked value, while the operation waits for the agent's lock after the
  derivation;
- a revealed value or field an operation holds while it writes its audit
  entry;
- the passphrase typed at the terminal presence prompt (the approval),
  from the moment the agent receives it: it is checked against the vault
  the operation read, without waiting for the agent's lock, and a lock
  meanwhile zeroes it and fails the approval;
- the passphrase an unlock request carries, also while the unlock waits
  for the agent's lock: a lock then zeroes it and the unlock fails
  ("locked"). The vault is opened with a private copy taken for the key
  derivation only (never torn by a lock, so never counted as a wrong
  passphrase), after the device's unlock prompt; the request's passphrase
  is wiped as soon as the vault is opened.

The agent does this through a registry whose lock is never held across
I/O, a key derivation or a prompt; the vault's secrets have their own lock
with the same rule. An operation that is stuck in a file write (a slow or
hung filesystem, a FUSE mount, a network share) therefore does not delay
the wipe, and its own write then fails. `coffer status` answers within
1 s even then (saying only whether the vault is unlocked). An unlock that
hangs after it has the vault open is wiped in the same way once its own
time bound passes (§10), also with no lock event and no user action.

**A new recovery key wiped by a lock.** If a lock lands while
`rotate-recovery` saves or records the rotation, the new key is wiped and
not shown. If the rotation was already saved it stands: the audit log
says the key was not delivered, and the command fails telling the user
to rotate again. Until then the vault has no recovery key the user
holds; it still opens with the passphrase and device.

**What is best-effort, with a deadline.** The writes after the wipe:
- The lock entry is MAC'd with the log key before the wipe and written
  after it. The lock waits for that write at most 2 s, then answers anyway.
  If the write has not finished, agent.log says so; the entry is recorded
  if the write completes later, else lost (and noted in agent.log). Until
  that write returns, events are queued in memory and unlock is refused as
  "busy: the audit log is not responding" (if that persists, the log's
  disk is hung: fix it and restart the agent).
- If the agent is busy (an operation holds its lock, for example in a hung
  write) the lock cannot use the log key without waiting, so it wipes at
  once and records the lock later, unkeyed (§8), once the agent is free.
  Such a lock is decided without re-checking the idle time, so an idle
  lock can come slightly early then.
- Shutdown wipes first, then waits at most 3 s for each of: open
  connections, the agent's lock, its final audit writes (entries queued
  earlier, refusal summaries, the shutdown entry, closing the log), and an
  audit write or log open in progress. It exits after that whatever their
  state; those entries may then be missing (agent.log says so).
- A lock does not write the vault file. The lock entry is anchored in the
  vault's head at the next unlock, so until then it is like the newest
  entries of §37 ("Truncation"): it can be cut off without a marker.

**Limits.**
- An operation's own working copies of a secret are wiped by that
  operation when they are done with, not by the lock. These are: a value
  it read from the vault before it hands it to its audit write (parked
  from then on); the answer being encoded and sent (the connection's
  watchdog bounds the send); and the private copy of the request's secret
  for the one step that uses it. The step bound:
  - A copy is taken only once the step holds what it needs: a vault call
    first reads the vault's state under the vault's lock, then takes the
    copy. It never waits with a copy for a lock that another operation's
    file write can hold (the vault's lock during a save, the agent's
    lock). Steps that take their copy while holding the agent's lock (the
    checks before the prompt, sealing a plain put's values, cloning the
    device PIN out of the request) cannot meet a save of the open vault,
    which always runs under that lock.
  - The step is CPU work: a parse, sealing values, or an Argon2id
    derivation (about a second at 256 MiB for the vault passphrase; an
    item lock's per its parameters). Its internal state and the derived
    key live until it ends.
  - No copy of the request's secret exists while the presence prompt
    that approves the operation is shown, and no copy of a passphrase is
    held across a device call or a platform prompt (Windows Hello, the
    Secure Enclave). A backend that prompts is
    asked first and the passphrase taken after it, so nothing derived from
    the passphrase crosses the prompt either. A TPM (no prompt) is asked
    after the derivation: the derived key, and the TPM authorisation
    derived from it, live across the TPM calls that need them: one to
    check or open, two (create the key, then use it) when a TPM key is
    enrolled (a passphrase change, a device upgrade to the TPM).
  - A device PIN lives until the enrollment derives the PIN object's
    authorisation from it (it is zeroed then); the authorisation lives
    across the TPM call and is zeroed before the PIN object's handle
    file is written.
  - What a step produces and the operation then holds while it waits (a
    prepared key-encryption key, item change, revealed locked value or
    recovery key) is registered and wiped by a lock (see above).

  An operation whose step was under way when the lock landed fails
  ("locked") unless its change was already made.
- A request that arrives after a lock while an operation holds the
  agent's lock waits with its secret until it can run; a later lock
  zeroes it.
- The answer already sent (a value or a copied field) is outside the
  agent.
- Go may keep copies the agent cannot reach (§6).

**Accepted (ruling r3): unlock reads the vault file whole, blocking.**
`vault.Open` reads the vault file in one blocking read. A same-user
process that can stall that read (a FIFO is refused, but a hung mount is
not) can keep an unlock from finishing: a denial of service of the unlock
only. It runs before anything is decrypted, outside the agent's lock, and
it does not delay a lock or a shutdown.

## 42. Team server keys are files, not TPM-sealed

`coffer-server init` writes the node TLS key (`node.key`) and the
storage key (`storage.key`) as files readable by the service account only
(mode 0600 on Unix; on Windows a protected DACL granting only the user).
`serve` refuses a key file that is not owned by the user or that others
may read (mode on Unix; owner and every allow ACE on Windows).
Spec §10.5 asks for TPM sealing where a TPM is available; that is deferred
to plan 7 (spec §21, P6-20: it is not detection, and the tests may not use
a real TPM; §89). Until then, anyone who can read those files as that
account (or as an administrator / root) can impersonate the node and
decrypt the stored `W_v` parts. `W_v` alone opens nothing: an item also
needs a share of `a_v`, which the server never holds (§6.3). The bootstrap
token is stored only as its SHA-256; the knock keys are stored encrypted
under the storage key.

**Size limits of a team item (ruling R26).** A version always fits one
1 MiB transport frame: content is at most 768 KiB (`items.MaxContent`) and
a scope may have at most 64 admins (`items.MaxShares`), so the largest
signed version (`items.MaxSignedVersion`) plus the upload envelope leaves
more than 32 KiB spare. `NewVersion` refuses larger items with
`ErrTooLarge`, and the server's decoder refuses a larger upload ("item too
large"). A scope with more than 64 admins cannot hold items until shares
are split across frames.

**Mailboxes (ruling R27).** A mailbox holds at most 65 536 items; a member
deletes its own items up to a cursor with `MailAck`. Requests and
approvals are refused when the recipient's mailbox is full. Knock keys,
revocation notices and join requests are never refused: they evict the
oldest request or approval, or go over the cap when every held item is one
of them (they are bounded by rotations, one notice per grant and one per
invite and admin). An admin who never acknowledges loses old requests to
these, never the reverse.

**One server lock (ruling R28).** One mutex serialises every state change
and the store writes it makes (fsyncs included), which is what makes the
version compare-and-swap and the release record exact. The per-member
X-Wing seals of a knock rotation run outside it; their mailbox writes do
not. A large team or a slow disk makes requests wait on each other.
Inclusion and consistency proofs are computed outside it, on a snapshot of
the leaf hashes.

**Per-member quotas.** At most 16 of one member's access requests wait in
one admin's mailbox (`MaxHeldRequests`); further ones are refused until the
admin acknowledges. A member stores at most 16 MiB of audit events
(`MaxAuditBytes`, about 4096 events of the largest size); a team of 1000
members can therefore make the server hold 16 GiB of audit data. Notices
the server owes a member (knock keys, revocation and approval notices) that
cannot be delivered are queued on disk and retried every tick, at most
1024 per member (`store.MaxOutbox`); a revocation is never refused for a
full queue, but its notice is then lost (the grant is still revoked).

**Knock keys in memory.** A dropped knock key is wiped in the server's own
list once the new list is stored, and every key is wiped on `Close`. The
copy handed to the knock checker for a dropped key is left to the garbage
collector, because a handshake in progress may still read it. The month's
source key in memory (§86) is wiped on `Close` too, and none is read or
made after it; its file stays until its month is pruned.

## 43. Team witnesses

A witness (`coffer-server witness run`, spec §9.3) co-signs a tree head
only after replaying and checking the whole team log itself. Its limits:

- **Pinned to one team (ruling R29).** The witness code carries the team id
  and the genesis entry hash; the witness refuses (with the alarm) any
  other genesis. A witness directory serves one team for good.
- **An alarm is permanent.** Once a witness raises the alarm it never signs
  again, across restarts, until an operator who has investigated deletes
  the `alarm` file in its directory. Evidence: its log, the signed alarm
  sent to the team admins, and any refused entry kept in `evidence/`. A
  head whose time is more than 5 minutes from the witness's clock is only
  refused, not alarmed on: check the clocks.
- **The knock key reaches witnesses unsealed inside TLS.** Witnesses have
  no encryption key in the team log, so the server sends them the current
  knock key in the clear inside the mutually authenticated TLS 1.3 session
  (X25519MLKEM768), never through a mailbox. Keys in the current witness
  set get it, and so do outgoing witnesses until the handover head is
  published (below); removing a witness still rotates the knock key within
  `RemovalBatch` (50 minutes), like removing a member.
- **Outgoing witnesses (ruling R30).** A replaced witness still co-signs
  the handover head (the old set's quorum is needed, R17), then stops.
  Until that head is published the server keeps admitting it at TLS with
  the witness operations, and it keeps fetching the current knock key, so
  the removal's knock rotation never locks it out and the team never gets
  stuck: a handover only waits for the outgoing quorum to come back. So a
  removed witness, if its operator keeps it running, can reach the server
  port until the handover head is published. Its reads are capped at the
  handover head (ruling R31): while a handover is pending, the server's
  candidate head covers the log only up to the witness change, and
  GetLog, GetProofs and GetHead give an outgoing witness nothing past
  it, so it sees no team-log entry appended after its removal. Once the
  head is published it is refused at TLS and gets no key, and publishing
  that head schedules another knock rotation within `RemovalBatch` (the
  due time is on disk before the head is published, or the head is not
  published; at load, a handover head newer than the knock key with no
  rotation recorded rotates it once the head can no longer have been
  published under that key); the key it last fetched lapses `KnockGrace`
  (24 hours) after that rotation. If it misses the publication it learns
  of it only because the server refuses it, and it logs a hint to stop it.
- **An outgoing witness can stall a handover.** The handover head needs a
  quorum of the old witness set too (R17), so outgoing witnesses that
  withhold their signatures stall it, and with it every later head and
  witness change. This is inherent to R17. Operators: keep the witness
  quorum below the witness count, so one withholding witness can't stall
  a handover. An admin-signed recovery witness change is carried forward
  to a later plan.
- **A witness offline for more than 24 hours after a knock rotation** (30
  days, or a removal) needs a fresh witness code.
- **What a witness operator sees (final review m-2).** A witness replays
  the whole team log, so it reads everything the log holds in the clear:
  the team, scope and member names, roles, public keys, the node and
  witness sets, and when each change was made. It also holds the current
  knock key in the clear (above), so it can pass the knock and, like any
  key holder, fill the knock nonce cache (§50). It has no item
  operations and no encryption key in the log, so it never sees an
  item, a version, a grant, a reason or a mailbox.
- **Log consistency rests on the witness quorum.** Clients accept a head
  only with the witnesses' quorum of signatures, and each witness checks
  that every head extends the last one it signed. But clients do not
  compare heads with each other (no client gossip in this release), so a
  server that colludes with a quorum of witnesses (one witness, at
  quorum 1) can show different clients different, internally consistent
  logs: for example hide a member removal from some clients. Each
  client's anchor still refuses a log that does not extend the one it
  accepted before, so a split view is caught as soon as one client sees
  both branches. Operators: run witnesses on hosts the server operator
  does not control, and use a quorum above 1.

## 44. Team sharing: what the design cannot prevent (spec §13)

**Status: new in team sharing (residual risks, by design).**

Team sharing (`coffer team`, `coffer-server`; spec
`docs/superpowers/specs/2026-12-13-team-sharing-design.md`) shares
secrets between people, so some risks are outside what any design can
stop. The table lists each risk of spec §13 and what this release does
about it. "Not in this release" means the spec's control is planned and
has not been built; it is not a claim that the risk is covered.

| Risk | What limits it in this release | Not in this release |
|---|---|---|
| An approved person copies or photographs a secret during their grant | Grants are short: `sensitive` at most 7 days (refused above it by the CLI, the agent and the server); `approve` gives one use by default (ruling R34), and `--unlimited` needs an explicit flag and prints a warning. `sensitive` approvals must carry a reason (refused without one by the client and the server; the reason is encrypted, so the server checks only that one is present, §53). Every use raises a presence prompt and is audited on the member's device and, best effort, on the server. `coffer team copy` puts the value on the clipboard and clears it after 30 s (§28 applies). Alerts (spec §11.2) tell the scope's admins of unusual use (late use, off hours, request bursts, decoys), server-enforced only (§86). | Use without display (SSH, git, TOTP from a team item), the `top` tier, its alert and its rotation flag (§89) |
| Malware on an approved person's computer during use | Items are decrypted only for a use, after the presence prompt; a lock wipes the team secrets the agent holds (§52). | Screen-capture exclusion (project 3). Malware that can read the screen or the agent's memory sees the secret. |
| A modified coffer keeps `D_v` past expiry | Every edit creates a new version with new `D` and `a` (spec §6.3), and the server releases `W_v` only against a valid grant for that version, so a kept `D_v` opens only the versions that were current during the grant. | — |
| An admin plus the server host | With `k` = 1 (the default for `standard` and `sensitive`): not held (§45). The admins can set `k` ≥ 2 per scope and tier (`coffer team policy set SCOPE TIER --k N`). For a version **written after** that (shares of `K` ≥ 2), one admin holds one Shamir share, useless alone, and the server releases `W_v` only after `k` admins approved (§45, §54). A version written while `k` was 1 stays exposed to anyone who was an admin then until it is edited (`coffer team edit`): raising `k` and re-share do not change its `a_v` (§45, §57). | Lowering `k` again (needs the security-key check of plan 4, §57); re-versioning existing items automatically |
| `k` admins collude, or an admin approves an accomplice | With `k` = 1 one admin approves alone; with `k` ≥ 2, `k` distinct admins must each approve (none of them the grantee). Every request, approval, revocation and log entry is signed by its author and attributed; each admin's fingerprint comparison at an admission is audited locally and sent to the server as a signed event. A new member needs two admins (spec §9.1). Alerts watch the admins too, and two admins can only tighten their thresholds (§86); every action is recorded in the co-signed chain, and signed audit reports prove which records are in it (§85). | Loosening alert thresholds (plan 4, §86); a proof that a report or the chain is complete (§85); alerts that do not rest on the server's honesty (§86) |
| A removed admin keeps an old share | The admins' agents re-share every current version to the admins in the verified state (§55), and the server then deletes the old epoch's shares. With `k` = 1 a share is `a_v` itself, so a removed admin who kept it still holds `a_v`, also after a re-share to `K` ≥ 2 (re-share keeps `a_v`); a kept share of an epoch with `K` ≥ 2 is useless without `K` − 1 other shares of the same epoch (§56). Only an edit makes a new version whose `a` is new and split to the current admins only: edit each affected item after removing an admin for compromise. | Bulk rotation (spec §6.5): until an item is edited, a version that ever had a `K` = 1 epoch stays openable by an admin of that time who kept `a_v` and obtains its `W_v` (for example from a colluding grantee or the server host). The rotation list flags those versions at the admin's removal (§88); re-versioning stays manual |
| A member removed from a group keeps the group key | The server refuses their `W_v` at once, and the remaining members re-key the group and re-wrap its live grants (§82). With the server host, a removed member can still open every version granted to the group while they were in it (not held, ruling P3-16); a new version (`coffer team edit`) ends that. | — (the rotation list flags those versions, §88; re-versioning stays `coffer team edit`) |
| A malicious group member uploads wraps or re-wraps that do not open | Every wrap and re-wrap is signed by its maker; a member checks its own wrap, and a grant that does not open is reported at use naming the wrapper or re-wrapper and the key's generator. A denial of service only: nothing is disclosed (§81, ruling T7-3). Remove the member and request again. A recipient or key job that finds a bad wrap or re-wrap reports it and the scope's admins are alerted (§86, P6-15); the `a_v` commitment stops garbage travelling onward (§81). | Detection at upload: impossible, because the server cannot open a wrap (§81) |
| Someone is coerced into unlocking | Per-use audit; short grants. | The emergency stop (spec §11.3): refused until plan 4 (§89). Meanwhile: remove the members, `coffer team rotate-list --released`, `coffer team edit` |
| A recipient copies a team item with a modified coffer | A member gets only what was granted to them, and every grant is audited. | Must-lock and no-reshare (spec §8) are not in this release |
| A witness operator, or the server colluding with witnesses | A witness sees the team log in the clear (names, roles, public keys) and the current knock key, never item data (§43). A split view needs the server and a quorum of witnesses together; each client's anchor refuses a log that does not extend the one it accepted. | Client gossip of heads (so split views are detected without one client seeing both branches) |
| Metadata seen by the server | Item names, field names and contents, and request and approval reasons (§53), are encrypted end to end. The server sees who connects and when, item, version and grant ids, sizes (including a reason's length and how many recipients it has), grant windows and use counts, tiers, and the team log in the clear: team, scope and member names and roles. | — |
| A flaw in our own code | Standard primitives only (Ed25519, X-Wing, HKDF-SHA-256, AES-256-GCM, HMAC-SHA-384, SHA-256 Merkle trees per RFC 9162, TLS 1.3 from the Go standard library). The server and every client check each rule (grant validity, log rules, heads). Fuzz tests cover every decoder reachable before authentication. | **The independent cryptographic review and penetration test** required before release (spec §16) has not been done. |

Server and storage keys that are files, not TPM-sealed: §42. Witnesses:
§43. Detection (the chain, receipts, alerts, decoys, rotation lists,
reports): §85 to §89.

## 45. With `k` = 1, one admin plus the server host can open `standard` and `sensitive` items

**Status: new in team sharing; configurable since threshold approvals
(`k` = 1 is the default for `standard` and `sensitive`; `top` needs
`k` = 2 and is refused in this release).**

An item version is opened with `a_v` and `W_v` (the server releases it
only against a valid grant). `a_v` is split with Shamir's scheme over
GF(2^8) into one share per admin of the scope (`internal/team/shamir`),
any `K` of which give `a_v`. With `k` = 1 a share is `a_v` itself, and
the server is the second party (spec §6.3). So, at `k` = 1:

- **One admin of a scope who also controls the server host can open every
  item of that scope**: the admin has `a_v`, and the host reads `W_v` from
  its own storage (the storage key is a file on that host, §42). No
  release is logged when that happens, so it **cannot be detected after
  the fact**.
- The server operator must therefore not be an admin of any scope, and the
  host must be run by someone the admins do not control. This is an
  operational control, not a technical one.
- The enforcement classes of spec §6.3 in this release (`k` = 1, no `top`
  tier in the CLI):

| Rule | Against one dishonest person or a modified coffer | Against the server alone | Against an admin plus the server host |
|---|---|---|---|
| A member without a grant cannot open | cryptographic (no `a_v`, no `W_v`) | cryptographic (the server never has `a_v`) | **not held** |
| An admin cannot open without another admin | **server-enforced only** (the admin holds `a_v`; the server refuses `W_v` without another admin's approval: an admin may not approve their own request) | cryptographic | **not held** |
| Expiry and revocation | server-enforced for anything not yet delivered; a delivered version: §49 | — | **not held** |
| A grant covers one version | server-enforced for `W_v` fetched from the server (refused once a newer version is current, ruling R41); cached parts of an unlimited grant: client-side only (§49) | — (the server could release an old `W_v`, but the grantee then holds only that old version's parts) | **not held** |
| One admin cannot create a member to grant to | cryptographic (an admission needs two admins' signatures in the team log, checked by every client and witness) | cryptographic (the server cannot sign log entries) | cryptographic |

**Raising `k` is the control, and it exists**: `coffer team policy set
SCOPE TIER --k N` (proposed by one admin, co-signed by a second; `N` from
1 to the scope's admins minus one). For a version whose `a_v` was split
with `K` ≥ 2 **from the start** (written, or edited, after `k` was
raised), the rows above change as below.

**Versions written while `k` was 1 are not covered by this table until
they are edited.** Re-share moves shares but never changes `a_v` (§55),
and at `K` = 1 every admin of that time held `a_v` itself. So for such a
version:

- until its re-share to the new `k` completes, it still has a `K` = 1
  epoch, and "an admin cannot open without `k` − 1 other admins" is only
  the server's count of approvals (max(`k`, `K`), §54): an admin plus the
  server host can open it, as in the `k` = 1 table above;
- after the re-share, anyone who was an admin while it was at `K` = 1
  (including an admin removed since) may still know `a_v`, and with
  `W_v` opens it.

**What to do (controller ruling, §54):** after raising `k`, and after
removing an admin for compromise, create a new version of each affected
item (`coffer team edit SCOPE/NAME --from PERSONAL-ITEM`, where
`PERSONAL-ITEM` is the item in your own vault that holds the
credential, rotating the credential
if it may have been read). The new version has a new `D_v` and `a_v`,
split `k`-of-N to the current admins. Until then the guarantee for the
older versions is a server check only.

| Rule, for a version shared with `K` ≥ 2 from the start | Against one dishonest admin or a modified coffer | Against an admin plus the server host | Against `k` admins plus the server host |
|---|---|---|---|
| A member without a grant cannot open | cryptographic | cryptographic (one share and `W_v` do not give `a_v`) | **not held** |
| An admin cannot open without `k` − 1 other admins | cryptographic (one share of an epoch with `K` ≥ 2 is useless alone, ruling P2-2) | cryptographic | **not held** |
| A grant needs `k` distinct admins | server-enforced for `W_v` (the server counts max(policy `k` now, the epoch's `K`) distinct valid approvals, §54) and cryptographic for `a_v` (the grantee combines one share from each approval) | cryptographic for `a_v`: the host can withhold or release `W_v` but cannot make the missing shares | **not held** |

`k` admins who collude can always open an item: that is what `k` means.
Existing grants with fewer approvals than a raised `k` stop working
(§57). Lowering `k` needs plan 4 (§57).

## 46. One server process holds every server role

**Status: new in team sharing (spec §10.6 deferred).**

`coffer-server serve` is one process on one host: it is the front node
(knock and TLS), the log node, the only storage shard and the mailbox
relay. The spec's shards by scope, per-shard storage keys, standbys,
front nodes, node-set changes and shard maps are not built. Consequences:

- **No redundancy.** If the host or its disk is lost, the team log, the
  stored versions and `W_v`, the grants and the mailboxes are lost with
  it. Members keep their verified copy of the log and their cached
  grants, which keep working until they end (spec §10.7), and admins still
  hold `a_v`; there is no restore procedure for the server in this
  release, and no server backup format.
- **One storage key** protects every scope's `W_v`: compromising the host
  exposes all of them (each still useless without `a_v`).
- **One mutex** serialises every state change (§42, "One server lock").
- **One witness process per witness directory** (it takes an OS lock on
  the directory). The witness is a separate process, meant for a host the
  server operator does not control (§43).

## 47. An invite code is a secret

**Status: new in team sharing (behaviour to know).**

`coffer team invite` makes a one-time code, valid 7 days
(`server.MaxInviteLife`). It holds the server's address and node key, the
team id and genesis hash (so the newcomer pins the team), a per-invite
knock key (ruling R36) and the one-time join token. Whoever holds it can,
until it is used, cancelled or expired:

- pass the knock (with that invite's own key, not the team's) and
  complete TLS into a restricted session that may only send one join
  request (ruling R3);
- send that join request under a name of their choosing.

They cannot become a member: an admission needs two admins, each of
whom types the fingerprint the newcomer reads out to them, in person or on
a video call (spec §9.2). An admin who skips that comparison defeats the
control. The code is therefore written only to a new owner-only file
(`--out`) or a terminal, never to a pipe, and the CLI warns when a code is
passed on the command line. `coffer team invite cancel` revokes an unused
code at once (ruling R37). Cancelling a code that was already used, before
the newcomer is admitted, stops the admission (final review I-2): the
server deletes the invite and its knock key, drops any pending admission
of that newcomer, and refuses every later one, whether proposed,
co-signed or sent fully signed. The server admits a new key only through
a live, used, uncancelled invite whose join request is at most
2 × `server.PendingLife` old (ruling R43), so after a cancel the newcomer
needs a new invite. The join request stays in the admins' inboxes (this
release has no cancel notice), but it can no longer be admitted. A
newcomer who is already a member cannot be cancelled: remove the member
instead. At most 32 unused invites are open per team
and 8 live invite knock keys per inviter (`server.MaxOpenInvites`,
`MaxInvitesPerInviter`). Once the token is used, the invite's knock key
keeps opening the port until the newcomer is admitted (at most
2 × `server.PendingLife`, 14 days) and after the admission until the
member reaches the server with the team's key, which it fetches over its
first member session (at most `PendingLife`, 7 days). A newcomer who is
never admitted therefore keeps a working knock key for up to 14 days; it
gets them no further than the restricted session.

The bootstrap code of `coffer-server init` and the witness code of
`coffer-server witness-code` are secrets in the same way (they hold a
knock key, and the bootstrap code the one-time founding token); the
founding code and the founder's answer hold the bootstrap token.

## 48. A removed member can still knock

**Status: new in team sharing (by design, spec §10.2).**

Removing a member (`coffer team remove NAME --scope S`, from their last
scope, co-signed by a second admin) takes effect at TLS at once: the server
refuses the removed key in the handshake (tested end to end, step 11 of
`e2e/team_test.go`: "refused the connection at TLS"), and the member's
agent then drops its cached grant parts. But the knock key is shared by
the team, so the removed member can still **pass the knock** until it is
replaced and the replaced key's grace ends:

- the removal schedules a rotation `server.RemovalBatch` (50 minutes)
  after the first removal not yet covered, checked every
  `server.TickInterval` (30 s);
- the replaced key stays valid for `server.KnockGrace` (24 hours), so
  offline members can catch up.

So for **up to about 25 hours** after a removal, the removed member's
connections are not silent: they complete the knock and get a TLS
refusal. They learn that the server is still there, and they can spend the
server's TLS handshake work (bounded by §50); they get no team data. The
same holds for anyone a member gives the knock key to. A removed witness
is treated the same way (§43).

## 49. Grants on the member's device: revocation, expiry and versions

**Status: new in team sharing.**

- **Unlimited grants are cached; revocation reaches them at the next
  sync.** A grant approved with `--unlimited` (ruling R33) keeps the
  version's parts (`a_v` and the sealed `W_v`) in the member's vault, so
  the item opens offline until the grant ends. A revocation stops the
  server releasing `W_v` at once, but **the cached parts keep opening the
  version until the member's agent next contacts the server**, when the
  revocation notice drops them. An unlocked agent syncs every 15 minutes
  (`agent.DefaultTeamSyncInterval`), and at every unlock; an agent that is
  offline or locked keeps them until it is back, at most until the
  grant's end. A modified coffer can ignore the notice (§44, "keeps
  `D_v`"). Tested end to end (step 9).
- **One-use and counted grants are never cached**: every use fetches
  `W_v` from the server, which counts the use and refuses a revoked or
  spent grant at once. They do not work offline.
- **Expiry** uses this computer's wall clock locally (not a monotonic
  clock, so sleep counts) and the server's clock for `W_v` releases. A
  computer whose clock is set back can keep using cached parts longer
  (§10, the same limit as for local items); the server's check is not
  affected.
- **A grant covers one version.** After an edit, a grant for the old
  version no longer opens the item:
  - **One-use and counted grants** fetch `W_v` from the server, which
    refuses it once a newer version is current (ruling R41; error code
    `CodeSuperseded`, reported as "the item has a newer version", with a
    hint to request access again). The refusal does not spend a use.
  - **Cached parts of an unlimited grant** are checked by the client only:
    `coffer team get` and `copy` list the items first (best effort) and
    refuse a grant older than the listed version, with the same hint. A
    client that cannot reach the server, and so has not seen the newer
    version, still opens the old version from cached parts and serves
    that older content. A modified coffer can skip the check (§44, "keeps
    `D_v`").
- **Admins hold shares.** With `k` = 1 an admin's share is `a_v`, so an
  admin of a scope can open any version of its items that they can get
  `W_v` for, which needs another admin's approval (an admin cannot
  approve their own request; §45). With `k` ≥ 2 an admin holds one share
  and needs a grant approved by `k` other admins like any member.

## 50. Connection limits per source address

**Status: new in team sharing.**

The server limits connections per source (an IPv4 address or an IPv6
/64; `transport` package): at most 5 new connections a second after a
burst of 20 (`SourceRate`, `SourceBurst`), at most 8 connections from one
source between accept and the end of the handshake
(`MaxPendingPerSource`), and 256 over all sources (`MaxPending`). Excess
connections are closed at once without a byte, like a failed knock.
Consequences:

- **A team behind one NAT address shares one budget.** Every team
  operation dials anew, so each `coffer team` command opens one to four
  connections (up to twice that for one with a cut presence prompt: the
  preview, §57, runs the op up to its prompt first). `coffer team get` and `coffer team copy` open up to four:
  the item list (to find the item by name), the item list again inside
  the use (to check the version is still current), the `W_v` fetch (when
  the grant's parts are not cached) and the signed audit event sent to
  the server. The agent's background sync adds connections every 15
  minutes (the sync, and for an admin the re-share job list and each job
  it runs, §55), and each witness one per poll. Many members working at the same
  moment from one office address can have connections dropped; the
  client then reports "the server did not answer (wrong address, wrong
  knock key, the clock is off by more than 90 seconds: check the system
  time, or too many connections from this address (rate limited): retry
  in a few seconds)" (ruling R42: the drop stays silent on the wire, the
  client's message names the possibility). Retrying after a few seconds
  works. The end-to-end test paces its
  commands for this reason (all its processes share 127.0.0.1).
- **The rate limiter's table fails open** at 4096 tracked sources
  (`maxRateSources`): a new source is then not rate-limited, and only the
  pending caps above bound it (carry-forward N9).
- **Key holders can fill the knock nonce cache.** Accepted knock nonces
  are remembered for 180 s (`knock.NonceTTL`), at most 4096 per source and
  65 536 in all (`MaxNoncesPerSource`, `MaxNonces`). At the global cap
  every new knock is refused until entries expire. Only a holder of a
  current knock key can add entries (the tag is checked first), and the
  rate limit above keeps one source to about 920 entries in 180 s, so
  filling the global cache takes a key holder (a member, a removed member
  within §48's window, a holder of an open invite code, or a witness
  operator: witnesses get the current key in the clear, §43) with roughly 70
  or more source addresses. Such a holder can then deny the port to
  everyone, for as long as they keep it full (carry-forward N8).
- The server needs `Accept` called promptly and every connection given a
  deadline by its caller (the server and witness do both; carry-forward
  N9).

## 51. Clocks

**Status: new in team sharing.**

- **Knock window ±90 s.** A computer whose clock is more than 90 seconds
  from the server's cannot connect: the server stays silent, and the
  client reports that the clock may be off (`coffer team status` shows
  "clock off by N s" once it has seen a head). Fix the clock (NTP).
- **Head freshness.** Clients accept a newest head at most 15 minutes old
  and at most 5 minutes in the future (ruling R18;
  `teamlog.DefaultMaxHeadAge`, `MaxHeadSkew`); the server makes a new head
  candidate every 4 minutes (`server.RepublishAfter`), and witnesses
  refuse heads more than 5 minutes from their own clock. **If no witness
  quorum co-signs for more than about 15 minutes** (witnesses down, or
  their clocks off), clients refuse the server's newest head and every
  operation that needs a fresh head fails until the witnesses are back.
  Log entries appended meanwhile take effect only when a head covering
  them is published; until then `coffer team sync` and `coffer team
  status` say "N log entries waiting for witnesses" (that count is the
  server's claim and is shown only). Tested end to end (step 10).
- Grant expiry: §49.

## 52. Team secrets in the agent, and what a lock wipes

**Status: new in team sharing (extends §41).**

The guarantee of §41 extends to the team secrets the agent holds: the
member's identity private keys (Ed25519 signing, X-Wing decryption) once
unsealed from the vault, the knock key, cached grant parts (`a_v`, sealed
`W_v`), and the `W_v`, `D_v` and decrypted content of a use in progress.
A lock wipes them (the team client's `Wipe`) without waiting for network
I/O: the agent holds its lock across no network call, every use of the
identity keys (a signature, a decapsulation, a TLS handshake signature)
runs under the key holder's own mutex as CPU work only, and a call
waiting on the server is cancelled and fails with "locked".

Limits, beyond those of §41 and §6:

- The TLS stack (`crypto/tls`) keeps its own session keys and handshake
  state in memory that coffer cannot reach or wipe; they are dropped when
  the connection closes (a lock closes it).
- An AES-GCM cipher keeps its expanded key schedule, which cannot be
  wiped from outside the standard library (as for local items).
- A team value already handed to the CLI (printed, written to a pipe or
  copied) is outside the agent.
- The identity private keys are stored in the vault as hidden internal
  items, protected like any vault secret (device key and passphrase); they
  are not separately TPM-sealed.
- **Backups and transfers carry the team identity (final review m-5).**
  A vault backup and a device transfer (`vault/backup.go`,
  `ExportForTransfer`) re-seal the whole vault body, internal items
  included: the team identity keys, the knock key, held grants, and the
  fork-detection anchor. Restoring an old backup therefore clones the
  identity (the same member keys on the restored device) and rolls the
  anchor back to the backup's log position, so the client accepts any
  log that extends that older head, not the newer one it had seen. A
  transfer leaves two devices holding the same team identity until the
  old vault is destroyed. Both copies are one member to the server: the
  old one cannot be removed without the new one. Treat backups and
  transfer files like the identity itself; if a copy may be out of your
  control, have the member removed and admitted again with a new
  identity (a new invite).

## 53. Smaller team-sharing limits

**Status: new in team sharing.**

- **Reasons are encrypted to their recipients (spec §10.1; rulings R40,
  R40a): fixed in this release.** The design (`internal/team/items/reason.go`):
  - The signed request or approval carries only `C` = commit ‖ nonce ‖
    AES-256-GCM(`k`, reason), under a fresh random 32-byte `k`, where
    commit = HMAC-SHA-256(`k`, "coffer team reason commit" ‖ context).
    The context, used as the GCM associated data, the commitment's input
    and the envelopes' sealing info, binds the domain (request or
    approval), the team id, the request or grant id, the signer's key id
    (requester or approver), the item id and, for an approval, the
    grantee's key id and the version. `C` is the reason plus 60 bytes: the
    largest signed request is 1281 bytes (cap 4092) and the largest signed
    approval 2796 bytes (cap 8188), so the body caps are unchanged
    (`items.MaxSignedRequest`, `MaxSignedApproval`; tested).
  - `k` is sealed to each recipient with the same X-Wing recipient
    encryption as item shares (`identity.SealTo`), in envelopes keyed by
    the recipient's key id. `k` is wiped after use.
  - Recipients, taken from the sender's verified team state: a request
    reason goes to every admin who may approve (the scope's admins and the
    team admins). An approval reason goes to the grantee and those admins.
  - The server checks the envelopes but cannot open them. The checks: at
    most 65 (64 admins plus the grantee), each of the exact size, unique
    recipient ids, each recipient a current member, and none without a
    reason. Their cap is separate from the body caps.
  - The server stores the approval's envelopes with the grant. Each
    recipient's mail (and so their inbox entry) carries the signed body
    and only that recipient's envelope, so one entry stays far below the
    16 KiB mail limit (`proto.MaxMailBody`). The inbox is capped by count
    (256 requests, 64 join requests, 32 alarms; the oldest drop first)
    and saved in one vault file field of at most 1 MiB
    (`vault.MaxFileValue`). With every list full of the largest entries
    the client accepts (a verified request with one envelope is at most
    2505 bytes, a join request 2496, a witness alarm 2772) the inbox is
    at most 891 149 bytes, inside the field (tested:
    `TestTeamInboxFitsItsField`), so a flood of requests cannot make the
    team state unsavable.
  - Admins see request reasons in `coffer team requests` and in the
    approve prompt. The grantee sees the approval reason in
    `coffer team grants`. Both are cleaned for display.

  Limits of this design:
  - **The envelopes are not signed.** Changing one does not let anyone
    substitute a reason. An envelope only carries `k`, and `C` is signed
    and commits to exactly one `k`: the reader checks the commitment (in
    constant time) before GCM runs, then GCM authenticates the ciphertext
    under `k`. A swapped, forged or replayed envelope gives another key,
    the commitment does not match, and the reader sees "(reason
    unreadable)". The request or approval itself still verifies. So
    whoever carries the envelopes (the server) can deny a reader the
    reason, as it can by not delivering the mail at all, but cannot change
    it. This is a denial-of-service failure only.
  - **The signer cannot equivocate either (final review I-1).** AES-GCM
    alone is not key-committing: without the commitment a signer could
    build one ciphertext that opens to two different reasons under two
    keys and seal one key to some recipients and the other to the rest,
    so that each saw a different "signed" reason. The commitment inside
    the signed `C` names one key, so every recipient who can read the
    reason reads the same one. A signer can still seal a wrong or
    garbage key to some recipients: they see "(reason unreadable)", not
    another reason. Because the context binds the signer, the item and
    (for approvals) the grantee and version, a `C` copied into another
    request or approval does not open.
  - **Reasons sealed before this format do not open.** The commitment
    and the wider context changed the signed format of requests and
    approvals before any release; a grant or request stored by a
    development build from before the change is refused as malformed (an
    old approval whose reason is too short to hold a commitment) or shows
    "(reason unreadable)". Ask for a new grant.
  - The server still sees that a reason exists, its length, and how many
    recipients it has. For `sensitive` items it can therefore only check
    that a reason is present: a blank reason is refused where it is sealed
    (the client) and treated as unreadable where it is opened.
  - Approval reasons are sealed to the scope's admins and stored with the
    grant on the server, but this release has no admin view that fetches
    them, and the approver's client does not keep the reason it sealed.
  - Recipients are fixed when the reason is sealed. An admin added later
    cannot read older reasons. An admin removed later keeps the ability to
    open what was sealed to them while they were an admin.
- **Governance changes not available yet.** Lowering the witness quorum
  (and other changes that the spec puts behind security keys) is refused
  (ruling R11). Tier lowering and moving an item to another scope are
  refused (ruling R23). The emergency stop is refused until plan 4,
  which brings security keys (§89; ruling R12, P6-1). Scope rename or
  split is not built (ruling R12); groups are (§80). Approval policies exist, but can
  only be strengthened (§57). A member enters a scope
  only through an admission (`coffer team admit --scope`): there is no
  "add an existing member to another scope" change. A stalled witness
  handover has no admin-signed recovery yet (§43, N16).
- **A version proves its author, not its acceptance: detected by
  receipts (§85).** A client checks that a stored version is signed by
  an author who was allowed to write it when it was written. The server
  now records each accepted version in the shard chain before it answers,
  and a member's client checks, against the co-signed chain, the record
  of each version it fetched (a receipt, carry-forward N12). A record
  left out is reported as missing; the use is not blocked (detection, not
  gating, P6-6).
- **Names are shown as typed.** Team, scope, member and item names are
  refused if they hold control, format, bidi or other invisible characters
  of Unicode categories Cc, Cf, Zl and Zp, but some invisible or look-alike
  characters of other categories pass. Two members can look alike by
  name: compare fingerprints (the admission prompt and `coffer team
  admit` show them), not names.
- **Signatures are classical.** Identity, approval, log and TLS
  certificate signatures are Ed25519; encryption to a person and the TLS
  key exchange are post-quantum hybrid (X-Wing, X25519MLKEM768). The
  migration path is spec §7.1.
- **Item size.** §42 (ruling R26): at most 768 KiB of content and 64
  admins per scope.

## 54. Threshold approvals: what the server and clients check

**Status: new in threshold approvals (team sharing plan 2).**

How a grant is made and checked when a tier's policy needs `k`
approvals (`coffer team policy SCOPE` shows it):

- **Shares and epochs.** `a_v` of each version is split into one share per
  admin of the scope (scope admins and team admins, sorted by key id),
  any `K` of which give `a_v`, where `K` is the policy's `k` when the
  shares were made. A set of shares is an *epoch*: an unsigned, canonical
  definition (team, item, version, version hash, epoch number, `K`,
  holders) plus one signed record per holder carrying its share, sealed
  to that holder. Epoch 0 is written by the version's author with the
  version; later epochs come from re-share (§55).
- **What releases `W_v`.** The server releases `W_v` only for a grant
  with **max(policy `k` now, the epoch's `K`) distinct valid approvals**,
  each by an admin of the scope who is not the grantee, all bound to
  the share definition the server stored for that epoch (its `K`, epoch
  number and definition hash; `items.CheckGrantDef`), of an epoch that
  completed and is on record. The approvals must agree on every term
  but the approver, the share sealed to the grantee, the reason and the
  end; the grant ends at the earliest end any approver gave. The
  grantee's client combines one share from each approval into `a_v`
  (`items.GrantKey`, the only code that combines shares) and checks the
  result against the version: a wrong share gives "shares corrupt", never
  a wrong value.
- **Pending grants.** With fewer approvals the grant is *pending*: the
  server stores it, refuses `W_v` for it, and tells the grantee nothing
  until it completes (then one notice, ruling P2-11). Admins see pending
  grants in `coffer team requests` ("approved 1/2 by NAME"; a request you
  approved already is marked so and not offered to you again). A second
  admin joins by running `coffer team approve REQID` with no term flag,
  and copies the first approval's terms. A pending grant is dropped at
  the earliest of 7 days, its earliest end, or a newer epoch of its
  version completing (its approvals all name the old epoch); approve
  again then. New approvals are accepted only at the current complete
  epoch.
- **Approving a request whose grant is complete already is refused**
  (client and server; no second grant), before any presence prompt.
- **A complete grant survives a re-share.** It is checked against its own
  epoch's definition, which the server keeps after a re-share (the
  definition and senders only, not the shares), until it expires, is
  used up or is revoked. A re-share changes who holds pieces, not who may
  read: the grant was a decision `k` admins already made. A grant ends
  when one of its approvers is no longer an admin of the scope (every
  client and the server re-check the approvers against the verified
  state). **When an admin is removed because their device or account may
  be compromised, the other admins should also revoke the grants that
  person still holds as a member and edit the items they could reach**
  (§56): the removal ends the grants that admin approved, not grants
  other admins approved for them.
- **Stuck tiers.** A tier with fewer than `k` + 1 admins is *stuck*
  (ruling P2-7; spec §6.5: there must always be someone to approve). New
  approvals are refused there (client and server; "tier stuck"), requests are still
  accepted, and grants already made keep working. `coffer team status`
  and `coffer team policy` list every stuck tier, and `coffer team sync`
  prints a one-line notice. A log entry that would leave a (scope, tier)
  with fewer than `k` admins is refused by the log rules
  (`teamlog.Apply`, run by the server and every client; ruling P2-7).
  Add an admin to unstick a tier.
- **Requests.** The server keeps each request with its sealed reasons
  for 7 days (or until its grant completes), so a second admin whose
  inbox lost it can still see it. At most 64 stored requests per member
  (`store.MaxRequestsPerMember`, 4096 in all): one member cannot fill the
  store and block everyone else. A request that no admin's mailbox
  accepted (full, or too many of that member's requests waiting) is not
  kept and the member is told.
- **Co-signing a policy change shows it.** `coffer team cosign ID` prints
  the change before the agent's confirmation prompt, and for a policy
  the current policy next to the proposed one. If the CLI cannot fetch
  that description it refuses to co-sign: a change that was not shown is
  never co-signed.
- **Raising `k` does not re-key existing versions (controller ruling,
  Task 12 review).** Re-share redistributes the same `a_v`, so a version
  that had a `K` = 1 epoch keeps its exposure to the admins of that time
  (§45, §56). This is a documented limit of plan 2, not a code change:
  after raising `k`, or after removing an admin for compromise, admins
  must create a new version of each affected item (`coffer team edit`) to
  get the `k`-of-N guarantee for it; until then the guarantee for the
  older versions is a server check.
- **Refusals before the prompt.** An approval that would be refused
  anyway (a stuck tier, a grant that is complete already, a second
  approval of your own, terms that differ from the pending grant's) is
  refused before the presence prompt.

## 55. Re-share is not verifiable

**Status: new in threshold approvals (by design of the re-share scheme;
ruling P2-17).**

When the admins of a scope change, or its `k`, each current version's
shares are moved to the new admins without rebuilding `a_v`
(Desmedt–Jajodia redistribution, ruling P2-6). It runs in the admins'
agents, in the background after each sync (every 15 minutes and at
unlock), only while the vault is unlocked, without a presence prompt
(it reveals no `a_v` and grants nobody access; a job that would lower
`K` is refused, §57): holders of the old epoch who are still admins
send signed sub-shares sealed to each new holder; once the server holds
sub-shares from as many such senders as the old epoch's `K`, it freezes
that many senders, those with the lowest key ids among the senders it
holds (normally exactly the first `K` it accepted; after a crash it may
hold more); each
new holder combines exactly their sub-shares into its new share and
posts its record naming the frozen senders. The epoch completes when
every new holder has posted. Then the server keeps only that epoch's
share records: it deletes the sub-shares and every older epoch's
records, and keeps of the older epochs only their definition and
senders (so complete grants of those epochs can still be checked). A
cleanup interrupted by a crash is finished when the store next opens.
Every job an agent does is audited (`team-reshare`) with the senders and
the SHA-256 of each sub-share it used.

Limits:

- **Nobody can check a sub-share.** The scheme has no verifiable shares,
  so a sender (a malicious admin, or a modified coffer) can send a wrong
  sub-share. The new holders then derive shares on a wrong polynomial,
  and nothing shows it until a grant combines them: the grantee's client
  reports "shares corrupt" (the version's wrap key fails), and no value
  is released. This is a **denial of service**, not a disclosure: a
  wrong sub-share gives nobody `a_v`.
- **Attribution is to the frozen sender set, not to one sender.** The
  client reports the epoch and its frozen senders, and each new holder's
  audit names each sender and the hash of the signed sub-share it used.
  The signatures prove who sent which bytes, not which bytes were bad.
- **A new admin cannot fully check the job.** A new holder checks the
  sub-shares' signatures, but it cannot fully check the old epoch's
  definition that the job starts from. A wrong one gives a corrupt epoch:
  a denial of service as above, not a disclosure.
- **Recovery is a fresh version.** The previous epoch's shares are
  deleted when the new one completes (on purpose: keeping them would keep
  a removed admin's share useful, §56), so a corrupt epoch cannot be
  rolled back. An admin writes a new version from the credential's source
  (`coffer team edit`, rotating the credential if needed); its shares are
  made by the author and sealed to the current admins.
- **A re-share needs the admins online.** Until `K` old holders and every
  new holder have each had an unlocked agent that synced, the new epoch is
  not complete: a new admin cannot approve yet ("no share of yours"), and
  grants are approved at the old epoch by its holders. A state change in
  the middle of a job replaces it with a new epoch number.
- **The audit record of a job can be lost.** The agent records a job
  after the server accepted it; if the vault locks between the two, the
  job is done on the server and the local `team-reshare` record is not
  written (the next jobs are recorded as usual).

## 56. A removed admin keeps the shares they held

**Status: new in threshold approvals.**

A removed admin's device may have kept what it fetched while it was an
admin. Re-share (§55) moves the shares to the remaining admins and the
server deletes the old epoch's records, but it cannot reach copies kept
elsewhere:

- **`k` = 1:** a share is `a_v` itself. A removed admin who kept it can
  open that version with its `W_v`, which the server releases only
  against a valid grant to the grantee (so they need a colluding grantee
  or the server host). Edit the item to make a new version: its `a` is
  split to the current admins only.
- **Shares of an epoch with `K` ≥ 2:** one share is useless alone. A
  removed admin needs `K` − 1 other shares **of the same epoch** (from
  other current or former holders of that epoch) plus `W_v`. Shares of
  different epochs do not combine: each re-share draws a new polynomial.
- **But re-share keeps `a_v`.** If the version ever had a `K` = 1 epoch
  while the removed person was an admin (it was written while `k` was 1,
  and `k` was raised later), they held `a_v` itself, and a later re-share
  to `K` ≥ 2 does not take that away. Only a new version does: after
  removing an admin for compromise, edit each item of their scopes
  (`coffer team edit`), rotating the credential where it may have been
  read.
- Approval reasons sealed to a removed admin while they were an admin
  stay readable by them (§53).
- Grants the removed admin approved end with the removal (§54); grants
  other admins approved, including any to the removed admin as a member,
  do not. Revoke and edit as in §54 when the removal was for compromise.

## 57. Policy changes: raising `k` ends grants; weakening needs plan 4

**Status: new in threshold approvals (rulings P2-4, P2-15).**

- **Only strengthening is possible in this release**: a higher `k`, a
  shorter ceiling, or a reason required. Any weakening (a lower `k`, a
  longer ceiling, dropping the reason) is refused
  (`teamlog.ErrNeedsKeyCheck`): it needs the security-key check of
  plan 4. The `top` tier is refused (`teamlog.ErrNotImplemented`). A
  policy is a team-log entry signed by two team admins; `k` is 1 to the
  scope's admins minus one at that entry, and an entry that changes
  nothing is refused.
- **Deleting a scope keeps its policies.** Two team admins can delete a
  scope that has no members and no scope admins, even while it holds
  items (team admins are admins of every scope, and the items stay on
  the server). The scope's policies stay in the team state, and a scope
  re-created under the same name inherits them, so deleting and
  re-creating a scope cannot weaken its policy (final review I-1;
  ruling P2-18 said the opposite). The re-creation is refused if the
  team then has fewer admins than an inherited `k` (P2-7). The prompt
  for the deletion and for the re-creation says so. A name that differs
  only in case is a different scope: it starts from the defaults, and
  the deleted scope's items do not belong to it.
- **A re-share never lowers `K`.** Every admin's agent refuses a
  re-share job whose new `K` is below the old epoch's (a sender sends
  nothing, a new holder derives nothing: `teamlog.ErrNeedsKeyCheck`),
  whatever the server lists. With a lower `K` the sub-shares would
  carry more of `a_v` than the old threshold allowed (at `K` = 1 each is
  the sender's whole share), so this is checked by the agents, not only
  by the policy rule.
- **Raising `k` ends grants with fewer approvals.** A grant needs
  max(policy `k` now, its epoch's `K`) approvals, so after `k` goes from
  1 to 2 every grant with one approval stops opening: the server refuses
  `W_v`, and each member's client drops it at its next sync and says so
  (`coffer team sync` and `coffer team status`: "the item's policy now
  needs more approvals than it has; request access again"). Members
  request again, and `k` admins approve.
- **The shares follow at the next re-share, but `a_v` does not change.**
  Existing versions keep their epoch's `K` until the admins' agents
  re-share them to the new `k` (§55); a grant still needs max(`k`, `K`)
  approvals meanwhile. Re-share never changes `a_v`, so every admin of
  the time a version was at `K` = 1 keeps `a_v` of it. **After raising
  `k`, create a new version of each affected item (`coffer team edit`)**:
  only a version written after the raise has the `k`-of-N guarantee in
  §45; older versions have the server's check only (controller ruling,
  §54). The change's description says that older versions keep their
  exposure until edited, where it is shown in full: `coffer team cosign`
  prints it before its confirmation prompt, `coffer team policy set`
  prints it after the proposal was sent, `coffer team pending` lists it,
  and the audit record holds it. **The OS presence prompt (Windows Hello,
  Touch ID) does not show it**: the prompt cuts its reason ("propose: "
  or "co-sign: " and the description) at 48 characters, which keep the
  scope and tier being changed, so the warning never fits. Read it in
  the CLI output before answering the prompt: for every team prompt
  whose reason can be cut (founding, invite, join, admit, reset,
  proposals, co-sign, approve, revoke), the CLI first asks the agent for the
  prompt's text and the details it will sign (team-preview: no prompt,
  nothing done) and prints them in full to stderr, then sends the
  operation with their digest; the agent refuses before its prompt if
  what it would confirm is not exactly what was printed. The founders'
  fingerprints, and an approval's version, grantee fingerprint, window,
  uses, rights and reasons, are read there. The preview is never cut
  (control, bidi and newline characters are replaced, as in a prompt, but
  there is no length cap), and each value to check (a fingerprint, the
  scope, tier, `k`, window, uses) has a line of its own with a fixed
  label, ahead of names and reasons, which are quoted: a long name, or
  one holding a fake "(fingerprint ...)", cannot push the real value out
  or pass for it. A joined approval's request reason is shown only when
  the request is in this admin's inbox, as `team requests` does. Limit: a client other than
  the CLI can skip the preview, and then only the cut prompt is shown.
- **Which versions are affected: `coffer team list` and `coffer team
  status`.** The server's item list carries each current version's
  epoch-0 `K` (the `k` when it was written; `K` never goes down across a
  version's epochs, so this is the lowest it ever had). `coffer team list`
  marks a version written at `k` = 1 in a tier whose `k` is above 1 now
  ("written at k=1 (server says): edit it"), and `coffer team status`
  lists them ("k=1-era versions", or "none reported by the server"). Limits: the value is **the server's claim, not
  verified** by the client (as the complete flag in §59): a server that
  lies can hide the mark, so after raising `k` because an admin may be
  compromised, edit every item of the scope and tier anyway. A version
  whose `k` when written is unknown (the server could not read it, or an
  older agent) is marked "k when written unknown", never left blank;
  `coffer team status` says "not checked" until an item list was fetched
  since the unlock (`coffer team list`). The mark is about the current
  version only: older versions of an item are not listed (a grant covers
  one version, and only the current one can be approved).
- **A change cannot leave too few admins.** A removal of an admin or a
  scope admin, or a policy change, that would leave a (scope, tier) with
  fewer than `k` admins is refused (ruling P2-7); one that leaves `k`
  admins makes the tier stuck (§54). With `k` ≥ 2 a scope therefore needs
  `k` + 1 admins to stay usable when one admin is away or removed.

## 58. The re-share gate is server-enforced only

**Status: new in threshold approvals (ruling P2-9).**

The server refuses (code `CodeReshareFirst`, "let its re-share complete
first") a log entry that would leave a current version's complete epoch
with fewer than its `K` holders who are still admins of the scope, when
the entry lowers that count. Example: holders A, B and C with `K` = 2; D
and E are added; removing A and B before the re-share to D and E
completes would leave only C, and nobody could approve that version
again. The admins wait for the re-share, then remove.

- **Clients and witnesses do not check this.** The log rules
  (`teamlog.Apply`) do not see item epochs, and a client does not see
  every item's epochs. A malicious or faulty server can skip the gate:
  that costs availability (a version nobody can approve again until an
  admin writes a new one), never secrecy.
- The gate refuses only entries that **lower** the count below `K`. An
  entry on a version that is short already (for example after an earlier
  gate was skipped) is not refused, so the entries that repair it are not
  blocked either. Such a version stays without approvers until it is
  re-shared or edited.
- **The gate fails closed.** If the server cannot read an item's current
  version or share definition, it refuses every log entry (a storage
  error, logged) until the item can be read again, rather than skip it.
- **The gate skips the items of a deleted scope (ruling, follow-up to
  plan 2).** A deleted scope's items stay on the server with their last
  complete epoch, and its policies are kept (§57), so a scope re-created
  under that name owns them again and they may need a re-share then. But
  no re-share can run while the scope is deleted: it has no admins, so
  the server plans no job for its items and abandons one in progress. If
  the gate counted those items, any removal of a team admin that would
  leave fewer than the epoch's `K` of its holders as team admins would be
  refused until two team admins re-created the scope and its re-share
  completed, including the removal of an admin
  whose device or account may be compromised. Holding that removal back
  is worse than the loss it would prevent, so the gate does not count
  them. The cost is availability only: if team admins who hold shares of
  such a version are removed while the scope is deleted, and the scope is
  re-created with fewer than the epoch's `K` of its holders as admins,
  that version cannot be re-shared or approved again (no sender set can
  be frozen). Nobody gains access. An admin writes a new version from the
  credential's source (`coffer team edit`), whose shares go to the
  current admins. To avoid it, re-create the scope and let its re-share
  complete before removing team admins, or edit its items after
  re-creating it. (`TestReshareGateSkipsDeletedScope` pins this.)

## 59. Smaller threshold-approval limits

**Status: new in threshold approvals.**

- **A server can hide requests.** The admins' request lists leave out a
  request whose grant the server reports as complete. That flag is not
  verified by the client (it does not fetch every grant's approvals to
  check), so a lying server can hide a request from the admins. It could
  equally not deliver it: this is a denial of service only, and grants
  are still checked in full before anything opens.
- **Grants per vault at large `k`.** Each held grant is one vault item
  holding every approval (with its sealed share and envelopes), and the
  vault file is at most 16 MiB: at `k` = 64 that is about 50 grants per
  member. A grant that does not fit fails visibly when it is stored;
  smaller `k` leaves far more room.
- **Revoking a pending grant** drops it silently; the grantee was never
  told about it.
- **The re-share audit record can be lost** when the vault locks while a
  job is committed (§55).

## 60. Desktop app: what the page holds in memory

**Status: new in the desktop app (spec §8.4).**

The desktop app never holds a key and decides no access: every secret
comes from the agent, request by request. Some of them do reach the page,
which runs in the WebView2 engine's renderer process:

- a revealed value, while it is shown (it hides after 30 s, when the
  window loses focus and on a lock);
- a TOTP code, until it expires;
- what the person types: the vault passphrase, a lock password, new field
  values. Each field is emptied as soon as the request is sent.

Copying a field, quick-access copy and saving a file field never reach
the page: the value goes from the agent to the host and on to the
clipboard or the file.

**Residual:** JavaScript strings cannot be wiped. A revealed value or a
typed password may stay in the renderer's memory until it is reused or the
process ends. The limits:

- values are shown briefly;
- a lock ends the renderer: the host closes the page's engine controller
  and opens a new one, and the old renderer process exits (spike ruling W4;
  tested: `TestLockWhileRevealed`);
- when the event connection to the agent was down or lost events, the
  next sync drops the page as if locked (`TestEventsResyncDropsUsedPage`);
- same-user malware can already read the screen and the process
  (team spec §13).

The host's own copies are wiped where it holds them as byte slices: the
page's message, a copied or saved value, and the reply bytes once posted.
Two copies cannot be wiped: a revealed value and a TOTP code are turned
into Go strings to build the JSON reply, and the JSON encoder keeps its
own buffer. They stay in the host's memory until the garbage collector
reuses it, as the page's do in the renderer.

## 61. Desktop app: the engine's own network traffic

**Status: new in the desktop app (spec §8.3; spike ruling W6).**

The app has no network code. The guard of ruling R16 covers
`internal/desktop/...` and `cmd/coffer-desktop` (`TestDesktopNoNet`). The
page can reach nothing either:

- its CSP sets `connect-src 'none'`;
- the host refuses every request that is not to `https://app.coffer.invalid/`;
- every navigation elsewhere, new window, download and permission request
  is cancelled;
- SmartScreen, autofill, password saving and the other engine services
  that can be turned off are off, and read back after start.

The WebView2 engine is still Microsoft's browser engine. What was measured
(ruling W6): with the page loaded for 22 s, neither the app nor any of its
`msedgewebview2.exe` processes had a remote TCP connection open (sampled
every 2 s).

**Residual:**

- UDP and DNS were not measured.
- The Evergreen WebView2 Runtime updates itself through Microsoft's update
  service, a system service outside the app. Its traffic is the
  runtime's, not coffer's, and coffer cannot turn it off.
- A future runtime version may add background services that the settings
  do not cover. Each WebView2 runtime update is outside coffer's release
  process.

## 62. Desktop app: screen-capture exclusion depends on the OS

**Status: new in the desktop app (spec §8.5; spike ruling W3).**

On Windows 10 2004 and later, the main and quick-access windows are
excluded from capture (`SetWindowDisplayAffinity`,
`WDA_EXCLUDEFROMCAPTURE`, read back after setting; tested:
`TestCaptureAffinity`). A GDI capture of the window's area shows what is
behind it (ruling W3).

**Residual:**

- The Windows Graphics Capture path (Snipping Tool, Xbox Game Bar, a Teams
  share) is not yet checked by hand
  ([verification status](verification-status.md)).
- Exclusion does not stop a camera, or capture by a driver or by malware
  running at kernel level.
- The person can turn exclusion off, for example for a screen-sharing
  support session.
  - Turning it off or on is recorded in the audit log (kind `ui-capture`,
    action `capture-off` or `capture-on`), keyed while the vault is
    unlocked and unkeyed while it is locked.
  - Repeats from one program within a minute are counted, not written one
    by one, as refusals are.
  - Exclusion turns back on when the app restarts.
- macOS (`NSWindow.sharingType = .none`) is best effort: ScreenCaptureKit
  on macOS 15 and later is reported to ignore it. Linux has no known
  mechanism. Both come with the later macOS and Linux parts of the
  desktop app, so the team spec §13 mitigation holds on Windows only.

## 63. The desktop app is Windows-only, and does not manage the vault

**Status: new in the desktop app (spec §2.1, §3).**

This release of `coffer-desktop` runs on Windows only. On macOS and Linux
it exits with a message, and the CLI remains the way in (parts 5–6 of the
plan bring the other platforms).

The app also does not do the rare, high-stakes vault operations. It shows
the CLI command instead:

| Operation | CLI command |
|---|---|
| Create a vault | `coffer init` |
| Restore from a backup | `coffer restore` |
| Move to another machine | `coffer enroll-request`, `coffer enroll-approve`, `coffer enroll-complete` |
| Change the passphrase or the recovery key | `coffer passwd`, `coffer rotate-recovery`, `coffer rekey` |
| Presence PIN, device upgrade | `coffer device pin`, `coffer device upgrade` |
| Team founding, invites and joining | `coffer team ...` |

The app does not offer browser autofill. Use quick access and the
clipboard.

Each window runs its own WebView2 engine profile: one for the main window,
one for quick access. Each is wiped at start. Two profiles mean two engine
browser processes, so memory use is roughly that of two small Edge tabs.

## 64. Alpha builds may be unsigned

**Status: the first alpha (`v0.1.0-alpha.1`); release stream, plan
2026-12-16, ruling A7.**

The release workflow Authenticode-signs the Windows programs only when the
project's signing secrets are configured
([releasing](../setup/releasing.md)). Until then, alpha releases ship
**unsigned** Windows programs, and the release notes say so. The macOS
binaries are unsigned in every release so far (no Apple Developer ID).

What that means:

- Nothing in the file itself says who built it. The checks that remain are
  `SHA256SUMS` and the Sigstore build-provenance attestation for each
  archive ([checking a download](../setup/verifying-a-release.md)). They
  hold only if you run them before unpacking. Once installed, an unsigned
  binary that something has replaced looks the same as the real one.
- On Windows, SmartScreen warns when a program from the download is
  started directly. `install.ps1` removes the download mark from what it
  installs, so the installed copies start without that warning or any
  other check of who built them. Where Smart App Control is On (Windows
  11), unsigned programs do not run at all.
- On macOS, Gatekeeper refuses to start the binary until the quarantine
  flag is cleared.
- The desktop spec's rule "no Windows release of the app ships unsigned"
  (spec §13.1) is relaxed for alpha pre-releases only. It binds the first
  non-alpha release.

`WebView2Loader.dll` is always Microsoft-signed, and the app checks both
its hash and its signature before loading it.

## 65. The alpha installs per user

**Status: the first alpha; release stream ruling A6.**

`install.ps1` installs into `%LOCALAPPDATA%\Programs\coffer`, which your
account can write, instead of the per-machine, admin-only `Program Files`
folder of desktop spec §13.1. No administrator rights are needed, but any
program running as you can replace `coffer.exe`, `coffer-desktop.exe` or
the loader DLL there. The app's loader check still refuses a replaced DLL.
Such a program can already read what you type and drive your session
([§7](#7-requester-identity-pid-reuse-and-borrowed-sockets)), so this adds a quieter way to
persist rather than a new kind of access. The Start menu shortcut and the
sign-in entry point into the same folder.

The signed per-machine installer of spec §13.1 replaces this.

## 66. No MSI or MSIX installer yet

**Status: the first alpha; release stream ruling A5.**

The alpha's Windows installer is the zip plus `install.ps1`. There is no
MSI or MSIX package, so coffer does not appear under **Installed apps**.
Uninstall it with `install.ps1 -Uninstall`. Building an MSI with WiX
would add a third-party build tool to the release pipeline. An MSIX
package needs a signature to install and raises the data-folder
virtualisation question of spec §13.1. The planned route is a small Go
builder that drives Windows' own `msi.dll` (no cgo, no third-party tool),
once signing is in place.

## 70. One-use unlock: app identity and look-alike dialogs

**Status: new in the desktop app, part 2 (spec §10.8).**

A locked SSH key or git credential (see
[§36](#36-locked-items-are-not-usable-by-ssh-or-git)) can be used once,
with the person's approval through the desktop app, when its item allows
it ("Allow one-use unlock" on the item). The agent sends the request to
the app only if the app passes an identity check. On Windows the check
is:

- the executable is `coffer-desktop.exe` in the same folder as the
  agent's own `coffer.exe` (final paths, links resolved);
- that folder and both files can be written only by Administrators,
  SYSTEM or TrustedInstaller;
- both files carry a valid Authenticode signature (no user interface, no
  network revocation check) from the same leaf certificate.

A development build (not installed, or unsigned) fails the check, so
one-use unlock is off there: requests are refused as before (`item
locked`). So does an install in a folder the user can write, such as a
per-user install under `%LOCALAPPDATA%`, and an unsigned release: same-user
malware could replace the app there. One-use unlock needs a signed build
installed for all users (for example under `C:\Program Files`). On macOS
and Linux the check always fails in this release.

**What the check stops:** a copied, replaced or look-alike program
started by same-user malware does not receive unlock requests and cannot
answer one (`unlock-once` from any other requester is refused and
audited).

Starting the genuine app with settings that open its page to another
program does not work either: the app removes every `WEBVIEW2_*`
environment variable (browser folder, extra browser arguments such as a
debugging port, a debugger pipe) before its engine starts. WebView2
policies set in the registry by an administrator still apply.

**What it does not stop:**

- code injected into the genuine running app, or a borrowed pipe handle
  ([§7](#7-requester-identity-pid-reuse-and-borrowed-sockets)); such
  malware can already read the screen and the process;
- a look-alike dialog drawn by any program that asks for a lock password.
  It gets nothing from the agent by itself, but a person who types the
  password into it has given the password away.

The agent's own presence prompt, which names the item and the requester,
stays the last word: no one-use unlock happens without it. The lock
password is still checked by the agent, and wrong ones count toward the
item's backoff as for any locked field.

## 71. One-use unlock: vaults with it cannot be opened by older builds

**Status: new in the desktop app, part 2 (spec §10.2).**

The item flag that allows a one-use unlock is stored in the vault body.
While at least one item has it on, the body is written as version 4;
with none, it is written as before (version 2, or 3 with internal team
data), so a vault that never uses the feature stays readable by older
builds.

A build from before part 2 refuses a version 4 body ("unknown body
version"). This is the rule of
[§38](#38-no-downgrade-to-an-older-coffer): there is no downgrade. To
open such a vault with an older build, turn the flag off on every item
first (the vault is rewritten at the older version), or restore a backup
made before it was turned on.

The flag needs the item's SSH key or git field to be locked: removing the
lock, or changing the item so the field is no longer locked, clears it.

## 72. One-use unlock: holds and the SSH client's own timeout

**Status: new in the desktop app, part 2 (spec §10.3).**

A request for an item with one-use unlock is held while the app asks the
person, then refused if no answer comes:

- the hold lasts at most 60 s;
- at most one request per item is held at a time, and at most 4 in all;
  a further request is refused at once (`item locked`), as is any request
  while the app is not attached;
- a lock of the vault, the agent stopping, or the SSH or git client going
  away ends the hold.

SSH clients and git have their own timeouts. A client may give up before
the person answers; the answer then finds nothing to unlock, and the
dialog closes when the agent ends the request. Answer the dialog
promptly, or cancel it so the client can move on.

Each approval is good for one signature or one credential, with no grace
window: every new SSH connection or git credential request asks again.

Forwarded and unbound SSH requests (`ssh -A`, older clients) are held
like any other: the dialog says FORWARDED, or that the host is unknown,
before anything else, and the audit entry records it. Refuse a request
you did not expect.
## 80. Groups: what the server and clients check

**Status: new in groups (team sharing plan 3; spec §20).**

A grant can go to a group of a scope instead of one person (spec §6.2).
The group has one key pair, made by a member (§81), whose private half is
wrapped to each member's identity key. Each approver seals their share
once, to the group key. A member opens a group grant with their wrap of
the key, the approvals' shares (or their re-wraps after a re-key) and
`W_v`, which the server releases to that member, sealed to their identity
key. `coffer team groups [--keys]` lists the groups, their members, the
re-key count, the admins outside each, and whether the key is ready.

What each rule rests on:

| Rule | Server | Clients and witnesses | Class |
|---|---|---|---|
| Only a member of the group opens a group grant | Releases `W_v` only to a caller who is, in its current state, a member of the item's scope and of the group (PF3-4) | The member's own client checks its membership on its verified state before it uses a grant | Cryptographic against anyone who never held the group key: the shares are sealed to it, and it is wrapped only to members. Against a removed member plus the server host: **not held** for the versions granted while they were in the group (§82, P3-16) |
| No approver is a member of the grantee group (spec §6.3) | Refuses such an approval (`ErrApproverInGroup`), and refuses `W_v` for a grant one of whose approvers has joined the group since | The approving agent refuses before its presence prompt; `ValidPending` and every member's client re-check it at each use, on the verified state; a grant whose approver joined the group stops for everyone, and members are told to request again | Server-enforced and client-checked. Cryptographically, an approver in the group holds the group key and so reads every share sealed to it: they count as one of the `k`, and the other `k` − 1 shares still had to be sealed by other admins |
| Removing a member from the group | Refuses that member's `FetchW` on every group grant at once (`CodeNoGrant`) | The member's client drops its cached parts of the group's grants at its next contact (sync); until then cached unlimited parts still open, as for personal grants (§49) | See the first row: **not held** against the server host for versions granted while they were in (§82) |
| Adding members needs `k` admins (P3-20) | Keeps the pending change and collects co-signatures until the count is met (PF3-1): `coffer team cosign` prints "Co-signed: H of N signatures" until the last one | Every client and witness checks the signatures in the log rules (`teamlog.Apply`): max(2, the highest `k` of the scope's `standard` and `sensitive` policies) distinct admins of the scope for an entry with any addition, 2 for a removal-only entry | Cryptographic: the server cannot sign log entries. A scope whose `k` is above 16 cannot add group members at all (§84) |
| A requester who leaves the scope or the group does not end a group grant (PF3-4) | Checks the requester at the first approval (`checkRequest`), and at each release checks the **releasing** member, not the requester | The approving client checks the requester at the first approval (`PrepareApprove`) | Server-enforced and client-checked, by design: the grant is the group's (P3-6) |
| Who may revoke a group grant | The requester, only while still a member of the group and its scope; otherwise only the scope's admins (`CodeNotAdmin`). Other members may not | — | Server-enforced. Revoking only takes access away |
| The group key is a member's | Stores the key record and wraps; freezes the first key uploaded for a re-key count (P3-9) | A client accepts a key only if a current member signed it and it names the group's current re-key count, on its verified state (P3-4). An older key is accepted only when its hash is pinned by the grant's approvals (T8-1) or named by re-wraps whose combined shares open the item (T8-3). For an older key, wrap or re-wrap whose signer has left the team, the signature is checked against the key history of the verified log, which keeps removed members' keys; a signer who was never in the team is refused | Cryptographic: the server cannot forge a member's signature. It can show different member-made keys to different approvers, which costs availability, never secrecy |
| A grant needs `k` admins outside the group | Refuses an approval when fewer than max(policy `k`, the epoch's `K`) admins of the scope are outside the group (`ErrGroupNoApprovers`) | `coffer team groups` shows the count and warns (against the policy `k`; an older version's `K` may be higher, PF3-6) | Reported, not prevented: the log does not refuse a membership change that leaves too few (P3-15) |
| The item's scope is the group's scope | Refuses a request or approval for an item of another scope | Checked by the approving client and in `ValidGrant` | Server-enforced and client-checked |
| A pending group grant is tied to the re-key count | Drops a pending grant once its re-key count is not the group's (`CodeGroupChanged`, retryable); while the current count has no complete key, approvals get `CodeGroupKeyPending` (P3-10) | The approving client reads the re-key count from its verified state | Availability only: approvers approve again after a removal |
| `top` | Refused for groups (`ErrNotImplemented`, P3-1) | Refused | — |

- **A lagging client is not told it was attacked.** When a group key is
  signed by someone who is not a member in the client's verified state,
  the client refreshes its state once before it refuses the key (a member
  added since its last sync may have made it). The approve path,
  `coffer team groups --keys`, a use and the background key jobs all do
  so, and so does a key above the state's re-key count (a removal
  re-keyed the group since the last sync); one still above it after the
  refresh is refused. The jobs also refresh once for a job at a newer
  re-key count, or
  naming a group or member their state does not have yet. If that refresh
  fails, the refusal is reported with the refresh's error. A key signed by
  someone who was never in the team, or a
  departed member's id with a bad signature, is always refused. The same
  holds for an older wrap or re-wrap: when its signer has left the team,
  the signature is checked against the key history of the verified log,
  and a signer never in the team is refused. In such refusals, a name
  whose signature failed or was not checked is marked "(unverified)".
- **Deleting a scope.** `coffer team scope delete` is refused while the
  scope has a live group ("still has groups; delete them first"). The log
  checks the scope's admins and members first, so a scope whose group has
  members reports "still has members". Deleting a group
  (`coffer team group delete`) stops every grant of the group at once; its
  id is kept as a tombstone and is never used again (P3-11).

## 81. Group keys are made by members

**Status: new in groups (rulings P3-4, P3-9, P3-14, P3-18, T7-3, T7-4,
T7-5, T8-1, T8-3, T8-3a); detection and alerts: plan 6 (P6-15; §85,
§86).**

Only an agent of a current member of a group generates the group's key
pair, wraps it to the members and re-wraps grant shares to it. An admin
outside the group never holds the private half: if one did, they could
open every share sealed to the group, which would void "approvers are not
in the grantee group". The private half is a 32-byte seed, opened only
inside the agent's key store for one operation and wiped after it; it is
never stored (P3-12).

- **A member can leak the key, as they can leak the secret.** A member who
  gives the key away gives away the shares sealed to it; with `W_v` (from
  the server host, or a member who fetches it) that opens the group's
  versions. This is the same trust as giving the member the secret. A
  removed member keeps the old key (§82).
- **A re-key waits for a member's agent.** The jobs run in the background
  after each sync, only while that member's vault is unlocked, without a
  presence prompt, and are audited as `team-group-key` (P3-14). Until one
  member's agent has made the new key, wrapped it to every member and
  re-wrapped every live grant, the group is "re-keying": new approvals get
  "group key pending", and existing grants open through the latest
  complete key. If the vault locks right after a job finished on the
  server, the local audit record of that job can be missing.
- **An abandoned attempt.** An attempt not complete within `GroupKeyLife`
  (1 hour) is abandoned at the server's tick, with its wraps and
  re-wraps, and another member may try (P3-9). The member whose attempt was
  abandoned is not offered the next attempt at that re-key count for one
  `GroupKeyLife` while another eligible member exists (T7-4), so one
  fast-polling member cannot hold the group "not ready". An attempt whose
  start lies in the future (a clock set back) counts as expired (T7-5).
- **Stall windows of up to an hour.** If the generator's vault locks
  right after its key upload, before its own wrap, the attempt has nothing
  to resume from and waits out `GroupKeyLife`: the new private half was
  never stored (P3-12), the lock closes the connection, and the server
  cannot tell a lost attempt from one whose uploads are still on the way
  (from another device of the same member, say), so it does not abandon
  it early. A group of one member whose
  job is cut short during the re-wraps also waits out `GroupKeyLife`: no
  member is missing a wrap, so the server lists no wrap job to resume it.
- **A malicious member can disrupt the group, not read more than a
  member (T7-3).** A member acting as generator can upload wraps or
  re-wraps that do not open. This is an insider denial of service:
  - it is attributable: every wrap and re-wrap is signed by the member who
    made it;
  - each member checks its own wrap (the seed's public key must equal the
    key record's), and a grant whose re-wraps do not open fails at use with
    "shares corrupt", naming the wrapper or re-wrapper and the key's
    generator;
  - the remedy is to remove that member from the group. If its wraps of
    the latest complete key do not open for anyone left, no member can
    re-wrap and the group stalls. The server then falls back: once a key
    job from that key has been offered for `GroupKeyLife` (1 hour) with no
    key stored, any member's agent makes a fresh key with no re-wraps.
    When it completes, the grants it could not re-wrap are revoked, each
    requester is mailed, and the requesters request again. Admins can
    also delete the group and create it again. Items stay with their
    owners, and nothing is disclosed (a forger cannot make valid shares).
    The server logs the fallback;
  - the fallback wait is kept in the server's memory: a restart starts
    it again. It also fires when the holders are only slow, offline or
    locked for more than an hour after the first offer, and then grants
    that could have been re-wrapped are revoked too;
  - a fresh key's attempt cut short (a lock after the generator's own
    wrap) is resumed with no re-wraps, and a key job handed out from the
    old key just before the fallback is resumed from that key, so it
    still re-wraps what it can. Both are remembered in the server's
    memory only: after a restart such a resume is listed from the old
    key, a fresh attempt's resume then skips, the attempt lapses after
    `GroupKeyLife`, and the fallback's wait starts again, so recovery can
    take about one more hour;
  - the server cannot detect it at upload, because it cannot open a
    wrap or a re-wrap. Detection is by the members instead (P6-15):
    every signed version carries a commitment to `a_v` (SHA-256 with a
    label, the team, item and version); a use checks the combined
    shares against it before it fetches `W_v`, and a key job checks
    them before it re-wraps onward. A recipient whose wrap does not
    open, or a key job that finds a bad grant, sends a signed report.
    The key job then aborts: it uploads no key and no wraps, so the
    fallback above makes a fresh key with no re-wraps and so revokes
    every live grant of the group, good ones included (T9-5; members
    request again). The server
    alerts the scope's admins naming the reporter and the signers,
    blaming none, and does not abandon the attempt on a report (§86).
- **Any holder can wrap a newcomer first.** A member is wrapped once at
  each re-key count: the server keeps the first wrap it receives for that
  member. So any member holding the complete key, not only its generator,
  can upload a wrap for a newcomer that does not open, and the newcomer
  cannot use the group's grants until the next re-key. This is
  attributable: the wrap is signed by the member who made it, and the
  newcomer's error names them. The remedy is the same: remove that
  member, which re-keys the group.
- **Older keys and re-wraps after a member leaves (T8-1, T8-3, T8-3a).** A
  key at an older re-key count whose generator has since left is accepted
  for opening and re-wrapping a grant when the grant's approvals pin its
  hash, or when re-wraps of that grant name it and their combined shares
  open the item. A re-wrap at an older count made by a member who has left
  is accepted when it binds to the grant (team, grant, item, version,
  approver, group, re-key count and key hash). Where the item's `W_v` is
  at hand (a use, or a cached unlimited grant in a key job) the client
  checks that the combined shares actually open the version and refuses,
  naming the re-wrapper, if not. Without this a generator who left would
  stall the group for good. **Closed by the commitment (plan 6,
  P6-15):** where `W_v` is not at hand, the key job checks the combined
  re-wrapped shares against the version's commitment to `a_v` before it
  re-wraps onward, and refuses and reports garbage, so garbage no longer
  travels to the next re-key. Every hop is checked, so "provenance
  beyond one hop" and "an audit record of unchecked onward re-wraps" are
  moot. The check holds `a_v` only inside `items`, wiped at once.
- **Re-wraps near an expiry.** A key job re-wraps grants that expired up
  to 10 minutes ago by this computer's clock as well (T8-2), so a member
  whose clock runs slow does not leave a grant the server still counts as
  live without re-wraps.

## 82. Removing a member from a group

**Status: new in groups (rulings P3-16, P3-19, T7-1); rotation lists:
plan 6 (P6-16, §88).**

Removing a member (`coffer team group remove SCOPE/NAME MEMBER`, or
removing them from the scope or the team) raises the group's re-key
count. The server refuses that member's `W_v` for every group grant at
once, and the remaining members' agents make a new key and re-wrap the
live grants to it. What the removed member keeps:

- `D_v` of every version they opened, as any grantee does (§49);
- cached parts of the group's unlimited grants, until their client's next
  sync drops them (a modified coffer can keep them);
- the old group key, and with it every share that was sealed to it.

**With the server host, they can open every version granted to the group
while they were in it** (P3-16): the host holds `W_v`, and the old key
opens the approvals' shares. This rule is therefore server-enforced only.
Re-wraps do not change it: they serve the members who stay and newcomers.
The remedy is a new version of each such item (`coffer team edit`),
rotating the credential where it may have been read. **Rotation lists
(plan 6, P6-16, §88):** at the removal the server flags every version
with a complete grant to the group whose window overlapped the last 90
days, whether or not the member fetched it (over-flagging is safe), and
`coffer team rotate-list` lists them until a newer version is written.
The list tells the admins what to re-version; it re-versions nothing.
The knock key is not rotated: the person is still in the
team.

- **A whole-group rotation revokes the live grants (P3-19).** An entry
  that removes every member holding the latest complete key (an on-call
  rotation that removes everyone and adds the new people) leaves nobody
  who can re-wrap. The server then revokes the group's live grants,
  mailing each requester, and offers the key job to any member. The new
  members request again.
- **Grants that cannot follow a re-key are revoked (T7-1).** When a new
  key completes, every group grant that was neither approved at that
  re-key count nor re-wrapped to it is revoked as orphaned, and its
  requester is told. A grant whose approver joined the group during a
  re-key (so no member may re-wrap it) is lost this way and must be
  requested again.
- **Pending grants.** A pending group grant is dropped by the removal
  (P3-10); approvers approve again once the new key is ready.
- **Until the new key completes** (P3-18), members can still use grants
  whose parts they cached, and grants whose key the approvals pin (§81);
  new approvals wait for the key.

## 83. Group grant terms

**Status: new in groups (rulings P3-7, P3-8).**

- **Use only.** A group grant gives use rights; `--edit` for a group is
  refused.
- **Uses are counted for the whole group.** The grant has one counter, as
  a personal grant does: "one use for whoever is on call". Each release
  records the member who fetched `W_v`.
- **Reasons.** The approval's reason is sealed to the requester and the
  scope's admins. Other members see that a reason exists but cannot read
  it.
- **Delivery.** Only the requester is mailed when the grant completes.
  The other members learn of it at their next sync, when their client
  pulls the list of the group's complete, unrevoked, unexpired grants
  (paged, at most 4096 ids a page, and at most 65 536 ids in all: a
  longer list is refused and drops nothing). A grant missing from a
  complete list is dropped from the member's cache. A revocation mails only the requester;
  the others drop the grant at their next sync.
- **First use.** The first use of each group grant on a device fetches
  the member's wrap of the group key (one more round trip); the key is
  never stored (P3-12).
- **No prompt for a group request.** `coffer team request --group` raises
  no presence prompt and prints no preview, like any request (PF3-9): the
  approval is the gate.

## 84. Smaller group limits

**Status: new in groups.**

- **Sizes (P3-3, P3-13).** One `GroupMembers` log entry adds or removes at
  most 1024 members (`teamlog.MaxGroupBatch`; the CLI refuses more), so a
  10 000-member group takes 10 entries. A wrap upload carries at most 256
  wraps (`proto.MaxWrapBatch`), a job list at most 64 jobs
  (`proto.MaxGroupJobs`), and a group-grant list page at most 4096 ids
  (`proto.MaxGroupGrants`). `coffer team groups --keys` checks at most 64
  groups' keys.
- **Measured re-key (Task 11, `TestRekeyTenThousand`).** A re-key of a
  10 000-member group (9 999 members, 5 live grants) took 3.03 s on the
  reference PC, through 40 wrap frames; the largest frame was 402 KB, under
  the 1 MiB frame limit. The server stores about 15 MB of wraps for one
  re-key count of such a group and drops the older count's at completion.
- **More than 16 signatures (fails closed).** A log entry carries at most
  16 signatures (`teamlog.MaxSigs`). Adding group members needs as many
  admins as the scope's highest `k` (P3-20), so in a scope whose `k` is
  above 16 adding to a group is refused ("needs N signatures, more than
  16"). Such scopes cannot add group members; removals still work.
- **`GroupKeyLife` (1 hour).** A re-key attempt that stalls holds new
  approvals for the group for up to an hour (§81). A re-key that no
  member can start (no remaining holder's wrap opens) falls back to a
  fresh key one hour after the first offer, revoking the grants it cannot
  carry (§81).
- **Bounds against the server (final review I-4).** A member's agent
  holds at most 65 536 group grant ids from one listing, in at most 1024
  pages. A server that lists more is refused, and that listing drops
  nothing from the cache. A key job fetches at most 16 384 grants. When
  the member's groups list more, the job is skipped and audited. If no
  member can run it, the group falls back to a fresh key as above.
- **Re-key count.** A group's re-key count stops at 4 294 967 294:
  0xffffffff is the protocol's "latest" and "none" marker. A removal that
  would reach it is refused ("re-key count exhausted; delete and re-create
  the group"). That is far beyond any real group's life.
- **A pending change is tied to the log's position.** A proposed change
  names the log entry it follows. This includes a group addition that
  collects `k` signatures. If any other change is appended before its last
  co-signature, the signatures collected so far no longer count: the
  server drops the pending change when the log moves, so the next
  `coffer team cosign` answers that the change is not in
  `coffer team pending` "(expired, or the log moved)". A co-sign that
  races the move answers "the team log moved; propose the change again".
  Either way the change must be proposed again and co-signed from the
  start.
- **Log replay grows with the square of the team's size (deferred to
  plan 7).** Each client and the server verify the log by applying every
  entry to a copy of the whole team state, so the cost grows with
  entries × members. Measured with a 10 000-member team (Task 11): server
  start about 17 s, each client's first sync about 16 s, a new witness's
  first co-signature about 45 s. Writing 10 000 entries in bulk takes about
  25 s (one durable file per entry). This is not specific to groups, and
  plan 7 (scale-out) addresses it.
- **One scope per group (P3-3).** A group belongs to exactly one scope,
  and its members must be members of that scope (an admin role alone is
  not enough). People who need items of two scopes need two groups.
- **Long previews.** A group change's preview lists every added or removed
  member's fingerprint and name, so a change of 1024 members prints more
  than 2000 lines before its prompt; the prompt itself and its audit
  record name at most 8 members, then "+N more" (PF3-3).

## 85. The shard chain: what it proves

**Status: new in team sharing plan 6 (spec §21, P6-2 to P6-7, P6-18).
Detection, not prevention.**

The server keeps a chain of records: one record for each authenticated
action it takes or is shown, appended in order and committed to by a
Merkle tree (RFC 9162 hashing). It records accepted versions, requests,
approvals, completed grants, releases of `W_v` (with the member who
fetched it), revocations, denials, members' signed audit events, group
keys, wraps and re-wraps, settings, each member's first fetch of each
version (`fetch`), alerts, rotation flags and bad-wrap reports (P6-4).
Large objects are recorded by their SHA-256 digest. The chain's size and
root ride in the team log's tree head, so the witnesses co-sign them with
the log (P6-3).

What it guarantees, and what it does not:

- **One chain, on one server (P6-2).** There are no shards yet. The one
  server keeps one chain, whose id is SHA-256("coffer chain log\0" ‖
  team id): derived from the team, not from the server's node key, so
  replacing the log node's key keeps the chain. Every head must name only
  known chain ids (today only this one). Plan 7 gives each shard its own
  chain (§89).
- **Witnesses check only that it grows (P6-3).** A witness checks a
  consistency proof from the chain size it co-signed last, and alarms on
  a shrink or a fork (a witness alarm is permanent, §43). It cannot read
  the records, so it checks that the chain is append-only, never what a
  record means or that an action was recorded at all. Chain growth alone
  does not make a new head: a record is covered by a head within
  `RepublishAfter` (4 minutes).
- **A client's shrink check does not survive a restart (T2-m1).** A
  client refuses a head whose chain is shorter than in the head it
  accepted before, but it keeps that head in memory only: after the
  agent restarts, its first sync accepts any chain the witnesses
  co-signed. The real guard is the witnesses, which persist the last
  head they signed and alarm on a shrink, so a rolled-back chain reaching
  a freshly restarted client needs a dishonest or wiped witness quorum
  together with the server. Persisting the chain references in the
  client's anchor changes the agent's stored format and is not done.
- **Receipts detect an omitted record of your own action, never an
  action no member receipted (P6-6, N12).** `PostAudit` and `GetVersion`
  answer with the chain index of the record they wrote. The member's
  client keeps up to 4096 such receipts (`client.MaxReceipts`; past it
  the oldest is dropped and the first drop is reported) in its persisted
  team state and, at each sync, checks each one the newest co-signed head
  covers: the record must be its own event (or the version it fetched)
  and must be included. A fetch receipt proves the version record, not
  that the fetch itself was recorded: a dishonest server can leave out
  the member's `fetch` record and the receipt still confirms. A receipt
  not covered 15 minutes after it was
  made (`client.ReceiptGrace`), a record that does not match, or a
  covered receipt whose checks failed 3 times once past the grace, is a
  "missing record": audited locally and shown by `coffer team status`
  ("chain: N records pending, M missing"). Uses are not blocked. A server
  that does something no member's client asks a receipt for (for
  example, releases `W_v` to a colluder, who will not complain) leaves
  nothing for a receipt to miss. What to do: treat a missing record as a
  sign that the server is dishonest or broken, and compare with the
  other members' status.
- **False "missing" reports.** Two narrow cases blame the server for
  nothing it did:
  - a co-signed head published between a member's sync and its proof
    request, in the same round trip as that member's removal from the
    scope of a pending version receipt, can report that receipt missing
    (a false alarm, never a hidden omission);
  - receipts in flight when a server is upgraded to this release (made
    within 15 minutes before it) have no `fetch` record behind them and
    are reported missing once (N5; trial servers only: the format
    changed in place).
- **Who reads which records (P6-7).** A member reads the records it acted
  in or that are about it, and the version records of its scopes' items
  that it wrote, fetched or requested (its own `fetch` or request record
  proves it). Alert, setting and flag records, and another member's
  bad-wrap report, are read only by admins of their scope (team admins
  for team-wide ones), never by the member an alert, a denial or a
  report names. A scope admin reads every record of its scopes; a team
  admin every record. No one reads an alert batch through the chain
  (§86); a witness reads none. The server serves only records below the
  published head's chain size, judged at the published head's team state
  (rulings T4-c3, T4-r2): a newly written record becomes readable one
  head interval later, and a member removed from a scope can read that
  scope's records until the next co-signed head (minutes).
- **A failed record refuses the action (P6-4).** A record is written
  before the response to the action it records; if it cannot be written,
  the action is refused (fail closed). Two exceptions: an alert whose
  own record fails is still delivered,
  naming no record (the action that raised it is already recorded); and
  an I/O failure after a record was written can leave a record of a
  request or revocation that did not complete, or repeat a grant's
  completion record (nothing is lost). The server's own revocations of
  orphaned grants are recorded before they are made, so a failed record
  leaves the grant unrevoked (already unopenable) until the next tick
  retries it.
- **The store grows for good (P6-5).** One atomic file per record,
  nothing pruned. In memory, each record costs its leaf hash and its
  entries in the chain index (its kind and scope, and its place in the
  lists by item, member and scope), and an event past the per-version
  caps one entry more. Every member's first fetch of
  each version writes one record (for every item alike, so a decoy looks
  like any item, §87): fetch records are bounded only by members ×
  versions, the index of who fetched what lives in memory, and no rule
  watches fetch volume (review N3). The alert batches add one record per
  4 minutes (§86): one 224-byte record each, about 81 KB a day, 29 MB a
  year, and 4.2 MB a year of leaves in memory. At start the server reads every
  record to rebuild its indexes (`loadChain`), so start-up time grows
  with the chain. Both are on plan 7's list.
- **Plan 7's caps.** The invite code carries the admin's newest co-signed
  head, chain references included, and is capped at 32 KiB
  (`maxInviteCode`): ample for one chain reference, to be revisited when
  plan 7 adds one reference per shard. `loadChain` reading every record
  at start (above) is the other.

**Audit reports (P6-18, as amended by Task 11).** `coffer team report
(--item SCOPE/NAME | --member MEMBER | --scope SCOPE) [--since DUR] --out
FILE` writes, for an admin (anyone else is refused before any request),
the chain records about that item, member or scope that the admin may
read, each with its inclusion proof, under the newest co-signed head,
signed by the admin (domain `team/report`), to a new file readable only
by them. `coffer team report verify FILE` checks one. What a report proves:

- **Inclusion, not completeness.** Each record is proven to be in the
  server's co-signed chain. Whether the chain holds every action, and
  whether the server served every record it holds, is not proven: the
  server chooses what it serves. `verify` says so ("the server's
  selection: completeness not proven"). The same holds for the count in
  a capped-events row (below): only that row's first event is proven;
  its count is the server's word.
- **An omission can be attributed.** Every page of the server's answer
  is signed by its log node (domain `team/report-page`) over the team,
  the requester, the filter, the head, the page's request and cursor and
  the hash of its entries, and the report keeps every page. `verify`
  checks that the pages chain from the first request to the head's chain
  size. So a record left out of a report was left out either by the
  server (its signed page lacks it) or by the report's maker (a signed
  page holds it), and which can be told. It does not detect an omission
  by itself. The cursor that resumes a page inside a batch is keyed by a
  random key the server makes at each start: a report under way while
  the server restarts can be refused. Nothing runs it again by itself:
  the user must run the report again.
- **Alerts in a report are proven.** The alerts about members a report
  holds (for an authorised admin, never their subject) are each proven
  in their batch's chain record: a batch is committed to by a Merkle tree
  of salted per-alert leaves, so the server can prove one alert, with its
  salt and path to the record's root, and reveal nothing else of the
  batch (not the other alerts, how many there are or where). A served
  batch record still shows its high-water index and root. A batch whose
  file was lost or changed is the server's word only, and only team
  admins are told of such a gap.
- **Heads are judged by the signers in force at the head's size.**
  `verify` checks the head with the log nodes, witnesses and quorum of
  its own size, so a report stays valid after the log key is rotated or a
  witness removed. The cost: someone who holds the log node's key and a
  quorum of witness keys of a past size (leaked or kept after a rotation)
  can forge a report, head and page signatures included, at that size.
  A report made before its head's time (beyond the allowed clock skew) is
  refused.
- **The verifier must be synced to the report's head.** `verify` needs
  the team log up to the head's size; a vault whose verified log is
  behind syncs once and retries. It is not a fully offline check.
- **Size.** A report larger than `agent.MaxReportSize` (1 114 112 bytes:
  1 MiB plus 64 KiB, what `verify` accepts) is refused when it is made,
  with "narrow it with --since": narrow it with `--since`.
- **Events are indexed by item only when the server can corroborate
  them.** A member's audit event names an item, grant and version on the
  member's own word. The server indexes it under them only when the
  member holds that grant, or fetched or requested that version. An
  uncorroborated event is recorded by member only, so it shows in a
  report by that member, not by the item: a member cannot fill another
  item's reports with claims.
- **Events per item version are capped, and the excess is summed (rulings
  T12-3, T12-5, T12-6).** Per member and item version, at most 16 events
  are indexed under the item in any sliding 24 hours, and at most 64 in
  all. The events over the cap are still recorded (with their item) and
  indexed by member. A report by item carries, for each capped member and
  version on a page, one summary row: "K further events, in the
  by-member report", with the first of them proven by inclusion. **K is
  the server's word:** it is covered by the page signature but not
  proven. What to do: check K against a report by that member
  (`coffer team report --member MEMBER`), which holds each event. The
  cap is decided in chain order and rebuilt the same at start. It costs
  the server about 128 bytes of memory per (member, item, version) with
  events, plus about 56 bytes per event over the cap, bounded by members
  × versions (plan 7's caps).

## 86. Alerts

**Status: new in team sharing plan 6 (spec §21, P6-8 to P6-12, P6-15).
Server-enforced only.**

The server raises alerts, signed by its node key (domain `team/alert`),
and mails them (`MailAlert`) to the admins they concern; `coffer team
alerts` lists them (`--clear` removes them from this vault; the chain
keeps every alert). An alert is facts the server knows: ids, key ids,
scope names, counts and times, never an item name.

- **Server-enforced only.** Only the server sees the actions the rules
  judge, so a dishonest or compromised server can withhold, delay or
  invent alerts. No client can check that an alert that should have been
  raised was. The chain records every alert (§85), and a report proves
  the alerts it holds, but not that none is missing. What to do: run the
  server on a host the admins trust, and do not rely on alerts as the
  only control.
- **The rules.** Every alert goes to the admins of its scope (team admins
  included), or to the team admins when it has no scope. It never goes
  to its subject (the member it is about), and never to the members a
  bad-wrap report names.

  | Id | Name | Raised when |
  |---|---|---|
  | 1 | `request-burst` | a member makes `N` requests within `Window` |
  | 2 | `off-hours` | a release falls in a UTC hour that, with the hour either side, holds less than `Share` % of the member's releases in the last 30 days, once the member has at least `N` |
  | 3 | `late-use` | a grant with at least `N` uses has at least `Share` % of them in the last `Part` % of its window (once per grant) |
  | 4 | `after-denial` | a member requests an item after `N` denials of that member for that item within `Window` |
  | 5 | `refused-connections` | one source has `N` connections refused within `Window` (to the team admins) |
  | 6 | `top-use` | reserved, never raised until plan 4 (§89) |
  | 7 | `stuck-tier` | a tier comes to have fewer than `k`+1 admins, so it takes no new approvals |
  | 8 | `witness-alarm` | reserved: a witness alarm keeps its own `MailAlarm` path, which reaches every team admin |
  | 9 | `decoy` | a decoy is requested, approved, used or fetched by a non-admin (§87) |
  | 10 | `bad-wrap` | a member reports a wrap or re-wrap that does not open (below) |
  | 11 | `setting-changed` | thresholds change, a settings change by an admin is refused, or a decoy is marked or unmarked |
  | 12 | `alert-batch-lost` | at start, the latest alert batch file is lost or does not match its record (to the team admins) |

- **Thresholds, defaults and bounds (P6-9).** Rules 1 to 5 have
  thresholds. `Window` is shown in time; `Share` and `Part` in percent.

  | Rule | Default | Bounds |
  |---|---|---|
  | 1 `request-burst` | `N` 20 in `Window` 1 h | `N` 3–500; `Window` 10 min–24 h |
  | 2 `off-hours` | `N` 20 releases of history; `Share` 2 % | `N` 10–1000; `Share` 1–20 |
  | 3 `late-use` | `N` 5 uses; `Share` 80 %; `Part` 10 % | `N` 2–100; `Share` 50–100; `Part` 5–50 |
  | 4 `after-denial` | `N` 2 in `Window` 7 days | `N` 1–10; `Window` 1 h–30 days |
  | 5 `refused-connections` | `N` 50 in `Window` 10 min | `N` 10–100 000; `Window` 1 min–24 h |

  No rule can be turned off. The thresholds are a setting signed by 2
  team admins (`coffer team alerts rules set RULE [--n N] [--window DUR]
  [--share P] [--part P]`, run by each) and held by the server, not a log
  entry, so members and witness operators do not learn them. **They can
  only be tightened until plan 4:** they watch the admins too, so two
  admins must not be able to loosen them without security keys. A
  loosening is refused by the agent before its prompt and by the server
  ("loosening an alert threshold needs security keys (plan 4)"), and a
  refused change raises `setting-changed` to the other team admins.
  Every applied change alerts all team admins. A change waiting for its
  second signature is kept in the server's memory only, for at most 7
  days (`PendingLife`): a restart drops it and the admins sign again
  (P6-22). Each client keeps a high-water mark of the last thresholds it
  verified and refuses (and audits) older or looser ones. A too-tight
  value stays until plan 4; the cooldown and the caps bound its noise.
- **Cooldown.** The rate rules (1 to 5) send at most one alert per
  (rule, scope, subject, item, source) per hour (`AlertCooldown`); the
  next one counts those held back. Bad-wrap reports are keyed the same
  way per (reporter, item, version) or (reporter, group, re-key count).
  The cooldown table holds at most 4096 keys (`MaxAlertKeys`), each rule
  at most its share (max(64, 4096 / 11) = 372; the 11 is rules 1 to
  11, as `numRules` counts them), so one flooding rule
  cannot crowd out another; past its share a rule's alerts are counted
  and named in the note of its next alert ("N more alerts of this rule
  were counted, not sent"). Event rules (7, 9, 11) are raised every time.
  **The cooldowns, the request de-duplication and the refusal counts are
  kept in memory only (P6-23): a restart can repeat one alert per key,
  and count a repeated request again.**
- **Caps.** At most 256 alerts wait in one admin's mailbox
  (`MaxHeldAlerts`). At the cap the server evicts the oldest waiting
  alert of the rule with the most waiting, never the new one, and never
  a request or an approval. At a full mailbox an alert evicts only an
  alert; if the admin holds none, it is not delivered. Every alert an
  admin did not get is counted, and each later alert carries that
  admin's count since the server started (`Dropped`), so an insider who
  fills the quota on purpose cannot then act unseen. A demoted admin's
  waiting alerts are dropped at the demotion, also those of scopes it
  still administers (T5-e); the other admins and the chain keep them.
- **Alerts about members are sent in batches (P6-8 as amended).** An
  alert that has a subject (rules 1 to 4, a decoy, a bad wrap, a refused
  setting) is not sent at once. It is queued with the time of the act,
  and once every 4 minutes (`AlertBatchInterval`, the head interval, by
  the clock alone) the server writes exactly one `alert-batch` record,
  even when it holds no alert, then mails the alerts it holds. The batch
  itself goes to a server-only file, written and synced first; the record
  holds only a 40-byte body (the high-water index and the batch's
  commitment root). So such alerts reach the admins up to 4 minutes
  later. A batch carries at most 8 alerts other than decoy alerts; the
  rest wait (at most 32), and past that an alert is only counted in its
  rule's overflow, recorded in every batch until the rule's next alert
  names it. Decoy alerts go first and are never dropped: they are
  coalesced per (member, decoy), so at most members × decoys wait, and
  up to 4096 go in each batch.
- **The batch's work under the server lock (T12-2).** The batch's
  commitment root (about 19 ms for a full batch of decoy alerts) is built
  outside the server lock, then used only if the batch is still byte for
  byte the same when the lock is taken again. Each new record changes
  the batch, so on a busy server all 3 builds (`maxBatchBuilds`) can go
  stale, and the last is built under the lock: requests then wait for
  it, as before this fix. The fix helps only a quiet server; doing better
  needs a format change.
- **The event cap in reports.** Events a member sends about one item
  version are capped in reports by item (16 in any sliding 24 hours, 64
  in all, per member and item version); the rest are summed in one row
  whose count is the server's word (§85). No alert watches event volume.
- **More than 256 decoy alerts at once.** A batch's alerts are delivered
  like any other, so more than 256 decoy alerts in one delivery overflow
  an admin's mailbox: the rest are counted in `Dropped`. The batch file
  and an audit report (§85) keep each of them. In such a flood an admin
  sees a count, not each alert: run `coffer team report`.
- **Crashes.** Alerts waiting for their batch are in memory:
  - **non-decoy alerts queued before their batch is written are lost at
    a crash** (rules 1 to 4, refused settings, bad-wrap reports). The
    acts behind them are in the chain, where a report finds them;
  - decoy alerts from a first fetch, a request, an approval, a release,
    an edit or a recorded bad re-wrap report are not lost: at start the
    server re-derives them from those records past the last batch's
    high-water index, for the uses after the decoy mark that is in force
    (a change that was recorded but could not be stored does not count).
    One may arrive twice. **A decoy alert from a refused probe, from a
    repeat fetch of a version the member already fetched, or from a bad
    re-wrap report that is only counted (below) writes no record of its
    own and is lost at a crash like the others** (ruling T8-6);
  - a batch whose mail was cut short is mailed again at start (its
    alerts may arrive twice, never not at all).
- **The demote-and-re-promote gap (N4).** The re-derivation judges
  whether the member was an admin of the decoy's scope (and so exempt)
  at the log size of the last batch and at start, and exempts it only
  if it was an admin at both. A member who was an admin at both points,
  but was demoted in between, used the decoy while demoted and was
  promoted again before a crash, is not alerted on.
- **A lost batch file (rule 12).** If the latest batch file is lost, or
  no longer matches its record, the server still starts, judges the
  re-derived uses' admin roles at start, and alerts the team admins with
  `alert-batch-lost`. A retention prune must never remove the latest
  batch file. **The batch format changed in place during plan 6, so
  upgrading a trial server from an earlier build raises one spurious
  `alert-batch-lost`.**
- **Alert records are chain records (F3).** A member watching the chain
  size in the co-signed heads sees records appear that it cannot read.
  Alerts about a member are in the batch record, written every 4 minutes
  whatever happens, so they add nothing a member can see: a member's own
  request of a decoy, or a burst of its requests, changes the chain size
  exactly as the same acts on a normal item. Alerts with no subject
  (`refused-connections`, `stuck-tier`, `setting-changed` other than a
  refusal, `alert-batch-lost`) are written as a record of their own at
  once: a member who causes one (for example, by having connections
  refused from outside the team) can see one record more in the next
  head.
- **No eligible recipient.** If no admin is left to tell (every admin of
  the scope and every team admin is the subject or named by the
  report), the alert is recorded in the chain only and counted: the
  chain is then its only trace, found by a report.
- **UTC hours (P6-10).** `off-hours` buckets the server's own release
  times by UTC hour over 30 days, never a time a client claims. It does
  not know time zones or travel: a member who changes their working
  hours raises it until 30 days of the new pattern build up. Its history
  is rebuilt from the store at start.
- **Source addresses (P6-12).** Refused connections are counted by a
  callback that runs after the connection is closed and sends nothing.
  The counting table is kept in memory only, at most 4096 sources
  (`MaxRefusalSources`; an IPv6 source is its /64), the oldest evicted,
  and forgotten at a restart. **Retention (T12-8):** a source over the
  threshold is named in plain (the address, or the /64) only in the
  alert mailed to the team admins and in that in-memory table. The
  alert's chain record, kept for good, holds only "hmac YYYY-MM HEX": the
  first 16 bytes of HMAC-SHA-256 of the source under the key of the UTC
  month, a 32-byte random key in the server directory's `source-keys/`,
  readable by the server's user only. Within one month the same source
  gives the same tag, so the admins can tell a repeat; across months
  they cannot. A month's key is deleted once its month began more than
  90 days ago (at start, and at most hourly at the ticks), after which
  no one can link that month's tags to an address (crypto-shredding).
  If the key cannot be had, the record names no source (logged). The
  mail in the admins' vaults keeps the plain address until they clear
  it (`coffer team alerts --clear`). Records written by earlier
  development builds keep plain addresses (no migration; the format was
  never released). **Crypto-shredding holds only if every copy of the key is
  gone.** The key files in `source-keys/` are stored unsealed (like the
  server's other keys, §42), so a backup, a snapshot or an unwiped disk
  block can keep a month's key, and with it the means to test which
  address a tag names. Operators: exclude `source-keys/` from backups, or
  keep backups for no more than 90 days. A tick signs at most 2 such alerts
  (`MaxRefusalAlertsPerTick`, every 30 seconds); the sources after that
  wait for the next tick. Sources the full table evicted while over the
  threshold, and sources past the rule's cooldown share, are not named:
  they are summed in one alert at most once an hour ("N sources over
  threshold … not alerted on one by one").
- **What rule 5 does not see.** A connection that sends nothing, or a
  knock cut short, is not counted: a plain TCP port scan is invisible to
  it. One refusal from each of 4096 fresh sources evicts every counting
  source, so a holder of many addresses (an IPv6 /48) can hide a slow
  scan.
- **The witness alarm path (rule 8).** A witness that refuses a head
  sends its signed alarm as `MailAlarm` to every team admin (§43), not
  through the alert queue; it is critical mail, never evicted, at most 4
  waiting per witness and admin.
- **Bad-wrap reports, true and false (P6-15).** A member whose wrap does
  not open, or whose key job finds garbage, sends a signed report. The
  server checks that the members the report names are among the true
  signers (the wrap's or re-wraps' makers, the grant's approvers, the
  version's author) and alerts the scope's admins naming the reporter and
  the signers, blaming none; it never mails the alert to a named
  signer. A malicious member can report a good wrap: the alert then
  names an innocent signer, nobody's access changes and the re-key
  attempt is not abandoned (`TestFalseBadReport`). Judge a report by
  the evidence, not the accusation. Further limits:
  - a report is recorded once per cooldown key; a second report with
    other contents under a key already recorded is counted, not
    recorded;
  - a report sent late is stale: a bad-wrap or bad-re-wrap report about
    a key or grant the server has since replaced (a later re-key) is
    refused, and the client drops it with a local audit entry only;
  - the remedy after a bad grant revokes every live grant of the group,
    good ones included: the fallback's fresh key carries no re-wraps
    (§81, T9-5). It fails closed, and the members request again.
- **Fetch volume is not watched (N3).** No rule counts first fetches;
  their records are bounded by members × versions (§85).

## 87. Decoys

**Status: new in team sharing plan 6 (spec §21, P6-13, P6-14).**

A decoy is a team item that no one should use. `coffer team decoy mark
SCOPE/NAME`, run by two admins of the item's scope, marks it; `coffer
team decoy unmark SCOPE/NAME` (again two) unmarks it. Each, once applied,
alerts the scope's admins and the team admins (`setting-changed`, §86).
`coffer team decoys [SCOPE]` lists
the decoys and the changes waiting. Any request for it, approval, use
(`W_v` release), edit or version fetch by anyone who is not an admin of
its scope raises a `decoy` alert, sent with the next alert batch (§86).

- **Who sees the marks.** The mark is a setting signed by 2 admins of the
  item's scope and held by the server, not a log entry (every member
  replays the log, and witnesses read it). Only the scope's admins
  (team admins included) are told which items are decoys: the server
  leaves a decoy out of the item list for everyone else, and each
  admin's client checks the two signatures when it reads the mark back.
  The admins' own `coffer team list` leaves decoys out too. Decoy marks
  are not witnessed. A mark waiting for its second signature is kept in
  the server's memory only (at most 64 per scope, 8 per signer and 1024
  in all, for 7 days).
- **The server host can tell decoys.** It holds the storage key and the
  marks. A decoy defends against members and against someone using a
  member's identity, not against the server host.
- **Responses do not tip off.** A decoy's answers, their timing and the
  chain records the use writes are those of a normal item; the alert is
  raised at the earliest point the caller names the item, before any
  check that could refuse differently, so a refused probe alerts too
  (though that alert is lost if the server crashes before its batch,
  §86), and is written only in the next batch. A member cannot tell from its
  responses, from its mail or from the chain size in the next tree head
  that a request alerted: the batch record is written every 4 minutes
  whatever happens (§86, F3 closed by the batch design). A member can
  never read an alert about itself.
- **Marking an existing item removes it from members' lists (F23).** A
  member who listed the item before may notice that it vanished. `coffer
  team decoy mark` warns when the item has a version from before the
  mark ("members may have seen this item in their list; it will
  disappear from it"). New items, created as decoys, make better decoys.
- **A decoy cannot be granted to a group.** The server refuses an
  admin's approval of a group grant of a decoy, with the same error as
  any approval that makes no valid grant ("no valid grant"); only an
  admin of the scope can meet it, and the requester is told nothing, as
  with any request not approved. The reason: each key job of the group
  would fetch the decoy and raise a false alert, and the group's grant
  list would show the decoy to its members. **A group grant completed
  before the item was marked is not revoked:** until it ends, the
  group's key jobs raise such false alerts, and a member can see in the
  grant list an item its item list leaves out. What to do: revoke the
  item's group grants before marking it, or use a new item as the decoy.
- **A decoy found through the server's disk is not detected.** Only
  actions through the server's protocol raise the alert. Someone who
  reads the server's files (with the storage key, §42) learns which
  items are decoys and raises nothing.
- **Admins are exempt.** An admin of the item's scope may use it without
  an alert; that is how they maintain it. A crash can also miss one
  re-promoted member's use (§86, N4).

## 88. Rotation lists

**Status: new in team sharing plan 6 (spec §21, P6-16; spec §9.4).
Detection, not rotation.**

When a log entry takes a key out of the team, out of an admin role, out
of a group or out of a scope, the server flags the item versions that
key could open, so the admins know what to re-version. `coffer team
rotate-list [SCOPE] [--all|--released]` lists them for the scopes the
caller administers (team admins: every scope); `--all` also lists those
re-versioned since. Flags are kept by scope, sorted; a page holds at most
1024 (`proto.MaxRotateList`), resumes strictly after the last flag's sort
key, and costs O(page + log n) to serve. A caller who administers no
scope gets an empty page at once, the same answer as an admin with
nothing to list.

- **What each removal flags.**
  - A member removed from the team: each version it was released `W_v`
    for in the last 90 days ("released to a removed member"), or
    "released to a removed admin" if it was an admin of that version's
    scope (or a team admin) when it was released. Removed from a scope
    only: the same, for that scope's versions.
  - An admin who loses the role of a scope (removed, demoted, or the
    scope deleted): each current version of that scope written while `k`
    was 1, whose `a_v` every admin of the time held ("written while k
    was 1, and its admin lost the role"). This one is not limited to 90
    days.
  - A member who leaves a group (removed from it, the group deleted, or
    with its scope or the team): each version with a complete grant to
    the group whose window overlapped the last 90 days, whether or not
    the member fetched it ("granted to a group the member left").
- **Over-flagging is accepted.** The group rule flags versions the member
  never opened, and a deleted scope flags each `k` = 1 version once per
  admin of the scope. Over-flagging costs an edit; a missed flag would
  cost a secret.
- **The 90-day window.** Releases older than 90 days (`RotationWindow`)
  are not flagged: the server keeps the release data that long, and
  prunes older data hourly. A version released to the member 91 days
  before the removal is not on the list. A resolved flag is pruned once
  the latest of three times is more than 90 days ago: when the version
  that resolved it was written, the flag's own time, and when the flag
  was stored. A flag whose resolving version has no chain record is
  pruned 180 days after the later of its own time and when it was
  stored. Complete
  grants and their release records are never deleted.
- **`--released`** lists every version released in the last 90 days,
  with the member: the list an emergency stop would rotate (§89).
- **Detection, not rotation.** A flag is resolved when a newer version is
  written. The server cannot re-version an item (it holds no plaintext):
  re-versioning stays `coffer team edit`, by an admin, and the
  credential itself must be rotated where it lives if it may have been
  read.
- **Flags are written before the entry.** The server stores the flags,
  and records them in a chain record, before it appends the log entry
  that removes the key; if that fails, the entry is refused. Flags stored
  for an entry that is then not appended are harmless over-flags.
- **Decoys are flagged and listed like any item.** The lists go only to
  the admins of the scope, who know its decoys.

## 89. Detection: not in this release

**Status: deferred (spec §21, P6-1, P6-17, P6-19, P6-20).**

- **The emergency stop (P6-1): refused until plan 4.** Spec §9.1 and
  §11.3 require two team admins' security keys for the stop and for
  undoing it, and none exist yet. The log kinds `emergency-stop` (16)
  and `emergency-resume` (17) are reserved; every client and witness
  refuses them, and `coffer team emergency-stop` refuses before any
  prompt. A stop with presence only was rejected: two compromised admins
  could trigger it for good while the undo stays key-gated. **What to do
  meanwhile:** remove the members concerned (`coffer team remove
  MEMBER [--scope S]`, co-signed by a second admin); list what they could have read with `coffer team rotate-list
  --released` and `coffer team rotate-list`; re-version each item with
  `coffer team edit` and rotate the credential where it lives.
- **The `top` alert (P6-17).** Rule 6 (`top-use`) is reserved and never
  raised until plan 4 builds the `top` tier.
- **Per-shard chains (P6-2).** One chain on the one server. Plan 7 gives
  each shard its own chain and id (`TreeHead.Chains` is already a list)
  and standby copies; until then the chain has the server's single point
  of failure (§46).
- **Plan 5's events (P6-19).** A sync that changes this member's scopes,
  groups or admin roles is audited locally. The share, accept, opt-in
  and admin-open events of spec §11.1 come with plan 5, with the
  features they record.
- **TPM sealing (P6-20).** The server's node and storage keys stay files
  (§42); sealing them moves to plan 7.
- **Also not built:** loosening alert thresholds (plan 4, §86); a
  fetch-volume rule (§86); persisting the client's chain references
  across restarts (§85); client gossip of heads (§43).
