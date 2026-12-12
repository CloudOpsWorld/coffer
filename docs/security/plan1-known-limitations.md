# coffer Plan 1: known security limitations

For auditors. This page lists what the Plan 1 release does not protect
against, or protects only partly. For each item it states the limit, what
reduces it today, and which later plan fixes it. Plan 1 is the software-only
core: there is no TPM, Secure Enclave or OS presence prompt yet (Plan 2), and
no packaging, CI or auditor pack yet (Plan 3).

## 1. Presence prompts need an open terminal

**Plan 2 (Task 11) status.** Windows Hello and macOS LocalAuthentication
prompts come from a detached agent, so clients start one when needed. On
Linux, a detached agent is started only if it has a usable method: a
fingerprint enrolled in fprintd (checked with `ListEnrolledFingers`) or a
presence PIN set with `coffer device pin` (TPM-checked, asked through
pinentry, at least 6 characters). Otherwise the guidance names both, and
the terminal prompt below still applies. A fingerprint reader whose
fprintd is present but cannot be reached later (another session active)
makes confirmations fail with "cannot ask" (exit 5).

**Limit.** The only presence backend in Plan 1 is a y/N prompt on the
terminal of the `coffer agent` process. An agent started in the background
has no terminal and cannot ask.

**Mitigation.** Clients never start a background agent when presence needs a
terminal. Commands that need confirmation fail with exit code 5 and tell the
user to run `coffer agent` in a terminal window and leave it open. A refusal
of this kind is recorded with audit decision `unavailable`, never `denied`.

**Fixed by.** Plan 2: OS prompts (Windows Hello, LocalAuthentication,
polkit or pinentry).

**Wrong hint in a prompt race (M-new-1, fixed in Plan 2 Task 2).** In
Plan 1, an item edited or deleted while its use prompt was open was
reported as "presence unavailable" (exit 5, with the "run `coffer agent` in
a terminal" guidance). It is now a conflict: the client gets "item changed
during confirmation; retry", and the audit decision is `revoked`. It was
never reported as `denied`, and no secret was revealed. End of input
(Ctrl-D, or the terminal closing) at the soft y/N question is now a "no":
`denied`, not `unavailable`. `unavailable` remains only for a missing
terminal or a read error. M-new-1 is closed.

## 2. Passphrase-only mode

**Limit.** Every Plan 1 vault uses the `none` device backend. The device
slot key is derived from the passphrase alone (Argon2id, 256 MiB, t=3, p=4).
Anyone who gets a copy of `vault.coffer` can guess the passphrase offline.
Argon2id slows guessing but does not stop it.

**Mitigation.**
- The weaker configuration is on record. `init` writes a keyed `enroll`
  audit entry whose method is `none backend, passphrase-only (weak)`.
  Every `unlock`, `restore` and `enroll-complete` entry records the same.
- `init`, `unlock`, `status` and `enroll-complete` warn the user.
- Backups and transfer files contain no device slot (see 3).

**Fixed by.** Plan 2 hardware backends (TPM 2.0, Secure Enclave). The
passphrase-only mode stays as the fallback on machines without such
hardware, and it is always recorded as weak.

## 3. Device transfer file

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
- The user must type the vault fingerprint on the new machine, and the
  approval is confirmed on the old one by fingerprint.

**Residual risk.** Until `enroll-complete`, the new machine keeps its
pending request seed (`pending-enroll`) and the key that seals it next to
each other in the data directory, protected only by file permissions; a
same-user process could read both. Plan 2 seals the seed with the device's
hardware secret. Delete the transfer file after `enroll-complete`.

## 4. Rollback counter is a plain file

**Limit.** The soft rollback counter is a plain file in the data
directory: `counter.json` (one counter per vault) in Plan 1, and since Plan
2 Task 3 `counter2.json` (one counter per machine, `{"value": N}`, ruling
R20; `counter.json` is then only read, to migrate a Plan 1 vault). The
user can write to it, and so can any process running as that user.
Malware running as the user can therefore roll back the vault file and the
counter together. The spec's DPAPI-protected counter is not
implemented in Plan 1. The counter directory is not fsynced after a write.

**Mitigation.** It does detect accidental rollback, such as a sync client
or an old copy put back. Restore is an explicit, audited rollback. A
rollback refusal names both values (Plan 2: both counter values) and the
remedy.

**Fixed by.** Plan 2: a TPM NV counter or Keychain-backed counter.

**Plan 2 (Task 11) status.** The machine counter is the DPAPI file
(Windows, software strength), the Keychain (macOS) or a TPM NV counter
(Linux), and the vault header records which one (`counter_kind`,
authenticated). On Linux each user owns exactly one NV counter index in
0x01AC0000-0x01AC0FFF, recognised as theirs by its public area: coffer's
counter template with authPolicy = SHA-256("coffer nv owner v1" || uid).
The policy is only an owner tag (reads and increments stay AUTHREAD /
AUTHWRITE with the empty authValue, bound to the checked index name,
which covers the tag). coffer searches from 0x01AC0000 + (SHA-256(uid)
mod 0x1000) upward, wrapping, until it meets the user's index or a free
slot; every other index (another user's, anything foreign) is skipped and
never touched. A new vault, a restore, an adopted transfer and
`coffer device upgrade` reuse the user's index (the header takes the
counter's value + 1, then the counter steps); only if there is none is
one defined at the free slot found. The header names the index, and only
it is used afterwards (this supersedes R19's single machine-wide index).
Once the user's index exists, a vault file still guarded by the soft
counter is an older copy and is refused as a rollback (restore advice). A
counter that a vault's header names but that is missing or reset is
reported (`hw.ErrHardwareGone`, restore with the recovery key) and never
re-created. The DPAPI and Keychain counters are created (first increment)
before the first vault write that names them, so a missing store is
always "gone", while a crash between a vault write and its increment is
caught up on the next open. After a move off the soft counter the soft
counter is stepped once more (retired); a failed step is retried by every
save and shown in the `device-upgrade` audit entry.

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
vault is then refused as a rollback (a denial of service, recovered with
`coffer restore`). Closing these needs an index the user cannot delete or
forge (policy-delete or the platform hierarchy); it is not planned.

## 5. Counter advance on every audit event (decision for Plan 2)

**Limit.** Every keyed audit event saves the vault and advances the counter.
This includes every secret use, every SSH signature and every lock. With a
TPM NV counter, a burst of SSH signatures would mean a burst of NV writes,
and NV memory wears out.

**Decision (ruling I6).** This stays as it is in Plan 1, because the file
counter is cheap. Plan 2 must design for NV wear before it implements the
hardware counter. One option is to advance the counter only on content
changes and anchor the log head separately. That has a trade-off: an
older file with identical content could hide later log entries unless the
anchor is itself protected against rollback.

**Resolved in Plan 2 (ruling R20).** The counter is now one per machine
and steps by exactly one, only at structural saves; an audit-only save
does not move it. The trade-off is §14.

## 6. Limits of memory wiping in Go

**Limit.** Secrets are handled as `[]byte` and wiped after use. Vault keys
sit in one `VirtualLock`/`mlock`ed buffer, and core dumps are disabled.
Go still cannot guarantee that no copy survives:
- The garbage collector may move or copy data before it is wiped.
- `coffer run` passes secrets to the child process as environment
  variables. These are Go strings that cannot be wiped, and the child and
  the OS keep their own copies.
- The recovery key's display form (`recovery.Key.String`) is a string.
- The X-Wing private key type cannot be wiped.
- Previous audit-log keys are not in locked memory.
- Locking works at page granularity and has no reference counting.

**Mitigation.** Exposure windows are kept short. Secrets never go into
logs, errors or JSON encoder buffers; the wire encoding splices them in by
hand.

**Fixed by.** Partly by Plan 2, which keeps keys in hardware. The Go
runtime limits remain.

## 7. Requester identity: PID reuse and borrowed sockets

**Limit.** The agent identifies a requester by the peer PID the OS
reports, and the executable path of that PID.
- A process can exit, and its PID can be reused, between the connection
  and the lookup.
- On Unix, a same-user process can pass a connected socket to another
  process (SCM_RIGHTS). The peer credentials stay those of the process
  that connected.

So the executable shown in a prompt or in the audit log is a best-effort
label, not proof. Everything runs as the same user, so this is not a
privilege boundary.

**Mitigation.**
- An unknown executable is never granted a grace period; every use is
  confirmed.
- Changes always need confirmation (R15).
- Prompts show the parent chain.

**Fixed by.** Not fully fixable while the agent runs as the same user.
Plan 2 OS prompts can attest the caller better on some platforms.

## 8. Unkeyed audit entries while the vault is locked

**Limit.** The vault keys are not available while the vault is locked.
Events written then are chained by SHA-256 only, without a MAC: refusals,
failed unlocks and shutdown. The next keyed entry seals them into the MAC
chain. Until then, a same-user process can rewrite or remove these tail
entries without detection. This includes the time across an agent restart.

**Mitigation.**
- The next unlock seals the tail.
- Locked refusals are rate-limited: at most one per requester, item and
  operation per minute, with a count of suppressed events.
- Entries anchored by a keyed MAC are protected.

## 9. Short enrollment-request fingerprint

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

**Limit.**
- The transfer slot's expiry is set by the old machine's clock and
  checked against the new machine's clock. Skew between the two shifts
  the window by up to the skew; 15 minutes of skew can make it unusable.
- A pending request expires by the new machine's clock only. Nothing
  enforces it against a user who moves the clock.

**Mitigation.** The lifetime is short. Expired requests are removed.

## 11. Restore and audit-log ownership

**Behaviour to know about.** The log file does not store a vault id. On
restore, coffer therefore decides whose log it is by checking whether any
keyed entry verifies under the restored vault's log keys.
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
refuses to open the moved-aside file again. The restore output says "kept for
inspection; this machine will refuse to open it again". In Plan 1 it said
"(not deleted)", which suggested the file could still be used. Its items
are in the restored vault up to the backup's generation. Changes made after
the backup stay only in the moved-aside file, which this machine no
longer opens. Since Plan 2 (R20) the counter is one per machine, so a
moved-aside file from a different vault (`--replace-different-vault`) is
refused here too: every restore takes the next step of the same counter.

## 12. No race-detector run yet

**Limit.** The agent is concurrent (locks, gate generations, refusal
limiter, SSH pumps), and the test suite has never run under `-race`. Ruling
R11: the Windows build machine has no cgo toolchain.

**Fixed by.** Plan 3 CI must run `go test -race ./...` (for example on
Linux with gcc).

## 13. Windows file locking

**Limit.** Antivirus scanners, indexers and sync clients briefly open files
that coffer has just written.

**Mitigation.** Renames are retried for up to about 2 seconds on
`ERROR_ACCESS_DENIED` and `ERROR_SHARING_VIOLATION`. A longer hold still
fails the save. The secret is then withheld, or the vault locks without
saving, so a failure never loses audit data. Windows has no directory
fsync, so durability rests on `MoveFileEx` replace semantics.

## 14. Audit rollback window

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
one, and item contents cannot be rolled back at all.

**Why (ruling I6, §5).** This is the trade-off §5 anticipated. A
hardware counter (TPM NV) wears with every write and only steps by one,
so it cannot follow every audit event. Advancing it only on structural
changes keeps NV writes rare. Anchoring the log head itself in rollback-
protected storage would close the window; this is not planned yet.

**Mitigation.** A copy of the log kept outside the data directory (log
shipping, backups) shows the hidden entries. Any structural change, such
as a `put`, closes the window.
