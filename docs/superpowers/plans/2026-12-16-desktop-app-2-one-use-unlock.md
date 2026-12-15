# Desktop app, part 2: one-use unlock of locked items for SSH and git — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A `locked` SSH private key or git password whose item opts in
(`app-unlock`) can be used **once** per approval: the agent holds the SSH
or git request, the installed desktop app asks the user for the lock
password, and the agent then prompts for presence, checks the password,
makes one signature (or returns the credential once) and wipes the key.

**Architecture:**
- Vault: an item-level `AppUnlock` flag; a body that holds one is written
  as body version 4 (older builds refuse it as a newer format).
- Agent: a toggle op (`item-app-unlock`), a verifier for the app's
  identity (§10.8), an "attached app" registry fed by verified
  `ui-events` polls, per-poller event filtering, a pending-hold table and
  two ops (`unlock-once`, `unlock-cancel`). The waiting SSH or git request
  continues the existing locked-release path (`useField` → `revealLocked`)
  itself, borrowing the app's request only as its password source.
- SSH agent: lists and signs opted-in locked keys while an app is attached.
- Desktop: bridge actions, a request dialog in the page, a toggle in the
  item detail, and the window brought to the front.

**Tech Stack:** Go 1.25, `golang.org/x/{crypto,sys}`; WebView2; plain ES
modules. No new module, no cgo.

**Spec:** `docs/superpowers/specs/2026-12-15-desktop-app-design.md` §10
and §11 (approved 2026-12-15). Read §10 and §11 first; §n below refers to
that spec. Part 1's plan
(`docs/superpowers/plans/2026-12-15-desktop-app-1-windows-personal.md`)
and its rulings (shared notes, `desktop-part1-rulings.md`) still hold.
Coordination rules: `docs/process/parallel-work.md`.

## Global Constraints

- Every Global Constraint of part 1's plan holds. In particular:
  - Go modules: stdlib plus vendored `golang.org/x/{crypto,sys,term}` only.
  - No cgo, no third-party code, no npm or Node.js.
  - No `net` import in `internal/desktop/...` or `cmd/coffer-desktop`.
  - The app holds no key and decides no access.
  - Secrets are `[]byte`, wiped with `secmem.Wipe`, never in `Args`, logs
    or error text.
  - CSP, exactly:
    `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`
  - Forbidden in page JS: `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
    `document.write`, `eval`, `new Function`, string timers (and the
    lint's wider list, part 1 Task 5).
- Hold: at most **60 s** from the request to the app's answer (§10.3).
- No grace window ever applies to a one-use unlock; a second request needs
  the whole flow again (§10.5).
- Refusals (timeout, cancel, wrong password, no app attached) answer the
  SSH or git client with today's refusal, `item locked` (§10.6).
- Audit: action `ssh-sign` or `git-credential`, method containing
  `app-unlock-once`, item, field, requester chain, decision; a wrong
  password counts toward the item's backoff (§10.7).
- Only a peer that passes the §10.8 check receives `unlock-request`
  events or may answer one; a development build never does.
- Events carry IDs and short metadata only, never secrets or reason texts
  (§11.1).
- Files owned by other streams are not edited (`Makefile`, `make.ps1`,
  `scripts/`, `.github/workflows/`, `docs/setup/`, `packaging/`,
  `internal/vault/catalogue.go`, `internal/vault/kinds.go`).
  Known-limitations sections §70–§75 only.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Rulings made while planning (gaps in the spec)

- **P2-1 Format bump is conditional.** Spec §11.2 asks for a body format
  bump. Following the `BodyVersionInternal` pattern (carry-forward N6):
  `BodyVersionAppUnlock = 4` is written only while some item has
  `AppUnlock`. Bodies v2, v3 and v4 are all read. A v2 or v3 body carrying
  `app_unlock` is refused (`ErrFormat`). Cost: none for vaults that never
  opt in; an older build refuses an opted-in vault as "unsupported body
  version" (§38).
- **P2-2 The flag needs a lock.** `app_unlock` is valid only on `ssh-key`,
  `login` and `api-token` items that have an item lock. Any change that
  leaves the item with no lock (a put that lowers every locked field,
  `item-lock-remove`) clears it; a type change clears it. Turning it on
  needs the channel's field to be locked: the `ssh-key` private key, or
  the git field (`login` password, `api-token` token).
- **P2-3 Dedicated toggle op.** `item-app-unlock name, on=true|false`
  through `mutate()`: presence prompt with its own reason, audit kind `put`
  with action `app-unlock-on` / `app-unlock-off`, version bump,
  `items-changed`. Open to any requester (the presence prompt names it);
  the CLI does not gain a command in this plan.
- **P2-4 Identity check (§10.8), Windows only.** The peer is the app if:
  - its executable's final path is `coffer-desktop.exe` in the same folder
    as the agent's own executable (case-insensitive);
  - that folder and the file grant write, append, delete or ACL changes to
    nobody but Administrators, SYSTEM and TrustedInstaller (CREATOR OWNER
    only as inherit-only);
  - both executables pass WinVerifyTrust (no UI, no revocation, cache-only
    URL retrieval, as the loader check) and share the same leaf signing
    certificate.

  On every other OS the check fails (no macOS or Linux app yet; their hosts
  are parts 5–6). The result is cached per connection. Tests replace the
  check through `Server.AppVerifier` (a func field set in-process; never a
  flag or environment variable). Cost: one-use unlock works only in signed,
  installed builds, which the release stream produces.
- **P2-5 Attached.** A connection counts as an attached app once it is
  verified and has made a `ui-events` call; it stops counting when it
  closes. This avoids flicker between polls.
- **P2-6 Per-poller events.** `unlock-request` and `unlock-ended` events
  are in the shared ring, but `ui-events` drops them for unverified
  pollers. The ring's seq advances for everyone.
- **P2-7 Who runs the release.** The waiting SSH or git request runs the
  whole release itself (`useField`, the presence gate, `revealLocked`,
  the signing check), with `r` = its own requester (so the prompt and audit
  name the program behind the unlock). It borrows the app's `unlock-once`
  request as the password source. The `unlock-once` handler blocks until
  that release ends, so the request's secret box stays alive and a lock
  still wipes it. No secret crosses goroutines. Cost: the app's request
  connection is busy for the prompt (it has others).
- **P2-8 Hold limits.** At most one pending hold per item and 4 in all.
  Over the cap, refuse at once with `item locked` (not queued). This stops a
  same-user process from flooding dialogs and the 256-event ring. Before
  any event, `lockGateLocked` is checked, so no dialog appears for an item
  in backoff. A lock fails every hold.
- **P2-9 Forwarded and unbound SSH.** Allowed. The event carries
  `forwarded` and `host` ("" = unbound); the dialog says "FORWARDED" or
  "host unknown" first, as the prompts do.
- **P2-10 Event content.** An `unlock-request` carries: request id (128-bit
  random, hex), item id, field name, channel (`ssh` | `git`), requester
  chain (display names, as in prompts), host key fingerprint, forwarded,
  seconds left. The item name is resolved by the page from `show`. No
  secret, no reason text.
- **P2-11 Cancel.** `unlock-cancel request` refuses at once (decision
  `cancelled`). A wrong password ends the request; the app shows the
  agent's error and the dialog closes.
- **P2-12 Only the main window shows the dialog.** The quick view ignores
  unlock events. The host shows a hidden main window, restores it if
  minimized, and asks for the foreground (best effort; flashes the
  taskbar if refused). Coming to the front is a manual check.
- **P2-13 git needs no CLI change.** `coffer git-credential` already blocks
  in `RevealForGit` with no client deadline. The agent holds its
  `reveal-field purpose=git` request.

## Review Focus

1. **The vault locks, or the item is edited, while a hold waits or while
   the prompt is open.** Nothing must be released; the SSH or git client
   gets `item locked` or `locked`; the app's dialog closes. Tests: Task 5
   `TestAppUnlockLockDuringHold`, `TestAppUnlockItemEditedDuringHold`.
2. **The SSH client gives up (Ctrl-C) during the hold.** The hold must end
   at once (`unlock-ended`), and a late `unlock-once` must get `not found`
   with no prompt. Test: Task 5 `TestAppUnlockClientGone`.
3. **A same-user process that is not the app** polls `ui-events` or sends
   `unlock-once`. It must see no `unlock-request`, and its answer must be
   refused without consuming the hold. Tests: Task 4
   `TestUIEventsFiltersUnlockForUnverified`; Task 5
   `TestAppUnlockAnswerFromNonApp`.
4. **Several windows or a double-click on Unlock.** The first answer wins;
   the second gets `not found`, no second prompt. Test: Task 5
   `TestAppUnlockFirstAnswerWins`.
5. **A vault with an opted-in item opened by a build that predates it,
   and a backup or rekey of such a vault.** The old build refuses it as a
   newer format; backup/restore and rekey keep the flag. Tests: Task 1
   `TestBodyVersionAppUnlock`, `TestAppUnlockSurvivesRekey`,
   `TestAppUnlockSurvivesBackup`.

---

## File structure

```
internal/vault/
  model.go           Item.AppUnlock
  format.go          itemJSON.AppUnlock, BodyVersionAppUnlock, validate
  vault.go           public(), decodeBody accepts v4, resealItem copies it
  itemlock.go        put / lock-remove keep or clear it; SetAppUnlock
  appunlock_test.go
internal/audit/audit.go   ActionAppUnlockOn/Off (consts only)
internal/agent/
  appverify.go       AppVerifier hook, per-connection cache (connState)
  appverify_windows.go   the §10.8 check (DACL, WinVerifyTrust, same signer)
  appverify_other.go     always "unsupported"
  appunlock.go       attached registry, pending holds, unlock-once/-cancel
  appunlock_test.go
  protocol.go        ops doc, UIEvent.Unlock, ItemMeta.AppUnlock
  ops.go, conn.go    dispatch; connState through handle
  mutate.go          item-app-unlock
  fields.go          the hold in useField
  uievents.go        filtering; attach on poll
  ssh.go             AppUnlockReady
  client.go          SetAppUnlock, UnlockOnce, UnlockCancel
internal/sshagent/sshagent.go   Backend.AppUnlockReady; List/Sign
internal/desktop/bridge/        actions app-unlock, unlock-once, unlock-cancel
internal/desktop/winhost/events.go   forward unlock events; bring to front
internal/desktop/ui/js/screens/unlockreq.js   the dialog
internal/desktop/ui/js/screens/detail.js      the toggle
docs/security/known-limitations.md   §70–§72
docs/security/verification-status.md rows under <!-- stream: one-use-unlock -->
```

---

### Task 1: Vault flag and body v4

**Files:**
- Modify: `internal/vault/model.go`, `internal/vault/format.go`,
  `internal/vault/vault.go`, `internal/vault/itemlock.go`
- Test: `internal/vault/appunlock_test.go`

**Interfaces:**
- Produces:
  - `vault.Item.AppUnlock bool`
  - `vault.BodyVersionAppUnlock = 4`
  - `func (v *Vault) SetAppUnlock(id string, version uint64, on bool) error`:
    flips the flag and bumps the version (re-sealing secret fields under
    the new version as a put does; the lock blob is kept byte for byte).
    It returns `ErrNotFound`, `ErrItemChanged` (version mismatch), or a
    plain error when P2-2 forbids it.
  - `func AppUnlockField(it Item) (field string, ok bool)`: the field the
    flag applies to (`private-key`, `password`, `token`), ok when that
    field is locked.

- [ ] **Step 1: Write the failing tests** in `appunlock_test.go`:
  - `TestAppUnlockRoundTrip`: a login with a locked password →
    `SetAppUnlock(id, ver, true)` → Save → reopen → `Get(id).AppUnlock`
    is true, `Version` is ver+1, and `RevealLocked` with the lock password
    still returns the value.
  - `TestBodyVersionAppUnlock`: the body version is 2 with no flag, 4 with
    the flag, and back to 2 once it is cleared. A body of version 2 holding
    `"app_unlock":true` fails `decodeBody` with `ErrFormat`.
  - `TestAppUnlockNeedsLock`: on an item without a lock → error; on a
    `secure-note` with a lock → error; on an `ssh-key` whose private key is
    secret but which has another locked field → error.
  - `TestAppUnlockClearedWithLock`: `PrepareLockRemove` + `ApplyChange`
    leaves `AppUnlock` false; a put lowering the locked field to secret
    leaves it false; a put that keeps the lock keeps it true.
  - `TestAppUnlockSurvivesRekey` (`Rekey`) and `TestAppUnlockSurvivesBackup`
    (Snapshot / restore through the existing test helpers in
    `backup.go`'s tests): the flag is still set.
- [ ] **Step 2: Run** `go test ./internal/vault/ -run AppUnlock` — FAIL
  (no `AppUnlock`).
- [ ] **Step 3: Implement.**
  - `itemJSON.AppUnlock bool \`json:"app_unlock,omitempty"\``; copy it in
    `public()`, `resealItem`, `checkPutLocked` (from the input Item) and
    every `itemJSON{…}` built from an old record (grep).
  - `bodyVersionFor`: 4 if any item has it, else 3 if internal, else 2.
  - `decodeBody` accepts 4. `body.validate` refuses the flag below v4 and
    where P2-2 forbids it.
  - At the end of the put and lock-remove record builders:
    `if rec.Lock == nil { rec.AppUnlock = false }`.
- [ ] **Step 4: Run** `go test ./internal/vault/...` — PASS (the whole
  package: other tests build `itemJSON` literals).
- [ ] **Step 5: Commit** `feat(vault): app-unlock item flag and body v4`.

### Task 2: Agent toggle op and metadata

**Files:**
- Modify: `internal/agent/mutate.go`, `internal/agent/ops.go`,
  `internal/agent/protocol.go`, `internal/agent/client.go`,
  `internal/agent/uievents.go` (`itemsChanged`), `internal/audit/audit.go`
- Test: `internal/agent/appunlock_test.go`

**Interfaces:**
- Consumes: `Vault.SetAppUnlock`, `vault.AppUnlockField` (Task 1).
- Produces:
  - op `item-app-unlock` (`opAppUnlock`), args `name`, `on` = `true` | `false`;
  - `audit.ActionAppUnlockOn = "app-unlock-on"`,
    `audit.ActionAppUnlockOff = "app-unlock-off"`;
  - `ItemMeta.AppUnlock bool \`json:"app_unlock,omitempty"\``;
  - `func (c *Client) SetAppUnlock(nameOrID string, on bool) error`.

- [ ] **Step 1: Failing tests:**
  - `TestSetAppUnlock`: with a counting presence, the op prompts once (the
    prompt reason contains "one-use unlock"); `show` then has
    `app_unlock: true`; the audit log ends with kind `put`, action
    `app-unlock-on`; a `ui-events` poll sees `items-changed` naming the
    item.
  - `TestSetAppUnlockRefused`: an item without a locked channel field →
    `bad request`, no prompt, a refusal entry; presence denied → `denied`,
    flag unchanged.
  - `TestPutKeepsAppUnlock`: a put renaming the item keeps the flag.
- [ ] **Step 2: Run** `go test ./internal/agent/ -run AppUnlock` — FAIL.
- [ ] **Step 3: Implement.** Add a `plan` case: resolve with `getUser`.
  `on=true` needs `vault.AppUnlockField` ok, else `badRequest`. Use
  `ch.reason` = "allow one-use unlock through the app" or "stop one-use
  unlock", with `ch.action` set. Add a `mutate` dispatch case calling
  `v.SetAppUnlock`, then `s.gate.Revoke(id)`, then the keyed `put` audit
  entry. `validOtherArgs` accepts it; `itemsChanged` lists it. `metaOf`
  sets `AppUnlock`. Document the op in the `protocol.go` header.
- [ ] **Step 4: Run** `go test ./internal/agent/ -run 'AppUnlock|Put'` — PASS.
- [ ] **Step 5: Commit** `feat(agent): item-app-unlock op`.

### Task 3: App identity verifier

**Files:**
- Create: `internal/agent/appverify.go`,
  `internal/agent/appverify_windows.go`,
  `internal/agent/appverify_other.go`
- Modify: `internal/agent/server.go` (field), `internal/agent/conn.go`,
  `internal/agent/ops.go` (`handle` takes `*connState`)
- Test: `internal/agent/appverify_windows_test.go`,
  `internal/agent/appverify_test.go`

**Interfaces:**
- Produces:
  - `Server.AppVerifier func(exe string) error` (nil = `verifyApp`);
  - `func verifyApp(exe string) error` (per OS);
  - `type connState struct{ r policy.Requester; appOnce sync.Once; appErr error; attached bool }`
    with `func (s *Server) isApp(cs *connState) bool` (checks once per
    connection);
  - `handle(ctx, cs *connState, q *Request)`. The SSH path is unchanged.
  - Windows helpers, each tested alone:
    `adminOnly(path string) error`,
    `leafSigner(path string) ([]byte, error)` (the leaf certificate's
    encoded bytes after WinVerifyTrust; through
    `WTHelperProvDataFromStateData`, `WTHelperGetProvSignerFromChain` and
    `WTHelperGetProvCertFromChain` as lazy procs of `wintrust.dll`).

- [ ] **Step 1: Failing tests (Windows):**
  - `TestAdminOnly`: `C:\Windows\System32` passes; `t.TempDir()` fails.
  - `TestLeafSigner`: `third_party/webview2/WebView2Loader.dll` gives a
    non-empty certificate; the test binary (unsigned) gives an error.
  - `TestVerifyAppRefuses`: the test binary's own path → error naming why
    (wrong name / not beside the agent / unsigned); a `coffer-desktop.exe`
    copied into `t.TempDir()` → error.
  - In `appverify_test.go`: `TestIsAppCachedPerConnection`: a counting
    `AppVerifier` is called once for two `isApp` calls on one `connState`.
- [ ] **Step 2: Run** `go test ./internal/agent/ -run 'AdminOnly|LeafSigner|VerifyApp|IsApp'` — FAIL.
- [ ] **Step 3: Implement** the checks of ruling P2-4:
  - final path through `GetFinalPathNameByHandle`;
  - the DACL through `GetNamedSecurityInfo`, walking ACCESS_ALLOWED ACEs:
    any write-class bit (`FILE_WRITE_DATA`, `FILE_APPEND_DATA`,
    `FILE_DELETE_CHILD`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`,
    `GENERIC_WRITE`, `GENERIC_ALL`) for a SID other than
    BUILTIN\Administrators, SYSTEM or TrustedInstaller fails, except
    CREATOR OWNER with `INHERIT_ONLY_ACE`;
  - `leafSigner` with the loader's WinTrustData flags.

  `appverify_other.go` returns
  `errors.New("one-use unlock: app identity check not available on this OS")`.
- [ ] **Step 4: Run** the same — PASS; `go vet` with `GOOS=linux` and
  `GOOS=darwin` builds.
- [ ] **Step 5: Commit** `feat(agent): verify the installed desktop app's identity`.

### Task 4: Attached registry and filtered events

**Files:**
- Modify: `internal/agent/uievents.go`, `internal/agent/protocol.go`,
  `internal/agent/conn.go`
- Create: `internal/agent/appunlock.go` (registry part)
- Test: `internal/agent/appunlock_test.go`

**Interfaces:**
- Consumes: `connState`, `isApp` (Task 3).
- Produces:
  - `UIEvent.Unlock *UnlockRequest \`json:"unlock,omitempty"\``;
  - `type UnlockRequest struct { ID, Item, Field, Channel string; Chain []string; Host string; Forwarded bool; SecondsLeft int }`
    (JSON `id, item, field, channel, chain, host, forwarded, seconds_left`);
  - event kinds `unlock-request`, `unlock-ended`
    (`ended` carries only `Unlock.ID`);
  - `func (s *Server) appAttached() bool`;
  - `uiRing.emitUnlock(kind string, u UnlockRequest)`.

- [ ] **Step 1: Failing tests** (`agentEnv` helpers as in `uievents_test.go`;
  a fake `AppVerifier` approving the test binary path only when the test
  enables it):
  - `TestAppAttachedAfterVerifiedPoll`: false before; true while a
    verified connection that polled is open; false after it closes.
  - `TestAppNotAttachedUnverified`: an unverified poller never attaches.
  - `TestUIEventsFiltersUnlockForUnverified`: after an `emitUnlock`, a
    verified poller gets the `unlock-request`, an unverified one gets none
    but the same `Seq`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement.** `opUIEvents(ctx, cs, q)` marks `cs` attached
  (counter under its own mutex, decremented in `serveConn`'s exit) when
  `isApp`. The filter skips `unlock-*` for others. When nothing is left
  after filtering, it waits again within the same 25 s.
- [ ] **Step 4: Run** `go test ./internal/agent/ -run 'UIEvents|Attached'` — PASS.
- [ ] **Step 5: Commit** `feat(agent): attached app and unlock events for it only`.

### Task 5: Pending holds, unlock-once, and the SSH path

**Files:**
- Modify: `internal/agent/appunlock.go`, `internal/agent/fields.go`,
  `internal/agent/ops.go`, `internal/agent/ssh.go`,
  `internal/agent/client.go`, `internal/agent/wipe.go` (`lockAll` fails
  holds), `internal/sshagent/sshagent.go`
- Test: `internal/agent/appunlock_test.go`,
  `internal/sshagent/locked_test.go`

**Interfaces:**
- Consumes: Tasks 2–4.
- Produces:
  - ops `unlock-once request` (Secret: part `lock`) and
    `unlock-cancel request`;
  - `func (c *Client) UnlockOnce(request string, lockPass []byte) error`,
    `func (c *Client) UnlockCancel(request string) error`;
  - `var appUnlockWait = 60 * time.Second`;
  - `const maxHolds = 4`;
  - `sshagent.Backend.AppUnlockReady() bool`.
  - The hold, in `useField`'s locked branch for `KindSSHSign` or
    `purposeGit` when `it.AppUnlock`:
    `func (s *Server) holdForApp(ctx context.Context, r policy.Requester, q fieldReq, it vault.Item, name string) (*Request, func(error), error)`.
    It is called with `s.mu` held and returns with it held. It returns the
    app's request (its secret box is the password source) and a `finish`
    the caller must call with the release's result. With no app attached,
    over the cap, in backoff, on timeout, cancel or `ctx` done, it returns
    `ErrItemLocked` (or `ErrLockedOut`) after a denied entry.

- [ ] **Step 1: Failing tests** in `internal/agent/appunlock_test.go`.
  Each puts an `ssh-key` with a locked private key and `app-unlock` on,
  attaches a verified poller, and signs from the SSH socket in a goroutine.
  The test's "app" reads the event and answers on a second verified
  connection.
  - `TestAppUnlockSigns`: the signature verifies. Presence is prompted
    once, with the SSH requester in the prompt. The audit log has entries
    with method containing `app-unlock-once`, action `ssh-sign`, and
    decisions `app-unlock-requested`, `presence-approved` and `allow`.
    `unlock-ended` was emitted.
  - `TestAppUnlockSecondSignNeedsNewUnlock`: a second sign on the same
    connection emits a new `unlock-request` (no grace) and is refused
    when it times out.
  - `TestAppUnlockNoApp`: no attached app → `item locked` at once, no
    event, no prompt (today's behaviour). Flag off with an app attached →
    same.
  - `TestAppUnlockTimeout` (`appUnlockWait` = 200 ms): `item locked`,
    decision `timeout`, `unlock-ended` emitted.
  - `TestAppUnlockCancel`: `UnlockCancel` → the sign fails at once with
    decision `cancelled`.
  - `TestAppUnlockWrongPassword`: `UnlockOnce` returns
    `wrong lock password`, the sign fails, an `ActionLockFailed` entry
    exists, and the next attempt is refused by backoff before any event.
  - `TestAppUnlockAnswerFromNonApp`: `UnlockOnce` from an unverified
    connection → `denied`, no prompt. The hold still waits, and a verified
    answer then succeeds.
  - `TestAppUnlockFirstAnswerWins`: two `UnlockOnce` calls in a row; the
    second → `not found`; presence prompted once.
  - `TestAppUnlockClientGone`: close the SSH connection during the hold →
    `unlock-ended`; a late `UnlockOnce` → `not found`.
  - `TestAppUnlockLockDuringHold`: `lock` during the hold → the sign
    fails, `unlock-ended`, no prompt.
  - `TestAppUnlockItemEditedDuringHold`: a put on the item while the hold
    waits, then `UnlockOnce` → `item changed during confirmation; retry`
    (the existing B-07 check), nothing signed.
  - `TestAppUnlockHoldCap`: a second hold for the same item is refused at
    once; at most `maxHolds` in all.
  - In `internal/sshagent/locked_test.go`, `TestListOffersAppUnlockKey`:
    listed only while `AppUnlockReady` (the fake backend toggles it) and
    the item has `AppUnlock`. The existing `TestListSkipsLockedKey` still
    passes.
- [ ] **Step 2: Run** `go test ./internal/agent/ ./internal/sshagent/ -run 'AppUnlock|Locked'` — FAIL.
- [ ] **Step 3: Implement.**
  - **Pending table** (`s.holds`, under `s.mu`): `map[string]*hold`, where
    `hold{item string; answer chan *Request; ended chan struct{}}`.
  - **`holdForApp`:**
    1. Check the gate, the cap and `appAttached()`.
    2. Write an unkeyed-or-keyed entry (as `useField` refusals do),
       decision `app-unlock-requested`.
    3. Emit `unlock-request`, release `s.mu`, and wait on `answer`, a timer
       of `appUnlockWait`, `ctx` and the hold's lock cancel.
    4. Retake `s.mu` and remove the hold.
    5. Emit `unlock-ended`.
  - **`unlock-once` handler:** check `isApp`; claim the hold (delete it from
    the table under `s.mu`); send `q` on `answer`; then block on a `done`
    channel that `finish` closes, and answer its error. `unlock-cancel`
    does the same with a nil answer.
  - **In `useField`:** after the answer, set `q.req = app request`,
    `q.hasLock = true`, and append `app-unlock-once` to `q.note`; then fall
    through to the existing locked path (`Authorize` with `Locked`, no
    grace, `revealLocked`). Defer `finish(err)`.
  - **`lockAll`:** close every hold's `ended`.
  - **sshagent:** `List` adds keys of items with `AppUnlock` whose only
    obstacle is the locked private key, when `AppUnlockReady()`. `Sign`
    passes such an item to `UseSSHKey` (the agent decides) instead of
    `RefusedItemLocked`.
  - `Server.AppUnlockReady` returns `appAttached()`.
- [ ] **Step 4: Run** `go test ./internal/agent/ ./internal/sshagent/` — PASS
  (whole packages).
- [ ] **Step 5: Commit** `feat(agent): one-use unlock of locked SSH keys through the app`.

### Task 6: The git path

**Files:**
- Modify: `internal/agent/fields.go` (the hold already covers
  `purposeGit`; `channelName` in the event)
- Test: `internal/agent/appunlock_test.go`, `internal/agent/gitssh_test.go`
  (unchanged tests must still pass)

**Interfaces:**
- Consumes: Task 5's hold.

- [ ] **Step 1: Failing tests:**
  - `TestAppUnlockGit`: a login with a locked password and `app-unlock`.
    `RevealForGit` in a goroutine; the event has `channel: "git"` and
    `field: "password"`. After `UnlockOnce`, the call returns the password
    once. The audit action is `git-credential` with method containing
    `app-unlock-once`.
  - `TestAppUnlockGitNoApp`: `RevealForGit` → `item locked` at once.
- [ ] **Step 2: Run** — FAIL (if Task 5 already covers git, the test passes
  first time: record it in the ledger and keep it as a regression test).
- [ ] **Step 3: Implement** whatever the test shows missing.
- [ ] **Step 4: Run** `go test ./internal/agent/ ./internal/cli/` — PASS.
- [ ] **Step 5: Commit** `feat(agent): one-use unlock for git credentials`.

### Task 7: Bridge actions

**Files:**
- Modify: `internal/desktop/bridge/bridge.go` (Agent interface),
  `internal/desktop/bridge/actions.go`, `internal/desktop/winhost/agentconn.go`
  (clientAgent passes through), test fakes implementing `bridge.Agent`
- Test: `internal/desktop/bridge/bridge_test.go`

**Interfaces:**
- Consumes: `Client.SetAppUnlock`, `UnlockOnce`, `UnlockCancel`.
- Produces page actions:
  - `app-unlock {item, on}`;
  - `unlock-once {request, lock}` (`lock` a secret; required);
  - `unlock-cancel {request}`.

  `request` must be 32 lowercase hex characters.

- [ ] **Step 1: Failing tests:**
  - `TestBridgeUnlockOnce`: the fake agent gets the exact bytes and the
    request id; the bridge's copy is wiped after the call; a missing
    `lock`, a bad id or an extra key is refused before the agent.
  - `TestBridgeUnlockCancel`.
  - `TestBridgeAppUnlock`: `on` must be a bool.
- [ ] **Step 2: Run** `go test ./internal/desktop/bridge/` — FAIL.
- [ ] **Step 3: Implement** as `lockSet` does (decode, `defer wipe`,
  `done`).
- [ ] **Step 4: Run** `go test ./internal/desktop/...` (and with
  `-tags webview2`) — PASS.
- [ ] **Step 5: Commit** `feat(desktop): bridge actions for one-use unlock`.

### Task 8: The app: request dialog, toggle, window to front

**Files:**
- Create: `internal/desktop/ui/js/screens/unlockreq.js`
- Modify:
  - `internal/desktop/ui/js/app.js` (install the dialog on the main page,
    not quick);
  - `internal/desktop/ui/js/screens/detail.js` (toggle);
  - `internal/desktop/ui/app.css`;
  - `internal/desktop/winhost/events.go` (forward `unlock`; bring the
    window to front for `unlock-request`; main view only);
  - `internal/desktop/winhost/window.go` (`bringToFront`);
  - `internal/desktop/ui/test/{run.js,unlockreq_test.js,detail_test.js}`;
  - `internal/desktop/webview2/uitest_test.go`.

**Interfaces:**
- Consumes: Task 7 actions; host event
  `{event: "unlock-request" | "unlock-ended", unlock: {...}}`.
- Produces: `renderUnlockRequests({call, events})` returning `{cleanup}`;
  `bringToFront()` in winhost.

- [ ] **Step 1: Failing tests:**
  - Page tests (`unlockreq:` prefix, `TestUIUnlockRequest`), using
    `test/fake.js`:
    - an `unlock-request` event opens a dialog of class `unlockreq`. It
      names the item (from `show`), the field, the chain joined with " → ",
      and the host. FORWARDED or "host unknown" comes first when it
      applies.
    - Unlock sends `unlock-once` with `request` and the base64 lock, and
      the input is emptied. Cancel and Esc send `unlock-cancel`.
    - An `unlock-ended` event with that id closes it without a call.
    - The countdown closes it at 0 without a call.
    - A route change does **not** close it.
    - An agent error (`wrong lock password`) is shown, then the dialog
      closes.
    - Text with HTML or bidi characters in the chain renders as text
      (injection).
  - Detail tests (`detail:` prefix): a locked `ssh-key` shows "Allow
    one-use unlock for SSH" reflecting `app_unlock`; toggling calls
    `app-unlock {item, on}`. An item without a locked channel field shows
    no toggle.
  - winhost: `TestUnlockEventShowsWindow` (fake event source posts an
    `unlock-request` while the main window is hidden → it becomes visible;
    the quick view receives nothing).
- [ ] **Step 2: Run** `go test -tags webview2 ./internal/desktop/...` — FAIL.
- [ ] **Step 3: Implement.** Use the `modal.js` look but its own overlay
  class (closeDialogs leaves it alone); everything through `el()` and
  textContent. In `events.go`, `onUIEvent` posts the `unlock` field to the
  main view only, and for `unlock-request` calls `bringToFront` on the UI
  thread: show, restore, `SetForegroundWindow`, and `FlashWindowEx` when
  that is refused.
- [ ] **Step 4: Run** `go test -tags webview2 ./internal/desktop/...` and
  the lint test — PASS.
- [ ] **Step 5: Commit** `feat(desktop): one-use unlock dialog and item toggle`.

### Task 9: Docs and hand-over

**Files:**
- Modify: `docs/security/known-limitations.md` (append §70–§72 only),
  `docs/security/verification-status.md` (rows under
  `<!-- stream: one-use-unlock -->`)
- Create: hand-over note `one-use-unlock-notes.md` in the shared notes
  folder (outside the repo)

- [ ] **Step 1: Write**:
  - §70 "One-use unlock: app identity and look-alike dialogs" (§10.8,
    linking §7 and §36: what the check stops and what it does not;
    Windows-only);
  - §71 "One-use unlock: vaults with it cannot be opened by older builds"
    (body v4, §38);
  - §72 "One-use unlock: holds and the SSH client's own timeout" (60 s,
    one per item, 4 in all; ssh may give up first).

  Add verification rows for the automated tests and for the manual checks
  (signed installed build end to end; the window coming to the front;
  a real ssh and git).
- [ ] **Step 2: Run** the full suite (see Final verification) — PASS.
- [ ] **Step 3: Commit** `docs: one-use unlock limits and verification rows`.

## Final verification

Run the full suite from a short junction (parallel-work §4), plus the root
package from the real path:
- `go test ./...`
- `go test -tags webview2 ./internal/desktop/...`
- `go vet ./...` and `GOOS=linux go vet ./...`

Then one whole-branch review on the most capable model, one fix pass, and
the hand-over note.
