# Desktop app: a fluent front end over the coffer agent

Status: approved by the owner, 2026-12-15. Project 3 of 3.

Parent specs: `2026-12-10-local-vault-design.md`,
`2026-12-13-vault-items-v2-design.md` and
`2026-12-13-team-sharing-design.md`. Every rule in them still holds unless
§14 of this document changes it.

Decisions marked *(designer's call)* are ones the owner delegated on
2026-12-15 ("go, will fix issues as we go"). Everything else the owner
decided in conversation that day:
- the UI technology must be platform-agnostic;
- vendored Go libraries are allowed only from Google / the Go team or the
  platform's official maintainer, never from a third party;
- the target is UI fluency similar to 1Password;
- the approach is §5's option A;
- the app ships as a **signed installer** (§13.1), decided after the
  builder check.

## 1. Intent

coffer works today through a CLI and OS prompts. Colleagues, and admins
running team sharing, need a desktop app they will actually use every day:
fast search, one-keystroke copy, TOTP at a glance, a clear inbox of team
requests and approvals, and readable history. The owner's yardstick is the
fluency of 1Password.

The app is **a front end, never a second security core**:
- it holds no vault key, team key or grant;
- it decides nothing the agent does not decide;
- it cannot answer a presence prompt.

Every release, change and approval still goes through the agent, which
raises its own OS prompt (Windows Hello, Touch ID, fprintd or the presence
PIN) naming the item and the requesting program. A fully compromised app can
only *ask*. Asking is what any same-user process can already do over the
control pipe.

Why now: items v2 and the team agent API are in place. The team spec (§13)
and known-limitations §36 left two jobs to this project:
- screen-capture exclusion;
- a one-use unlock of locked items for SSH and git.

## 2. Goals

1. **One interface on every OS.** One HTML/CSS/JS interface, shared by
   Windows, macOS and Linux, hosted by the OS's own browser engine (§6).
   Windows ships first; macOS and Linux follow from the same interface code.
2. **Fluency on a par with 1Password** (§9 has measurable targets):
   - instant search;
   - keyboard-first navigation;
   - copy in one keystroke;
   - a global quick-access box.
3. **Day-to-day personal vault work:**
   - browse, search, view;
   - add and edit typed items with field levels;
   - reveal, copy, TOTP;
   - item locks;
   - per-item history;
   - file fields saved to disk.
4. **Day-to-day team work**, against the team agent API as it exists when
   each screen is built:
   - browse team items;
   - request access, and see your requests and grants;
   - admins: an approvals inbox (approve, deny, revoke), admissions and
     co-signatures.
5. **Audit:**
   - audit-log verification status;
   - the recent log;
   - per-item history with gap markers, shown exactly as the agent reports
     them.
6. **Screen-capture exclusion** wherever the OS honours it (§8.5).
7. **One-use unlock** of a `locked` SSH key or git password, so it can be
   used once without leaving the item unlocked (§10).
8. **Signed installers** that put the agent, CLI and app in a folder only
   an administrator can change (§13.1).

## 3. Non-goals (this project)

- **Browser autofill.** *(Designer's call; the owner can reverse it.)* It
  is not in this project, and nothing here blocks a later one. Quick access
  plus clipboard copy covers the need meanwhile. A browser extension talks
  to a native host over the browser's native-messaging pipe. That is a new
  requester and a new trust boundary, so it needs its own threat review.
- **Vault lifecycle in the app** for the first release:
  - `init`, `restore`, device transfer (`enroll-*`);
  - `rotate-recovery`, `rekey`, `passwd`;
  - `device pin` / `device upgrade`;
  - team founding, invites and joining.

  These are rare, high-stakes and already well tested in the CLI. The app
  shows the exact command to run. *(Designer's call.)* Moving them into the
  app is a later project.
- Mobile apps and any web interface served over a network.
- Sync between a person's machines (unchanged: one vault per machine).

## 4. Anti-goals (failure even if it "works")

- The app process holding a vault key, team key, grant or item lock key,
  or deciding any access.
- The agent process loading a browser engine. The engine lives only in the
  separate app process.
- Any network access by the app or its engine: no remote page, script,
  font, image, update check or telemetry that the app can turn off (§8.3).
- Any third-party library or package, Go or JS. No npm, no framework, no
  CDN.
- A secret reaching the page when the page does not need to display it.
  Copy and file saves never pass through the page.
- Item names, fields or team data rendered as HTML (script injection).
- The app silently widening what the agent releases. For example, a
  "remember this" option that turns into grace for `locked` fields.

## 5. Approaches considered

The owner wants a platform-agnostic UI. Under the dependency rule (Go
standard library plus vendored `golang.org/x/{crypto,sys,term}`, Go-team or
official-vendor libraries only) no cross-platform UI toolkit is available:
- Gio, Fyne and Wails are third-party.
- The Go team's `golang.org/x/exp/shiny` is frozen, and its X11 driver
  depends on a third-party library.

| | Approach | Trade-off |
|---|---|---|
| **A** | **The OS's browser engine (WebView2 / WKWebView / WebKitGTK), driven by our own host code per OS, with one shared vanilla HTML/CSS/JS interface** | **Chosen by the owner.** It gets text input, IME, accessibility, high-DPI and fonts from the OS, and it is the only route to 1Password-like fluency (1Password 8 itself runs a web UI). Cost: a secret shown on screen sits briefly in engine memory we cannot wipe (§8.4); a native host to write per OS. |
| B | Our own UI drawn in Go (`golang.org/x/image` for fonts, a thin window and input layer per OS) | Secrets stay in wipeable Go memory and everything is auditable Go. But it means writing a UI toolkit: text editing, IME, screen readers and high-DPI would each be a project, and fluency and accessibility would lag A for years. |
| C | A local web server opened in the user's browser | Pure Go. Rejected: it puts a listener on the local agent path (team spec §4 anti-goal), browser extensions can read the page, and capture exclusion is impossible in a window we do not own. |
| D | A third-party Go toolkit (Gio, Fyne) | Rejected by the owner's library rule. It also needs cgo on macOS and Linux. |

**Why A is secure enough** (asked by the owner):
- The app is a client, not a core (§1).
- The engine is confined by the rules in §8.
- The residual risk (engine memory) is narrower than one the team spec
  already accepts: malware running as the user can read the screen anyway
  (team spec §13).

## 6. Architecture

```
 ┌──────────────── coffer-desktop process ────────────────┐     ┌── coffer agent ──┐
 │  page (HTML/CSS/JS, embedded)                          │     │ keys, presence,  │
 │     │ postMessage: {action, args}   (allowlisted)      │     │ audit, team      │
 │     ▼                                                  │     │                  │
 │  host (Go): window, bridge, clipboard, file dialogs,   │────▶│ control pipe     │
 │  hotkey, capture exclusion, lock handling              │ IPC │ (user-only DACL) │
 └────────────────────────────────────────────────────────┘     └──────────────────┘
```

- **Separate binary, separate process.** The app is `coffer-desktop`, under
  `cmd/coffer-desktop` and `internal/desktop/...`. It is never linked into
  the agent or CLI binary. It is a control-pipe client like the CLI: the same
  `agent.Client`, the same auto-start of the agent, the same
  `AllowSetForegroundWindow` grant before each request so that Windows Hello
  prompts come to the front.
- **The agent sees the app as the requester.** The agent identifies peers by
  executable path (local-vault §6.2). Prompts and audit entries therefore name
  `coffer-desktop` (or the program behind a one-use unlock, §10).
- **Host per OS** (all hand-written; no library beyond `x/sys`):

  | OS | Engine | Reached by | cgo |
  |---|---|---|---|
  | Windows | WebView2 (Evergreen runtime, preinstalled on Windows 11 and on almost all Windows 10 devices) | COM vtables over `x/sys/windows`, as the Windows Hello code already does | no |
  | macOS | WKWebView | Objective-C through cgo | yes (precedent: Secure Enclave) |
  | Linux | WebKitGTK (6.0, GTK 4) | C through cgo | yes (**new**: §14) |

- **WebView2 loader.** WebView2 is normally started through Microsoft's
  `WebView2Loader.dll`, a redistributable from Microsoft's official WebView2
  SDK.
  - *(Designer's call.)* Ship Microsoft's signed `WebView2Loader.dll` next to
    the executable. Load it by full path only, after checking its Authenticode
    signature (WinVerifyTrust, Microsoft as the signer); never through the
    DLL search order.
  - This is the one binary from an official maintainer the app adds. It goes
    in the SBOM and the runtime-components table.
  - The spike (§13.2) checks whether the loader's job can instead be done in Go
    against documented behaviour. If it can, the DLL is dropped.
- **Single instance.** A second launch focuses the running window, through a
  named mutex or lock file per user.
- **Lifetime.**
  - Closing the window hides it; the app stays in the tray / menu bar for
    quick access.
  - "Quit" ends the app. The agent keeps running as today.
  - Starting at login is opt-in.

## 7. Screens and flows

*(Designer's call, modelled on 1Password's layout; the owner will correct
as it is built.)*

```
┌──────────────┬───────────────────┬──────────────────────────────┐
│ Personal     │ 🔍 search…  ⌘K     │ GitHub (login)               │
│ Team: Ops    │ GitHub            │ username  alice      [Copy]  │
│ Team: Dev    │ prod-db           │ password  ••••••  [Copy][👁]  │
│──────────────│ AWS root  🔒      │ one-time  123 456 (18s)[Copy]│
│ Requests  2  │ …                 │ url       github.com         │
│ Approvals 1  │                   │ History ▸   Edit   Lock ▸    │
│ Audit        │                   │                              │
│ ⚙ Status     │                   │                              │
└──────────────┴───────────────────┴──────────────────────────────┘
```

### 7.1 Locked state

- When the agent is locked, the app shows only an unlock screen: a
  passphrase field and the vault name. Item data is gone (§8.6).
- Unlock sends `unlock`; the agent then raises its own device prompt.
- Agent states are shown plainly:
  - `presence unavailable` (with the guidance from known-limitations §1);
  - `locked out` (with the wait time);
  - `device unavailable`;
  - "agent not running and could not be started".
- With no vault yet, the screen says how to create one with the CLI (§3).

### 7.2 Personal vault

- **List.** From `list`, which carries no secrets, so search filters in the
  page on every keystroke: name, tags and plain values, as the agent's own
  `text` filter does. Filters for type and tag. Badges for:
  - item lock (🔒);
  - fields below their template level;
  - "SSH: unavailable" / "git: unavailable" with the reason (`Unavailable`).
- **Detail.** From `show`:
  - plain fields are shown;
  - `secret` and `locked` fields are masked;
  - each field has Copy and, where allowed, Reveal;
  - a TOTP field shows the live code and countdown from `totp`. For a
    `secret` or `locked` seed each code is one agent call, so one presence
    prompt; the page shows the code until it expires and does not
    auto-refresh into a new prompt. *(Designer's call: no silent
    re-prompts.)* A `plain` seed is released with no prompt and no audit
    entry (known-limitations §36), so its code may refresh by itself.
- **Copy.** `copy-field` is answered to the **host**, which writes the
  clipboard and clears it after 30 s. It reuses the CLI's Windows clipboard
  code, which keeps the value out of clipboard history and cloud clipboard
  (to be moved to a shared package). The page gets only "copied, clears in
  30 s".
- **Reveal.** `reveal-field`. The value is shown in the page and hidden again
  after 30 s, or at once on blur or lock. *(Designer's call.)*
- **Locked fields.** Copy, Reveal and TOTP first ask for the item lock
  password in an app dialog; the agent then prompts (presence first, then the
  password, as items v2 §5 requires). Wrong passwords show the agent's
  backoff.
- **File fields.**
  - Save: `reveal-field` is answered to the host, which writes the file
    through the native save dialog. The bytes never enter the page.
  - Attach: the host reads the file through the native open dialog. The size
    limits are items v2's.
- **Add / edit.** Forms come from `types` (the type catalogue), with custom
  fields and a per-field level. Values go to the agent through `put`. Raising
  or lowering levels follows items v2 §4, and the agent prompts accordingly.
- **Item locks.** Set, change and remove (`item-lock-*`), with the
  `I understand` confirmation and the no-escrow warning, worded as in the
  CLI.
- **History.** From `item-history`. Gap markers, unverified events and
  side-log sources are shown exactly as the agent labels them, never smoothed
  over.
- **Delete.** Asks for confirmation in the app, then the agent prompts.

### 7.3 Team

Built against the `team-*` ops. Parts of team sharing still being built
(thresholds, security keys, groups, lock sets) appear as their ops land.
Until then the app hides the feature, without guessing.

- **Team items** (`team-list`): grouped by scope, with a tier badge. Using
  an item without a grant offers **Request access** (`team-request`):
  reason, duration, and the tier's grant ceiling. The ceiling comes from a
  new agent op (§11.2); today the CLI computes it.
  - With a grant: Copy / Reveal (`team-copy`, `team-get`), each with its own
    presence prompt.
  - A team item's content is **one opaque secret**, not typed fields, so
    Copy and Reveal act on the whole content.
  - Grants default to one use (team spec R34). The button says so before
    the use, for example "Copy (uses your one-time grant)".
- **My requests** (new agent op `team-my-requests`, §11.2; `team-grants`):
  - requests sent from this device are shown as *pending* until a grant
    arrives or the request expires;
  - granted ones show an expiry countdown, and the user can revoke their own
    grant.

  Denials are silent by the team spec's design: the requester is never told
  (`team-deny`). The app keeps that and shows no "denied" state and no deny
  reason. *(Designer's call: reversing it would be team-protocol work and
  needs its own review.)*
- **Approvals** (admins; inbox `team-requests`, then `team-approve`,
  `team-deny`, `team-revoke`):
  - who is asking, for what item, why, and for how long;
  - the tier, which `RequestInfo` lacks today (§11.2);
  - approve with a duration up to the ceiling, or deny (no reason travels).

  The agent raises the presence prompt, plus the security key for `top`. The
  app states that it cannot approve on the user's behalf.
- **Governance co-signatures** (admins; `team-pending`, `team-propose`,
  `team-cosign`): pending admin and policy changes with proposer and
  expiry.
- **Admissions** (`team-admit-list`, `team-admit`):
  - the admin types the newcomer's fingerprint as read from the newcomer's
    screen;
  - the app **does not display** the fingerprint the agent holds and never
    pre-fills it;
  - the agent does the comparison (as today).

  *(Designer's call: showing it would invite copying from the wrong
  screen.)*
- **Sync status** (`team-status`, `team-sync`): last contact with the server
  and "offline, using what this laptop holds" when it is unreachable.

### 7.4 Audit and status

- **Audit.** `audit-verify` result (verified / tampered, with the agent's
  detail) and the recent log (`audit-show`), filterable.
- **Status.** From `status`:
  - vault, protection, `Weak`, the backend;
  - presence method;
  - counter;
  - the SSH endpoint and why it is off;
  - items unavailable to SSH or git;
  - upgrade hints, with the CLI command.
- **Backup.** "Back up now" (`backup` to a path from the native save dialog)
  and when the last backup was made, if the agent reports it.
- **Lock now.**

### 7.5 Quick access

- A global hotkey (default Ctrl+Shift+Space; Cmd+Shift+Space on macOS)
  opens a small search box above all windows.
- Enter copies the item's main field; Tab picks another field; one key
  shows a TOTP code.
- It uses the same page and bridge, kept warm and hidden, so it opens
  instantly.
- Hotkey registration:
  - Windows: `RegisterHotKey`;
  - macOS: Carbon `RegisterEventHotKey` (cgo);
  - Linux: the XDG desktop portal `GlobalShortcuts` over D-Bus, reusing the
    hand-written D-Bus client written for fprintd. Where the portal is
    missing, quick access is opened from the tray only.

### 7.6 Notifications

- New approvals (admins), requests granted, and grants about to expire. They use the OS's own notifications.
- Notification text never contains a secret or a reason text, only "1 new
  request in Ops".

## 8. Security rules for the host and page

### 8.1 The bridge

- The page sends `{action, args}` messages. The host maps each action to
  **one** agent op from a fixed table. There is no "raw op" passthrough.
- Arguments are validated per action, with types, lengths and enums.
- Messages are accepted only from the app's own origin and top frame.
- Responses to the page carry only what that screen displays (§8.4).
- Secrets the page sends (passphrase, put values, lock passwords) are moved
  into the request's `Secret` by the host. The host then wipes its copy, as
  the CLI does.

### 8.2 Content

- All HTML, CSS, JS, icons and fonts are embedded in the binary (`embed`)
  and served by the host to a private origin (for example
  `https://app.coffer.invalid/`) through the engine's request interception.
  Nothing is read from disk at run time.
- **Content Security Policy:**
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`.
  - No inline script.
  - No `eval`.
  - Trusted Types are required where the engine supports them.
- **Rendering rule:** text from the agent is set through `textContent` or
  attributes, never `innerHTML` or string-built HTML. A lint test
  (§12) fails the build on `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
  `document.write`, `eval` and `new Function`.
- **Vanilla JS, no framework.** A small in-repo component layer (list
  virtualisation, keyboard routing, forms) is written and reviewed like any
  other code.

### 8.3 Engine lockdown

Every setting each engine exposes is turned off:
- dev tools;
- default context menus;
- browser accelerator keys;
- status bar;
- zoom;
- password autosave and general autofill;
- downloads;
- new windows and pop-ups;
- external protocol launches;
- SmartScreen / reputation checks and spell-check dictionary downloads.

Request filtering:
- Every navigation away from the private origin is cancelled.
- Every request not to the private origin is refused.
- Links in item fields (`url` kind) open in the user's default browser
  through the host, after the user clicks.

Profile:
- The engine profile (user data folder) is private to the app.
- No persistent storage is used for item data: no `localStorage`,
  IndexedDB or cache of responses.
- The profile is cleared on start.

Network:
- The ruling-R16 guard (`nonet_test.go`) is extended to `internal/desktop`
  and `cmd/coffer-desktop`.
- The engine's own background traffic that no setting can turn off (for
  example the Evergreen runtime's updater, which runs as a system service) is
  listed as a residual in known-limitations.

### 8.4 What secrets the page sees

| Action | Reaches the page? |
|---|---|
| Copy a field, quick-access copy | **No**: agent → host → clipboard |
| Save a file field | **No**: agent → host → file |
| Reveal a field | Yes, for display; hidden after 30 s, on blur and on lock |
| TOTP code | Yes, until it expires |
| Typed passphrase, lock password, new field values | Yes, typed into the page; the input is cleared as soon as the host has it |

**Accepted residual** (to be recorded in known-limitations): JavaScript
strings cannot be wiped. A revealed value or a typed password may stay in
the engine's renderer memory until it is reused or the process ends. This
is limited by short display, by restarting the page process on lock
(§8.6), and by the fact that same-user malware is already able to read the
screen (team spec §13). Option B (§5) was the only way to remove it, and the
owner chose A.

### 8.5 Screen-capture exclusion

| OS | Mechanism | What it covers |
|---|---|---|
| Windows 10 2004+ / 11 | `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` on the main and quick-access windows | Screenshot tools, screen recording and sharing, Recall. It is not a guarantee against a camera or a kernel-level capture. |
| macOS | `NSWindow.sharingType = .none` | Older capture APIs. Developers report that ScreenCaptureKit on macOS 15+ ignores it. Treat as **best effort**; verify on each macOS release. |
| Linux | none known on X11 or Wayland | Not available |

- On by default.
- A user can turn it off for screen-sharing support sessions. Doing so is
  audited and turns itself back on when the app restarts. *(Designer's call:
  this needs a new audit event kind, written by the agent at the app's
  request.)*
- The known-limitations entry for team spec §13 is updated: the mitigation
  holds on Windows only.

### 8.6 Lock

- The app learns of a lock through the agent (§11.1) and on its own
  screen-lock or sleep notification.
- It then:
  - drops all item data in the page;
  - shows the unlock screen;
  - closes the page and restarts the engine's renderer process (recreate the
    WebView2 controller; reload the WKWebView / WebKitGTK web process), so
    revealed values in renderer memory go with it;
  - clears the clipboard if it still holds a value the app copied.
- The app never locks less than the agent. It may lock *its own window*
  sooner (optional "hide data after N minutes in the background").

## 9. Fluency targets

*(Designer's call; measured on the slowest supported Windows laptop.)*

| Measure | Target |
|---|---|
| Window shown after launch (agent running, vault unlocked) | ≤ 1 s |
| Quick access visible after the hotkey | ≤ 150 ms |
| Search results updated per keystroke, 5,000 items | ≤ 16 ms (one frame) |
| Scrolling the list | 60 fps; the list is virtualised |
| Every action reachable from the keyboard | yes, with shortcuts shown in menus and tooltips |
| Light and dark theme, following the OS | yes |
| Screen readers | ARIA roles on the list, detail and dialogs; tested with Narrator and VoiceOver |

The presence prompt is the agent's and the OS's. Its speed is outside the
app's control.

## 10. One-use unlock of locked items for SSH and git

**Problem** (known-limitations §36):
- A `locked` SSH private key or git password is refused over the SSH agent
  socket and the git credential helper, because neither can carry the lock
  password.
- The user's only choice is to lower the field to `secret`.

**Design** *(designer's call; needs agent work)*:

1. **Per-item opt-in.** A new item setting, `app-unlock`, set in the app
   with a presence prompt. Only items with it set take part. Others behave
   exactly as today.
2. **Offering the key.** While an app is attached (§11.1), the SSH agent
   lists the public key of opted-in locked `ssh-key` items. Listing releases
   nothing: the public key is a `plain` field. With no app attached they are
   not listed, as today.
3. **On a signature request** (or a git `get`) for such an item:
   - the agent holds the request for up to 60 s;
   - it sends the attached app an `unlock-request` event naming the item, the
     field and the requester chain (for example `git → ssh`), plus the
     destination host key for SSH.
4. **In the app.** The app comes to the front with a dialog naming exactly
   that. The user types the lock password, and the app sends
   `unlock-once {request-id}` with the password in `Secret`.
5. **The agent's checks:**
   - its presence prompt first;
   - then the lock password, as items v2 §5 requires;
   - then it makes **one** signature (or returns the credential to git
     **once**);
   - then it wipes the key.

   No grace window applies. A second request needs the whole flow again.
6. **Refusals.** Timeout, cancel, a wrong password or no app attached
   answer the SSH or git client with today's refusal (`item locked`).
7. **Audit.** Every step is audited. The action is `ssh-sign` or
   `git-credential`, with method `app-unlock-once`, the item and field, the
   requester chain and the decision. `lock-failed` is counted toward the
   item's backoff as today.
8. **Which app receives unlock requests.** Only a connection whose peer
   executable is the installed `coffer-desktop` receives `unlock-request`
   events. The agent checks two things:
   - **Location:** the executable is in the agent's own install folder,
     which only an administrator (root on Linux) can write (§13.1).
   - **Signature:** on Windows and macOS, a valid code signature from the
     same signer as the agent's own binary. On Linux, distribution packages
     are signed and the folder is root-owned.

   A development build (not installed, or unsigned) never receives
   `unlock-request` events, so one-use unlock is off there.

   Same-user malware cannot pass the check by copying or replacing the app.
   The check is still best effort: it stops impostor binaries, not a
   same-user process that injects code into the genuine running app or
   borrows its pipe handle (known-limitations §7; local-vault §5's honest
   limit on live compromise). Such malware could also draw a look-alike dialog of its own and ask for a lock
   password, as any program can. The agent's own OS prompt, which names the
   item and requester, stays the last word. To be recorded in
   known-limitations.

## 11. Agent and API changes

### 11.1 `ui-events` (new op)

- A long-poll op. It answers with the next events, or an empty list after
  25 s. The app keeps one call open at all times.
- An app connection that has a `ui-events` call open counts as **attached**.
- It does not count as activity (like `status`), so an open app never keeps
  the vault from idle-locking.
- Events:
  - `locked` / `unlocked`;
  - `items-changed` (with the item IDs, so the list refreshes);
  - `team-changed` (new requests in the inbox, new co-signatures pending,
    grants received or expiring);
  - `unlock-request` (§10).
- Events carry IDs and counts only, never secrets or reason texts. The app
  then fetches what it needs with the ordinary ops.
- Many app connections may attach (several windows are not expected, but
  allowed); `unlock-request` goes to all of them, and the first answer wins.
- A control connection serves one request at a time, so the app uses one
  connection for `ui-events` and at least one other for its requests
  (within the agent's `MaxConns`, default 32).

### 11.2 Other changes

| Change | Why |
|---|---|
| `unlock-once` op; `app-unlock` item setting; SSH listing and git path changes | §10 |
| Vault body format bump for `app-unlock` (the item body is decoded strictly, so a new setting is a format change; migration as in items v2 §10; older builds refuse the vault, known-limitations §38) | §10 |
| `team-my-requests` op: requests sent from this device (recorded by the agent in its team state) until granted or expired | §7.3 |
| Tier and grant ceiling: `RequestInfo` gains the tier, and a new op returns each tier's effective ceiling (logic moved from the CLI into the agent) | §7.3 |
| Audit event for "capture exclusion turned off/on" requested by the app | §8.5 |
| `status` gains the time of the last successful backup, if the agent knows it | §7.4 |
| Clipboard code moved from `internal/cli` to a shared package | §7.2 |
| `team-*` ops return structured `Data` for every screen in §7.3 (most already do) | §7.3 |

No change to the wire format's framing, the vault header, or any key. The
vault body format changes once, for `app-unlock`.

## 12. Testing

- **Bridge (Go):** every action against a fake agent. Unknown actions,
  bad arguments, oversized messages, messages from another origin or a
  sub-frame are refused. Secrets reach the agent only in `Secret`, and are
  wiped in the host after sending.
- **Content lint (Go test over the embedded files):**
  - the forbidden-API list of §8.2;
  - no external URL anywhere in the bundle;
  - the CSP header is present on every response.
- **Injection tests:** items and team data whose names and fields contain
  HTML, script, `javascript:` URLs and Unicode direction overrides are
  rendered as text.
- **Engine lockdown tests** on Windows (a real WebView2 window in CI): a
  navigation away, a `fetch` to the network, a pop-up, dev tools, the
  context menu and drag-and-drop of a file are all blocked.
- **Page logic:** tested in the real engine. A Go test harness loads the
  bundle with a test flag and a fake bridge, and collects results over the
  bridge. There is no Node.js or npm, not even for development. *(Designer's
  call; the exact harness is the builder's.)*
- **Agent changes** (§10, §11) follow the existing TDD and e2e patterns,
  with negative tests:
  - a locked key with no app attached;
  - a timeout;
  - a wrong password;
  - an unlock request answered by a connection that is not the app;
  - a second signature with no new unlock.
- **Fluency targets (§9):** measured on a 5,000-item fixture vault on the
  reference laptop before each release.
- **Manual, per release, per OS:** capture exclusion with the built-in
  screenshot tools; Narrator / VoiceOver; quick-access hotkey; real presence
  prompts coming to the front.

## 13. Packaging and delivery

### 13.1 Signed installers

*(Owner's decision: a signed installer. Format choices below are the
designer's call.)*

- One installer per OS carries the agent, the CLI and the app, so the
  agent and the app share one install folder and one signer.
- **Windows:**
  - A per-machine install under `Program Files`, which only administrators
    can write.
  - Every executable, the loader DLL (already Microsoft-signed) and the
    installer itself carry an Authenticode signature with a timestamp.
  - The installer is built with Microsoft's own tooling or our own Go code,
    never a third-party installer framework. The builder picks the format
    (MSI or MSIX) after checking that MSIX's file-system virtualisation does
    not redirect the vault's data folder.
- **macOS:** the existing plan: a signed, notarized `.app` bundle
  (local-vault §11.3), now holding the app too. Distributed as a signed disk
  image or package.
- **Linux:** signed `.deb` and `.rpm` packages installing into root-owned
  folders. The zip/tar archives stay for the CLI and agent only; the app is
  not supported from an archive.
- **Release pipeline:** a signing step in the protected release
  environment, alongside the existing Sigstore provenance.
- **Action for the organisation:** obtain a Windows code-signing
  certificate whose key is held in hardware or a cloud signing service, as
  the CA rules now require. The Apple Developer ID is already planned. No
  Windows release of the app ships unsigned.

### 13.2 Delivery order

1. **Spike (throwaway, Windows):**
   - WebView2 from Go with no cgo: COM host, request interception, settings
     lockdown, the bridge, controller recreate;
   - whether the loader DLL can be avoided;
   - `WDA_EXCLUDEFROMCAPTURE` with WebView2's child windows;
   - Hello prompt focus from the app.

   Each result is recorded as a ruling.
2. Windows host: window, tray, single instance, bridge, clipboard, file
   dialogs, lock handling, capture exclusion.
3. Page foundation: component layer, keyboard routing, themes, list
   virtualisation, lint and injection tests.
4. Locked state, personal vault screens, quick access.
5. `ui-events`; audit and status screens.
6. One-use unlock (agent and app).
7. Team screens, as the team ops land (tracking the team-sharing parts).
8. Windows signed installer and release-pipeline signing (§13.1).
9. macOS host (inside the signed `.app` bundle, the same Developer ID).
10. Linux host (WebKitGTK) and signed packages.
11. Docs: setup pages, known-limitations entries, runtime-components table,
    auditor notes (§15).

## 14. Changes to earlier rulings

| Earlier rule | Where | Change |
|---|---|---|
| "A GUI beyond the OS prompts" is a non-goal | local-vault §2 | Now in scope (this project). |
| OS-supplied helpers are "executed, never linked" | local-vault §11.2 | The desktop app (only) loads an OS browser engine into its own process: WebView2 (Windows), WebKit.framework (macOS) and WebKitGTK (Linux). The agent and CLI are unchanged. |
| No cgo in new packages | project rule | Allowed for the macOS and Linux desktop hosts only, as calls into OS frameworks and system libraries, never into third-party code. Windows stays cgo-free. |
| Dependencies: Go stdlib + `x/{crypto,sys,term}` | all specs | Unchanged for Go modules. Added: Microsoft's `WebView2Loader.dll` (official Microsoft redistributable, signature-checked), unless the spike removes it. Libraries from Google / the Go team or the platform's official maintainer may be added with a written justification; third-party libraries never. |
| Locked items unusable by SSH and git | known-limitations §36 | Usable once per approval through the app, for opted-in items (§10). |
| Releases are archives with Sigstore provenance | release workflow | Adds signed installers per OS and an Authenticode signing step (§13.1). Archives remain for the CLI and agent. |
| Screen-capture exclusion "in project 3" | team spec §13 | Holds on Windows; best effort on macOS; unavailable on Linux (§8.5). |
| Project 3 is "the Windows desktop app"; items v2 and known-limitations §36 call it "project 2" | team spec header, items v2 §3, known-limitations §36 | One cross-platform app, Windows first. The earlier references are to be corrected to "project 3, the desktop app". |

## 15. For auditors

- **Release integrity:** signed installers, an admin-only install folder,
  and the app's signature checked by the agent before it may receive unlock
  requests (§10.8, §13.1).
- **SBOM:** Go modules unchanged. One added binary, `WebView2Loader.dll`
  (Microsoft, signed), unless the spike removes it.
- **Runtime OS components** (add to `docs/security/runtime-os-components.md`):
  - WebView2 Runtime (Windows; Evergreen, updated by Microsoft);
  - WebKit.framework (macOS);
  - WebKitGTK 6.0 (Linux; patched by the distribution);
  - the XDG desktop portal (Linux, quick-access hotkey).
- **Known-limitations entries to add:**
  - engine memory (§8.4);
  - engine background traffic (§8.3);
  - capture exclusion per OS (§8.5);
  - one-use unlock app identity (§10.8);
  - WebKitGTK patching depends on the distribution.
- **What does not change:**
  - every access decision, key and prompt is still the agent's;
  - the app is one more requester, named in prompts and audit entries.

## 16. Left to the builder

- COM, Objective-C and GTK binding details; window chrome per OS.
- The bridge action names and message shapes.
- The component layer's internal design, CSS structure and icon set
  (drawn in-house or from the OS).
- Exact wording, kept consistent with the CLI's.
- Tray / menu-bar behaviour details per OS.
- The page-test harness (§12).
