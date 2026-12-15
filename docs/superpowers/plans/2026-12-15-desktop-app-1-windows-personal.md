# Desktop app, part 1: Windows app for the personal vault — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A usable Windows desktop app, `coffer-desktop`, covering the
personal vault:
- unlock and lock;
- list, search and detail;
- copy, reveal, TOTP;
- add and edit, item locks, file fields;
- history, audit and status;
- quick access;
- screen-capture exclusion.

**Architecture:**
- A separate Go binary hosts Edge WebView2 through hand-written COM over
  `x/sys/windows`, with no cgo.
- One embedded vanilla HTML/CSS/JS page talks to a Go bridge. The bridge
  maps a fixed table of actions onto `agent.Client` calls over the existing
  control pipe.
- The agent gains one long-poll op (`ui-events`) and one audit op
  (`ui-capture`).

**Tech Stack:**
- Go 1.25, `golang.org/x/sys/windows`;
- WebView2 (Evergreen runtime);
- plain ES modules and CSS, with no npm, framework or Node.js.

**Spec:** `docs/superpowers/specs/2026-12-15-desktop-app-design.md`
(approved 2026-12-15). Read it first: section numbers below (§n) refer to
it.

**Later plans, not this one:**
- part 2: one-use unlock (§10) and the agent's `app-unlock` format bump;
- part 3: team screens (§7.3), after the team-sharing session delivers
  `team-my-requests`, tier and ceiling;
- part 4: signed installers (§13.1);
- parts 5–6: the macOS and Linux hosts.

## Global Constraints

- Go modules: stdlib plus vendored `golang.org/x/{crypto,sys,term}` only;
  no new module. No cgo anywhere in this plan.
- No third-party code of any kind, Go or JS. No npm, no Node.js, not even
  for development or tests.
- The only binary that may be added is Microsoft's `WebView2Loader.dll`, and
  only if Task 1's ruling W1 says the loader cannot be done in Go.
- No network code. `nonet_test.go` must keep passing, and `internal/desktop/...`
  and `cmd/coffer-desktop` import no `net` package at all.
- The app holds no key and decides no access. Every op goes through
  `agent.Client`.
- Secrets are `[]byte` in Go, wiped with `secmem.Wipe` after use, and
  never in `Args`, logs or error text (as `internal/agent/protocol.go`
  requires).
- Page origin: `https://app.coffer.invalid/`. CSP, exactly:
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`
- Forbidden in page JS: `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
  `document.write`, `eval`, `new Function`, `setTimeout`/`setInterval`
  with a string argument.
- Clipboard: clear after 30 s, and stay out of clipboard history and cloud
  clipboard (the CLI's existing behaviour).
- Reveal: hide after 30 s, on window blur, and on lock.
- TOTP: a `secret` or `locked` seed never re-prompts by itself; a `plain`
  seed may refresh.
- Capture exclusion: `WDA_EXCLUDEFROMCAPTURE` on by default. Turning it off
  is audited, and it is on again at the next app start.
- Quick access: default hotkey Ctrl+Shift+Space.
- Fluency targets (§9):
  - window ≤ 1 s;
  - quick access ≤ 150 ms;
  - search ≤ 16 ms per keystroke at 5,000 items;
  - a 60 fps virtualised list.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **Item names and plain values holding HTML or script**, `javascript:`
   URLs, or bidi override characters. They must render as inert text, and a
   `url` field must open only `http`/`https` links, in the default browser,
   after a click. Test: Task 7, `TestUIInjection` (in-engine).
2. **The agent locking while a reveal is shown or a dialog holds a typed
   password.** The page must drop everything and the renderer must be
   recreated. Test: Task 9, `TestLockWhileRevealed`.
3. **The agent not running, or unable to prompt** (`presence unavailable`,
   `locked out`, `device unavailable`). The user must get the agent's
   guidance text, never a blank screen or a spinner that never ends. Test:
   Task 9, `TestLockScreenAgentStates`.
4. **A second app launch, or the hotkey already taken by another program.**
   The second launch must focus the first window; a taken hotkey must say so
   in Status and leave the tray entry working. Test: Task 6,
   `TestSingleInstance` and `TestHotkeyTaken`.
5. **A huge or malformed bridge message**, or one from a sub-frame or
   another origin. It must be refused without crashing the host, and must
   never reach the agent. Test: Task 4, `TestBridgeRefuses`.

---

## File structure

```
cmd/coffer-desktop/
  main.go                 flags, logging to %LOCALAPPDATA%\coffer\desktop.log, run
  main_windows.go         winhost.Run
  main_other.go           prints "coffer-desktop: Windows only for now"; exit 2
internal/clipboard/       moved from internal/cli (Task 2)
  clipboard.go            Clipboard interface, System()
  clipboard_windows.go    Win32 implementation (moved)
  clipboard_other.go      helper-tool implementation (moved)
internal/desktop/bridge/  platform-independent
  bridge.go               Bridge, Message, Reply, Handle, Event push
  actions.go              the action table
  errors.go               agent error → Code mapping
  secret.go               base64 secret args → []byte, wiping
internal/desktop/ui/      the page, embedded
  embed.go                FS, CSP, Origin
  index.html  app.css
  js/{app,bridge,dom,keys,list,search,format}.js
  js/screens/{lock,vault,detail,edit,lockdlg,history,audit,status,quick}.js
  test/{harness.js,test.html,*_test.js}
  lint_test.go
internal/desktop/webview2/  Windows only
  com.go         IUnknown/vtable call helpers, HRESULT errors
  loader.go      per ruling W1
  env.go         Environment, Controller creation (async handlers)
  settings.go    lockdown
  resources.go   origin → embedded FS, CSP header, refuse the rest
  navigation.go  cancel navigations, new windows, downloads
  messages.go    WebMessageReceived → bridge; PostWebMessageAsJson
  webview2_test.go  (build tag webview2)
internal/desktop/winhost/  Windows only
  app.go  window.go  tray.go  single.go  capture.go
  hotkey.go  session.go  dialogs.go  quick.go  urlopen.go
internal/agent/
  uievents.go  uievents_test.go     (new)
  protocol.go  client.go  ops.go    (modified)
docs/superpowers/research/2026-12-15-webview2-spike.md   (Task 1)
```

---

### Task 1: Spike: WebView2 from Go with no cgo (throwaway)

This is a spike: no tests and no review gate. Its only deliverable is the
ruling document. Write the code under `spike/webview2/` on a throwaway
branch `spike/webview2`, and do not merge it.

**Files:**
- Create: `docs/superpowers/research/2026-12-15-webview2-spike.md`

- [ ] **Step 1: Host a WebView2 in a Win32 window from Go.**
  - Use `CreateCoreWebView2EnvironmentWithOptions` and
    `CreateCoreWebView2Controller` via COM vtables over `x/sys/windows`,
    following the pattern of `internal/hw/winhw`.
  - Load a page from an embedded string served through
    `AddWebResourceRequestedFilter("https://app.coffer.invalid/*")` and
    `WebResourceRequested`.
- [ ] **Step 2: Answer each question below with evidence** (a screenshot, a
  log or a Learn link), and record a ruling for each:
  - **W1 Loader.** Can the environment be created without
    `WebView2Loader.dll` by documented means? If not: ship Microsoft's DLL,
    load it by full path, and verify its Authenticode signer is Microsoft
    Corporation.
  - **W2 Lockdown.** Which `ICoreWebView2Settings*` lockdown properties of
    §8.3 exist in the current runtime on Windows 11 24H2? Test each one.
  - **W3 Capture.** Does `SetWindowDisplayAffinity(hwnd,
    WDA_EXCLUDEFROMCAPTURE)` on the top-level window also hide the WebView2
    child content from Snipping Tool, Xbox Game Bar recording and Teams
    screen share?
  - **W4 Renderer.** Does `ICoreWebView2Controller::Close` followed by a new
    controller end the old renderer process? Check the process list, and
    `ProcessFailed` / `BrowserProcessExited`.
  - **W5 Focus.** With the app in front, does a Windows Hello prompt raised
    by the agent come to the foreground after the existing
    `AllowSetForegroundWindow` grant?
  - **W6 Background traffic.** With every §8.3 setting off and all requests
    filtered, what network traffic does the runtime still make? Record a
    Resource Monitor / `netstat -b` capture.
  - **W7 CI runtime.** Is the WebView2 runtime present on the
    `windows-2025` GitHub runner?
- [ ] **Step 3: Write the ruling document** and commit it on this plan's
  branch (only the document, never the spike code).

```bash
git add docs/superpowers/research/2026-12-15-webview2-spike.md
git commit -m "docs(research): WebView2 spike rulings W1–W7"
```

Every later task names the ruling it depends on. If a ruling contradicts
this plan, stop and bring it back to the owner before Task 3.

---

### Task 2: Move the clipboard into a shared package

**Files:**
- Create: `internal/clipboard/clipboard.go`
- Move: `internal/cli/clipboard_windows.go` → `internal/clipboard/clipboard_windows.go`;
  `internal/cli/clipboard_other.go` → `internal/clipboard/clipboard_other.go`;
  `internal/cli/clipboard_windows_test.go` → `internal/clipboard/clipboard_windows_test.go`
- Modify: `internal/cli/secrets.go` (the `Clipboard` interface becomes an
  alias of `clipboard.Clipboard`; `systemClipboard{}` becomes
  `clipboard.System()`)

**Interfaces:**
- Produces:

```go
package clipboard
type Clipboard interface {
    Write(secret []byte) (token any, err error) // as today; secret is wiped by the caller
    Holds(token any) bool
    Clear() error
    Available() error
}
func System() Clipboard
// CopyFor writes secret (then wipes it), and after d clears the clipboard
// if it still Holds the token. stop() clears at once (also when it is
// called before d). It never blocks.
func CopyFor(c Clipboard, secret []byte, d time.Duration) (stop func(), err error)
```

- [ ] **Step 1: Write `TestCopyForClearsAfter` and `TestCopyForKeepsOtherContent`**
  using a fake `Clipboard`:
  - after `d` (use 50 ms), the clipboard is cleared when `Holds` is true;
  - it is not cleared when `Holds` is false;
  - `stop()` clears at once;
  - the secret slice is all zero after `CopyFor` returns.
- [ ] **Step 2: Run the tests and confirm they fail to compile.**
  Run: `go test ./internal/clipboard/`
- [ ] **Step 3: Move the files, change the package name, and add `System`
  and `CopyFor`.** Change `internal/cli` to use them. Behaviour must not
  change; the CLI's existing copy tests are the check.
- [ ] **Step 4: Run the tests.**
  Run: `go test ./internal/clipboard/ ./internal/cli/` and
  `GOOS=linux go vet ./internal/clipboard/`
  Expected: PASS
- [ ] **Step 5: Commit**
  `refactor(clipboard): shared package for the CLI and the desktop app`

---

### Task 3: The WebView2 host library

Depends on rulings W1, W2, W4 and W7.

**Files:**
- Create: `internal/desktop/webview2/{com,loader,env,settings,resources,navigation,messages}.go`,
  `internal/desktop/webview2/webview2_test.go`
- Create: `internal/desktop/ui/embed.go` (only `FS`, `CSP` and `Origin` for
  now, plus a stub `index.html`)

**Interfaces:**
- Produces:

```go
package ui
//go:embed index.html app.css js
var FS embed.FS
const Origin = "https://app.coffer.invalid/"
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

package webview2 // windows only
type Options struct {
    UserDataDir string             // %LOCALAPPDATA%\coffer\webview2, wiped at start
    Content     fs.FS              // served at ui.Origin
    StartPath   string             // "index.html" or "index.html#quick"
    OnMessage   func(msg []byte)   // UTF-8 JSON; the caller wipes msg after use
    OnProcessFailed func(kind string)
}
type View struct{ /* unexported */ }
func New(parent windows.HWND, o Options) (*View, error)          // blocks until ready (pumps messages)
func (v *View) Post(json []byte) error                           // PostWebMessageAsJson
func (v *View) Resize(r windows.Rect)
func (v *View) Recreate() error                                  // Close the controller, then a fresh one (ruling W4)
func (v *View) Close()
func RuntimeVersion() (string, error)                            // error if the runtime is missing
```

- [ ] **Step 1: Write the in-engine tests (build tag `webview2`):**
  - `TestServesEmbeddedWithCSP`:
    - the test page contains an inline `<script>` that would post
      `"inline-ran"`, and a `securitypolicyviolation` listener (in an
      external `js/` file) that posts the violated directive;
    - `OnMessage` receives `script-src`, and never `"inline-ran"`;
    - the resource handler's response for `index.html` has the header
      `Content-Security-Policy` equal to `ui.CSP` (assert in Go on the
      response the handler built).
  - `TestRefusesOtherOrigins`: the page runs `fetch("https://example.com/")`
    and `location = "https://example.com/"`. The fetch rejects, the
    navigation is cancelled, and the page is still at `ui.Origin`.
  - `TestNoNewWindow`: `window.open(...)` returns null and no window appears.
  - `TestSettingsLocked`: every ruling-W2 property reads back as off.
  - `TestRecreateEndsRenderer`: the renderer PID before `Recreate` is gone
    after it (ruling W4).
  - `TestMessageRoundTrip`: the page posts `{"a":1}`, `OnMessage` receives
    the exact bytes, and `Post` reaches the page's `message` listener.
- [ ] **Step 2: Run them and confirm they fail.**
  Run: `go test -tags webview2 ./internal/desktop/webview2/`
- [ ] **Step 3: Implement the files** (mapping to the file layout above).
  - `com.go`: vtable call helpers, `HRESULT` → `error`, and Go
    implementations of the completed-handler and event-handler COM
    interfaces (`IUnknown` with refcount, kept alive in a map until
    released).
  - Messages: received with `TryGetWebMessageAsString`. Convert UTF-16 to
    UTF-8 into a fresh buffer, then zero the UTF-16 buffer before
    `CoTaskMemFree`.
  - `WebResourceRequested`: serve `Content` for `ui.Origin` with the CSP and
    `X-Content-Type-Options: nosniff` headers, and answer 403 for anything
    else.
  - Navigation: cancel in `NavigationStarting` when the URI is not under
    `ui.Origin`; refuse in `NewWindowRequested`; cancel in
    `DownloadStarting`; refuse in `PermissionRequested`.
  - `UserDataDir`: delete it and recreate it before the environment is
    created.
- [ ] **Step 4: Run the tests on the Windows CI job.** Add
  `go test -tags webview2 ./internal/desktop/...` to the `windows` job in
  `.github/workflows/ci.yml`. If ruling W7 says the runtime is missing,
  install the Evergreen standalone runtime there first. The job fails, not
  skips, when `RuntimeVersion` errors.
  Expected: PASS
- [ ] **Step 5: Commit** `feat(desktop): WebView2 host over COM, locked down`

---

### Task 4: The bridge

Platform-independent. Tested with fakes only.

**Files:**
- Create: `internal/desktop/bridge/{bridge,actions,errors,secret}.go`,
  `internal/desktop/bridge/bridge_test.go`

**Interfaces:**
- Consumes: `agent.Client` methods (see `internal/agent/client.go`) through
  the `Agent` interface below; `agent.UIEvents` (Task 8).
- Produces:

```go
package bridge
type Agent interface {
    Status() (agent.Status, error)
    Unlock(pass []byte) (agent.UnlockInfo, error)
    Lock() error
    List(f agent.ListFilter) ([]agent.ItemMeta, error)
    Show(nameOrID string) (agent.ItemMeta, error)
    Types() ([]agent.TypeMeta, error)
    RevealField(nameOrID, field string, lockPass []byte) ([]byte, agent.FieldInfo, error)
    CopyField(nameOrID, field string, lockPass []byte) ([]byte, agent.FieldInfo, error)
    TOTP(nameOrID, field string, lockPass []byte) ([]byte, agent.TOTPInfo, error)
    Put(p agent.PutArgs, values map[string][]byte, lockPass, newLockPass []byte) (agent.ItemMeta, error)
    ItemLockSet(nameOrID string, fields []string, newPass []byte) error
    ItemLockChange(nameOrID string, oldPass, newPass []byte) error
    ItemLockRemove(nameOrID string, pass []byte) error
    Delete(nameOrID string) error
    Backup(out string) error
    AuditVerify() (audit.Report, error)
    AuditShow(n int) ([]audit.Event, error)
    ItemHistory(nameOrID string, since time.Time, limit int) (audit.History, error)
    UICapture(excluded bool) error
}
type Host interface {
    Copy(secret []byte) error                        // clipboard.CopyFor(…, 30*time.Second); wipes secret
    SaveFile(suggested string, data []byte) (saved bool, err error) // native dialog; wipes data
    OpenFile() (token, name string, size int, ok bool, err error)   // bytes stay host-side under token
    TakeFile(token string) ([]byte, bool)            // once; for put
    ChooseBackupPath() (path string, ok bool, err error)
    OpenURL(u string) error                          // http/https only
    SetCaptureExcluded(on bool) error
    Notes() []string                                 // host state for Status: capture exclusion, hotkey
}
type Message struct {
    ID     uint32          `json:"id"`
    Action string          `json:"action"`
    Args   json.RawMessage `json:"args"`
}
type Reply struct {
    ID   uint32 `json:"id"`
    OK   bool   `json:"ok"`
    Code string `json:"code,omitempty"` // see errors.go
    Err  string `json:"err,omitempty"`  // the agent's text, never secret
    Data any    `json:"data,omitempty"`
}
const MaxMessage = 256 << 10
func New(a Agent, h Host) *Bridge
// Handle decodes one message from the page and returns the reply JSON. It
// wipes msg. fromTop is false for a sub-frame; origin is the sender's.
func (b *Bridge) Handle(msg []byte, origin string, fromTop bool) []byte
```

**The action table (`actions.go`; exactly these):**

| Action | Args | Calls | Data to the page |
|---|---|---|---|
| `status` | — | `Status`, `Host.Notes` | `{agent: agent.Status, host: []string}` |
| `unlock` | `pass` (secret) | `Unlock` | `agent.UnlockInfo` |
| `lock` | — | `Lock` | — |
| `list` | `type`, `tag` | `List` (no `text`: the page searches) | `[]agent.ItemMeta` |
| `show` | `item` | `Show` | `agent.ItemMeta` |
| `types` | — | `Types` | `[]agent.TypeMeta` |
| `reveal` | `item`, `field`, `lock` (secret, optional) | `RevealField` | `{value: string, field: FieldMeta}`. Refused for `file` fields (use `save-file`). |
| `copy` | as `reveal` | `CopyField` → `Host.Copy` | `{clearsIn: 30}` (never the value) |
| `totp` | `item`, `field`, `lock`? | `TOTP` | `{code, secondsLeft, period, digits}` |
| `save-file` | `item`, `field`, `lock`? | `RevealField` → `Host.SaveFile` | `{saved: bool}` (never the bytes) |
| `attach-file` | — | `Host.OpenFile` | `{token, name, size}` |
| `put` | `PutArgs` fields; `values` (secret map); `files` (field → token); `lock`?, `newLock`? | `Put` | `agent.ItemMeta` |
| `lock-set` / `lock-change` / `lock-remove` | `item`, `fields`; secrets `lock`, `newLock` | `ItemLock*` | — |
| `delete` | `item` | `Delete` | — |
| `history` | `item`, `since`?, `limit`? | `ItemHistory` | `audit.History` |
| `audit-verify` | — | `AuditVerify` | `audit.Report` |
| `audit-show` | `last` (1–1000) | `AuditShow` | `[]audit.Event` |
| `backup` | — | `Host.ChooseBackupPath` → `Backup` | `{path}` |
| `open-url` | `url` | `Host.OpenURL` | — |
| `capture` | `excluded` bool | `UICapture` then `Host.SetCaptureExcluded` | — |

- Secret args travel as base64 strings: `pass`, `lock`, `newLock`, and
  `values.*`.
- `secret.go` decodes them into fresh `[]byte`, wipes the decoded
  `Message` buffer, and wipes every secret after the call. `defer` is fine.

**Codes (`errors.go`; matched with `errors.Is` against the agent's errors):**

| Agent error | Code |
|---|---|
| `ErrLocked` | `locked` |
| `ErrDenied` | `denied` |
| `ErrPresenceUnavailable` | `presence-unavailable` |
| `ErrLockedOut` | `locked-out` |
| `ErrDeviceUnavailable` | `device-unavailable` |
| `ErrLockPasswordRequired` | `lock-password-required` |
| `ErrWrongLockPassword` | `wrong-lock-password` |
| `ErrItemLocked` | `item-locked` |
| `ErrNotFound` | `not-found` |
| `ErrConflict` | `conflict` |
| `ErrBusy` / `ErrLogStalled` | `busy` |
| `ErrAuditTampered` | `audit-tampered` |
| `ErrBadRequest` | `bad-request` |
| `ErrWrongPassphrase` | `wrong-passphrase` |
| anything else | `error` |

- [ ] **Step 1: Write the tests:**
  - `TestBridgeRefuses`, table-driven. Each case must return `bad-request`
    and make no `Agent` call:
    - an unknown action;
    - a message over `MaxMessage`;
    - invalid JSON;
    - `fromTop=false`;
    - an origin other than `ui.Origin`;
    - a missing required arg;
    - wrong arg types;
    - `audit-show` `last` of 0 or 1001;
    - `open-url` with `javascript:alert(1)`.
  - `TestCopyNeverReturnsValue`: the reply JSON for `copy` does not contain
    the value. The value reached `Host.Copy`, and the fake agent's returned
    slice is zero afterwards.
  - `TestSaveFileNeverReturnsBytes`: the same for `save-file`.
  - `TestRevealRefusesFileField`: `reveal` of a `file` field returns
    `bad-request`.
  - `TestSecretsWiped`: after `unlock`, `put` (values, lock, newLock) and
    `lock-change`, every `[]byte` the fake agent received is zero once
    `Handle` returns, and the input `msg` is zero.
  - `TestErrorCodes`: every row of the codes table.
  - `TestPutWithAttachedFile`: the token from `attach-file` becomes
    `values[field]` in `Put`. A second use of the token is `bad-request`.
- [ ] **Step 2: Run them and confirm they fail.**
  Run: `go test ./internal/desktop/bridge/`
- [ ] **Step 3: Implement** `bridge.go`, `actions.go`, `errors.go` and
  `secret.go`, following the tables above.
- [ ] **Step 4: Run the tests.**
  Run: `go test -race ./internal/desktop/bridge/` (on Linux CI) and
  `go test ./internal/desktop/bridge/` (on Windows)
  Expected: PASS
- [ ] **Step 5: Commit** `feat(desktop): bridge with a fixed action table`

---

### Task 5: Content lint and the network guard

**Files:**
- Create: `internal/desktop/ui/lint_test.go`
- Modify: `nonet_test.go`

- [ ] **Step 1: Write `TestUILint`.** It walks `ui.FS` plus the test files
  and fails on:
  - any forbidden API from Global Constraints (regex on `.js` and `.html`);
  - any `<script>` without `src`, or with a `src` not under `js/`;
  - any `style=` attribute or `<style>` element;
  - any string `http://` or `https://` other than `ui.Origin`;
  - any `@import` or `url(` pointing outside the bundle.
- [ ] **Step 2: Add `TestDesktopNoNet` to `nonet_test.go`.** No package under
  `internal/desktop/...` or `cmd/coffer-desktop` may import `net`,
  `net/...` or `crypto/tls`, directly or transitively, except
  `coffer/internal/ipc` (the pipe) and what `agent.Client` already pulls in.
  Reuse the existing graph walk.
- [ ] **Step 3: Run both tests and confirm they pass on the current tree.**
  Then add a temporary `innerHTML` to a JS file and an `import "net"` to a
  bridge file, and confirm each test fails. Remove both again.
  Run: `go test ./internal/desktop/ui/ . -run 'TestUILint|TestDesktopNoNet'`
- [ ] **Step 4: Commit** `test(desktop): content lint and network guard`

---

### Task 6: The Windows host and `cmd/coffer-desktop`

Depends on rulings W3 and W5.

**Files:**
- Create: `internal/desktop/winhost/{app,window,tray,single,capture,hotkey,session,dialogs,quick,urlopen}.go`,
  `internal/desktop/winhost/winhost_test.go` (tag `webview2`)
- Create: `cmd/coffer-desktop/{main.go,main_windows.go,main_other.go}`

**Interfaces:**
- Consumes: `webview2.New/View`, `bridge.New/Handle`,
  `bridge.Host` (implemented here), `agent.EnsureRunning`,
  `clipboard.CopyFor`, `agent.Client.UIEvents` (Task 8, wired in Task 9).
- Produces:

```go
package winhost
type Config struct{ Hotkey string /* "ctrl+shift+space" */; StartHidden bool }
type App struct{ /* unexported */ }
func Start(cfg Config) (*App, error) // ErrAlreadyRunning after focusing the first instance
func (a *App) Wait() error           // returns when the user quits
func (a *App) Notes() []string       // implements bridge.Host.Notes
func Run(cfg Config) error           // Start, then Wait; ErrAlreadyRunning → exit 0
var ErrAlreadyRunning = errors.New("coffer-desktop is already running")
```

Behaviour, all from §6 and §7.5:
- **Single instance:** named mutex `Local\coffer-desktop-<user SID>`. A
  second launch finds the window by class name `CofferDesktop`, sends it a
  registered "show" message, and exits 0.
- **Agent connection:** two `agent.Client` connections from
  `agent.EnsureRunning(presence)`, one for requests and one reserved for
  `ui-events`. Before each request, call `AllowSetForegroundWindow` for the
  agent (the existing `grantForeground`; export it from `internal/agent` as
  `GrantForeground(c *Client)`).
- **Capture exclusion:** `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`
  on the main and quick windows at creation. If it fails, show it in Status;
  never fail silently.
- **Tray:** `Shell_NotifyIconW` with Open, Quick access, Lock now and Quit.
  Closing the window hides it.
- **Hotkey:** `RegisterHotKey`. If it fails, show "the shortcut is used by
  another program" in Status; the tray entry keeps working.
- **Session:** `WTSRegisterSessionNotification`. On `WTS_SESSION_LOCK`, the
  host drops the page's data (Task 9's `locked` handling). The agent locks
  itself through its own watcher.
- **Dialogs:** `IFileSaveDialog` / `IFileOpenDialog` over COM.
  `ChooseBackupPath` suggests `coffer-backup-<date>.cbk`.
- **`OpenURL`:** only `http` and `https` (via `net/url`-free parsing:
  `strings.HasPrefix` on a lower-cased scheme, then `ShellExecuteW
  "open"`).
- **`main.go`:** flags `--hidden` (start in the tray) and `--hotkey`. Log to
  `%LOCALAPPDATA%\coffer\desktop.log`, never secret values.

- [ ] **Step 1: Write the tests:**
  - `TestSingleInstance`: `Start` once, then `Start` again. The second
    returns `ErrAlreadyRunning`, and the first window receives the show
    message.
  - `TestHotkeyTaken`: pre-register the hotkey from the test. `Start`
    succeeds, and `Notes()` contains "the shortcut is used by another
    program".
  - `TestCaptureAffinity`: `GetWindowDisplayAffinity` on both windows
    returns `0x11`.
  - `TestOpenURLSchemes`: `http` and `https` are accepted; `javascript:`,
    `file:`, `ms-settings:` and an empty string are refused (unit test, no
    tag).
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement** the files above and the `cmd` files.
- [ ] **Step 4: Run** `go test -tags webview2 ./internal/desktop/winhost/`
  and `go build ./cmd/coffer-desktop` on Windows;
  `GOOS=linux go build ./cmd/coffer-desktop`.
  Expected: PASS; both builds succeed.
- [ ] **Step 5: Commit** `feat(desktop): Windows host, tray, hotkey, capture exclusion`

---

### Task 7: Page foundation

**Files:**
- Create: `internal/desktop/ui/index.html`, `app.css`,
  `js/{app,bridge,dom,keys,list,search,format}.js`,
  `internal/desktop/ui/test/{harness.js,test.html,dom_test.js,search_test.js,list_test.js,keys_test.js,inject_test.js}`
- Create: `internal/desktop/webview2/uitest_test.go` (tag `webview2`):
  loads `test/test.html` with a fake bridge, and collects results posted as
  `{test, ok, msg}`

**Interfaces (ES modules, exported names exactly):**

```js
// dom.js: the only module that creates nodes
export function el(tag, attrs = {}, ...children)  // children: Node | string (as text) | null; attrs: no "on*", no "style", no "srcdoc"; "href" only via link()
export function clear(node)
export function link(text, url)                   // a button that calls bridge "open-url"; never an <a href>
// bridge.js
export function call(action, args = {})           // Promise<Data>; rejects with {code, err}
export function onEvent(kind, fn)                 // events posted by the host: {event: kind, ...}
export function secret(str)                       // base64 of UTF-8, for secret args
// search.js
export function matches(item, query)              // case-insensitive substring of name, a tag, or a plain non-file value
export function filter(items, query)              // stable order
// list.js
export class VirtualList { constructor(container, rowHeight, render); setItems(items); select(i); }
// keys.js
export function bind(combo, fn, scope = "global"); export function setScope(scope)
```

- [ ] **Step 1: Write the in-engine tests:**
  - `dom_test.js`: `el("div", {}, "<b>x</b>")` has `textContent` `<b>x</b>`
    and no child elements; `el("a", {onclick: ...})` throws; so do
    `{style: ...}` and `{href: ...}`.
  - `search_test.js`: `matches` follows the agent's `ListFilter.Text` rule:
    it matches names, tags and plain values, case-insensitively, and never
    secret or locked descriptors.
  - `list_test.js`: 5,000 rows create at most `ceil(viewport/rowHeight)+10`
    DOM rows.
  - `keys_test.js`: scoped bindings fire only in their scope.
  - `inject_test.js` (**`TestUIInjection`**): render an item list and a
    detail whose name, tags and values are
    `<img src=x onerror=…>`, `<script>…</script>`,
    `javascript:alert(1)` (in a `url` field) and
    `‮gnp.exe`. The test asserts:
    - no `img` or `script` element exists;
    - no `onerror` ran (a global flag stays unset);
    - the url field's button calls `open-url` (the host refuses it);
    - the bidi text is wrapped in an element with `dir="ltr"` and
      `unicode-bidi: isolate`.
- [ ] **Step 2: Run them and confirm they fail.**
  Run: `go test -tags webview2 ./internal/desktop/webview2/ -run TestUI`
- [ ] **Step 3: Implement the modules.**
  - `app.css`: light and dark themes via `prefers-color-scheme`, and the
    three-pane layout of §7.
  - `app.js`: a hash router (`#lock`, `#vault`, `#item/<id>`, `#edit/<id>`,
    `#history/<id>`, `#audit`, `#status`, `#quick`).
- [ ] **Step 4: Run the tests again.** Also run Task 5's lint.
  Expected: PASS
- [ ] **Step 5: Commit** `feat(desktop): page foundation (safe DOM, list, search, keys)`

---

### Task 8: Agent ops `ui-events` and `ui-capture`

**Files:**
- Create: `internal/agent/uievents.go`, `internal/agent/uievents_test.go`
- Modify:
  - `internal/agent/ops.go`: dispatch;
  - `internal/agent/protocol.go`: op docs and types;
  - `internal/agent/client.go`: methods;
  - `internal/agent/wipe.go`: emit `locked` in `lockAll`;
  - the unlock path: emit `unlocked`;
  - `mutate.go`: emit `items-changed` after a successful put, delete or
    item-lock op.

**Interfaces:**
- Produces:

```go
type UIEvent struct {
    Seq   uint64   `json:"seq"`
    Kind  string   `json:"kind"`            // "locked" | "unlocked" | "items-changed"
    Items []string `json:"items,omitempty"` // item IDs, for items-changed
}
type UIEvents struct {
    Seq    uint64    `json:"seq"`    // the newest seq; pass it as after next time
    Events []UIEvent `json:"events"`
    Missed bool      `json:"missed,omitempty"` // after fell out of the ring: refresh everything
}
func (c *Client) UIEvents(after uint64) (UIEvents, error) // op "ui-events", arg "after"; blocks ≤ 25 s
func (c *Client) UICapture(excluded bool) error          // op "ui-capture", arg "excluded" = "true"|"false"
```

- **Ring:** the server keeps the last 256 events, under its own mutex (never
  the agent's lock, as in known-limitations §41's rule). `ui-events` with
  `after` returns the events newer than `after`; with none, it waits up to
  25 s on a condition, then answers an empty list.
- **Activity:** `ui-events` is not activity (it joins `status` in the
  activity check), and it is not audited.
- **`ui-capture`:** writes the audit event
  `Kind: "ui-capture", Action: "capture-off"|"capture-on", Decision: "allow", Method: "app"`
  with the requester. There is no presence prompt: it releases nothing. It
  works while locked, as an unkeyed entry, like other events while locked
  (known-limitations §8).

- [ ] **Step 1: Write the tests:**
  - `TestUIEventsLockUnlock`: unlock and then lock with a client long-polling.
    It sees `unlocked` and then `locked`, with seqs increasing.
  - `TestUIEventsItemsChanged`: a put yields `items-changed` with the ID.
  - `TestUIEventsTimeout`: with no event, the answer is empty after the
    timeout (shorten it with a test hook to 100 ms).
  - `TestUIEventsMissed`: `after` older than the ring answers `Missed: true`.
  - `TestUIEventsNotActivity`: with an idle timeout of 200 ms and a client
    polling continuously, the vault still locks.
  - `TestUIEventsNoSecrets`: the JSON of every event contains no field
    values.
  - `TestUICaptureAudited`: `audit-show` shows the entry, locked and
    unlocked.
  - `TestLockWipeNotBlockedByUIEvents`: a lock with 10 pollers waiting
    finishes its wipe within the existing §41 deadline test's bound.
- [ ] **Step 2: Run them and confirm they fail.**
  Run: `go test ./internal/agent/ -run 'TestUIEvents|TestUICapture|TestLockWipeNotBlocked'`
- [ ] **Step 3: Implement** following the interfaces above.
- [ ] **Step 4: Run the whole agent suite.**
  Run: `go test ./internal/agent/...`, plus
  `go test -race ./internal/agent/...` on the Linux job.
  Expected: PASS
- [ ] **Step 5: Commit** `feat(agent): ui-events long poll and ui-capture audit op`

---

### Task 9: Locked state and lock handling

**Files:**
- Create: `internal/desktop/ui/js/screens/lock.js`,
  `internal/desktop/ui/test/lock_test.js`
- Modify: `internal/desktop/winhost/app.go`: the event loop. Run
  `UIEvents` on the reserved connection, post each event to the page, and
  on `locked`: `View.Recreate()`, then stop the pending clipboard clear and
  clear the clipboard now if it still holds the app's copy.

- [ ] **Step 1: Write the tests:**
  - `TestLockScreenAgentStates` (in-engine, fake bridge): for each of
    `presence-unavailable`, `locked-out` (with detail "try again in 5 min"),
    `device-unavailable`, `wrong-passphrase` and "agent not reachable", the
    lock screen shows the agent's `err` text and re-enables the form.
    Nothing is left spinning.
  - `TestUnlockClearsPassField`: after `unlock` resolves or rejects, the
    field's value is `""`.
  - `TestLockWhileRevealed` (winhost, tag `webview2`, fake agent):
    - reveal a value, then make the fake agent emit `locked`;
    - the old renderer PID is gone (ruling W4);
    - the new page is at `#lock`;
    - a clipboard copy made just before is cleared.
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement** `lock.js` (a passphrase field and the vault name
  from `status`). With no vault, show the text
  "No vault yet. Create one with: coffer init" (§3).
- [ ] **Step 4: Run the tests.**
  Run: `go test -tags webview2 ./internal/desktop/...`
  Expected: PASS
- [ ] **Step 5: Commit** `feat(desktop): lock screen and lock handling`

---

### Task 10: Vault list, detail, copy, reveal, TOTP

**Files:**
- Create: `internal/desktop/ui/js/screens/{vault,detail,lockdlg}.js`,
  `internal/desktop/ui/test/{vault_test,detail_test}.js`

Behaviour (§7.2):
- The list comes from `list`; search uses `search.filter` on every
  keystroke. Badges: 🔒 for `Locked`, "below template" for
  `BelowTemplate`, and the `Unavailable` reasons.
- `secret` and `locked` fields are masked, with Copy and Reveal.
- A reveal hides after 30 s, on `blur` and on `locked`. Hiding sets
  `textContent = ""` and drops the reference.
- TOTP:
  - a `secret` or `locked` seed is fetched on click and shown with a
    countdown; when it expires it shows "Show code" again, with no automatic
    call;
  - a `plain` seed refreshes on its own at each period.
- For a `locked` field, `lockdlg.js` asks for the lock password and sends
  it as `secret()`. On `wrong-lock-password` it shows the agent's text and
  clears the field.
- Keyboard:
  - Ctrl+F focuses search;
  - ↑/↓ moves the selection;
  - Enter or Ctrl+C copies the main field;
  - Ctrl+Shift+C copies the password field;
  - Esc clears search.

- [ ] **Step 1: Write the tests** (in-engine, fake bridge):
  - `vault_test.js`: search narrows 5,000 items on each keystroke;
    selection by keyboard; Enter calls `copy` with the type's main field
    (`TypeMeta.Main`).
  - `detail_test.js`:
    - a reveal disappears after the hide timer (inject a 50 ms timer through
      a test hook), on a `blur` event, and on a `locked` event;
    - TOTP for a `secret` seed makes exactly one `totp` call over two
      periods;
    - TOTP for a `plain` seed makes one call per period;
    - a `locked` field opens the password dialog and sends `lock`;
    - `copy`'s reply is shown as "Copied, clears in 30 s".
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement** the screens.
- [ ] **Step 4: Run the tests.**
  Run: `go test -tags webview2 ./internal/desktop/...`
  Expected: PASS
- [ ] **Step 5: Commit** `feat(desktop): vault list, detail, copy, reveal, TOTP`

---

### Task 11: Add, edit, item locks, delete, file fields

**Files:**
- Create: `internal/desktop/ui/js/screens/edit.js`,
  `internal/desktop/ui/test/edit_test.js`

Behaviour (§7.2, items v2 §4):
- New items start from `types`, with each template field and its default
  level; custom fields can be added; each field's level can be changed.
- Edits send the complete ordered field list (`PutArgs.Fields`). A value
  that was not changed is not sent, so the agent keeps it.
- Item lock set, change and remove ask for the password(s). Set requires
  typing `I understand` and shows the no-escrow warning text from the CLI
  (`internal/cli/itemlock.go`), copied word for word.
- Delete asks for confirmation in the app; the agent then prompts.
- File fields use `attach-file` and `save-file`. The page shows only the
  name and size.

- [ ] **Step 1: Write the tests** (fake bridge):
  - a new `login` form has the template's fields and levels;
  - an edit that changes only `username` sends `values` with only
    `username`;
  - lock-set without `I understand` sends nothing;
  - delete without confirmation sends nothing;
  - an attach-file token goes into `put.files`;
  - a `save-file` reply never carries bytes (assert the fake's reply
    shape).
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement** `edit.js`.
- [ ] **Step 4: Run the tests.**
  Expected: PASS
- [ ] **Step 5: Commit** `feat(desktop): add and edit items, item locks, files`

---

### Task 12: History, audit and status screens

**Files:**
- Create: `internal/desktop/ui/js/screens/{history,audit,status}.js`,
  `internal/desktop/ui/test/{history_test,audit_test,status_test}.js`

Behaviour (§7.2 History, §7.4):
- History shows `audit.History` as the agent gives it:
  - gap markers as their own rows with the reason;
  - unverified events marked "unverified";
  - the side-log source named.
- Audit shows the `audit-verify` result (verified, or tampered with the
  detail), and the newest 200 `audit-show` events, filterable by
  text.
- Status shows:
  - the `agent.Status` fields of §7.4;
  - the host's notes (capture exclusion state, hotkey state);
  - "Back up now" (`backup`);
  - "Lock now";
  - the capture toggle (`capture`), with the text "Screenshots and screen
    sharing will show coffer until you restart the app".

- [ ] **Step 1: Write the tests:** a history fixture with a gap marker and
  unverified events renders both as such; a tampered report shows the
  detail; the capture toggle calls `capture` with `excluded:false` and shows
  the warning.
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement** the three screens.
- [ ] **Step 4: Run the tests.**
  Expected: PASS
- [ ] **Step 5: Commit** `feat(desktop): history, audit and status screens`

---

### Task 13: Quick access

**Files:**
- Create: `internal/desktop/ui/js/screens/quick.js`,
  `internal/desktop/ui/test/quick_test.js`
- Modify: `internal/desktop/winhost/quick.go`:
  - a borderless, topmost, capture-excluded window centred on the active
    monitor, with its own `webview2.View` on `index.html#quick`;
  - created at start, kept hidden, shown on the hotkey;
  - hidden again on Esc, on blur, and after a copy.

Behaviour (§7.5):
- Typing searches.
- Enter copies the main field.
- Tab cycles fields; Enter on a field copies that field.
- Ctrl+T shows the TOTP code.

- [ ] **Step 1: Write the tests:** Enter calls `copy` with `TypeMeta.Main`;
  Tab then Enter copies the chosen field; Esc posts `{action:"quick-hide"}`
  (a host-only action, handled in `winhost`, not in the bridge table).
  Winhost (tag `webview2`): the window is visible ≤ 150 ms after the hotkey
  message is posted, measured from the post to the first `WM_PAINT` after
  `ShowWindow`.
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the tests.**
  Expected: PASS
- [ ] **Step 5: Commit** `feat(desktop): quick access`

---

### Task 14: Fluency check, docs and limitations

**Files:**
- Create: `internal/desktop/ui/test/bench_test.js`;
  `internal/desktop/webview2/bench_test.go` (tag `webview2`)
- Modify:
  - `docs/security/known-limitations.md`: new sections after the last one;
  - `docs/security/runtime-os-components.md`: the WebView2 Runtime, and
    `WebView2Loader.dll` if ruling W1 kept it;
  - `docs/setup/windows.md`: "Desktop app";
  - `docs/security/verification-status.md`: the desktop rows.

- [ ] **Step 1: Write `TestSearchFluency`.** On a 5,000-item fake list, the
  95th-percentile time from `input` event to the list update is ≤ 16 ms,
  measured with `performance.now()` over 200 keystrokes.
  Window launch ≤ 1 s and the hotkey ≤ 150 ms are measured by hand on the
  reference laptop and recorded in `verification-status.md` with the
  machine and date.
- [ ] **Step 2: Run it.** If it fails, fix the cause (usually list
  virtualisation or a reflow per row); do not loosen the target.
  Run: `go test -tags webview2 ./internal/desktop/webview2/ -run TestSearchFluency`
  Expected: PASS
- [ ] **Step 3: Write the known-limitations entries** (one section each,
  in the file's existing style):
  - engine memory (§8.4);
  - engine background traffic (§8.3, with ruling W6's capture);
  - capture exclusion per OS (§8.5: Windows holds; macOS and Linux are
    later plans);
  - the desktop app is Windows-only until parts 5–6.
- [ ] **Step 4: Update** the runtime-components table and the setup page:
  install, first run, the hotkey, the tray, and what the app does not do
  (§3) with the CLI commands.
- [ ] **Step 5: Run the full suite on Windows and Linux CI.**
  Run: `go test ./...` and `go test -tags webview2 ./internal/desktop/...`
  (Windows)
  Expected: PASS
- [ ] **Step 6: Commit** `docs(desktop): fluency results, limitations, setup`

---

## Spec coverage (part 1)

| Spec | Task |
|---|---|
| §2.1 shared UI, Windows first | 3, 6, 7 |
| §2.2 / §9 fluency | 7, 10, 13, 14 |
| §2.3 / §7.2 personal vault | 10, 11, 12 |
| §2.5 / §7.4 audit, status | 12 |
| §2.6 / §8.5 capture exclusion | 6, 8, 12 |
| §6 architecture, single instance, foreground grant | 6 |
| §7.1 locked state | 9 |
| §7.5 quick access | 13 |
| §8.1 bridge | 4 |
| §8.2 content, CSP, lint | 3, 5, 7 |
| §8.3 engine lockdown | 1, 3 |
| §8.4 which secrets reach the page | 4, 10, 11 |
| §8.6 lock | 8, 9 |
| §11.1 `ui-events` (locked, unlocked, items-changed) | 8 |
| §12 testing | every task |
| §13.2 step 1 spike | 1 |
| §7.6 notifications | part 3 (team events only) |
| §2.4 / §7.3 team, §10 one-use unlock, §13.1 installers, macOS/Linux | parts 2–6 |
