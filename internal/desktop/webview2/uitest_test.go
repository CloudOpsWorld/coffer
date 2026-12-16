//go:build windows && webview2

package webview2

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"coffer/internal/desktop/ui"
)

// overlayFS serves test/... from the page's test directory on disk (never
// embedded, never shipped) and everything else from the real page.
type overlayFS struct{ page, test fs.FS }

func (o overlayFS) Open(name string) (fs.File, error) {
	if rest, ok := strings.CutPrefix(name, "test/"); ok {
		return o.test.Open(rest)
	}
	return o.page.Open(name)
}

type uiResult struct {
	Test string `json:"test"`
	OK   bool   `json:"ok"`
	Msg  string `json:"msg"`
}

var (
	uiOnce     sync.Once
	uiResults  []uiResult
	uiOpenURLs []string
	uiMetrics  []string
	uiFailure  string
)

// runUITests loads test/test.html once, with this test as a fake bridge,
// and collects the page's results.
func runUITests(t *testing.T) []uiResult {
	t.Helper()
	uiOnce.Do(func() {
		dir, err := filepath.Abs(filepath.Join("..", "ui", "test"))
		if err != nil {
			uiFailure = err.Error()
			return
		}
		content := overlayFS{page: ui.FS, test: os.DirFS(dir)}
		done := false
		var v *View
		onMessage := func(msg []byte, source string) {
			var m struct {
				uiResult
				ID     *uint32         `json:"id"`
				Action string          `json:"action"`
				Args   json.RawMessage `json:"args"`
			}
			if err := json.Unmarshal(msg, &m); err != nil {
				uiFailure = "bad message: " + string(msg)
				return
			}
			if m.ID != nil { // a bridge request: answer as a host that refuses links
				reply := map[string]any{"id": *m.ID, "ok": true}
				if m.Action == "open-url" {
					var a struct {
						URL string `json:"url"`
					}
					json.Unmarshal(m.Args, &a)
					uiOpenURLs = append(uiOpenURLs, a.URL)
					reply = map[string]any{"id": *m.ID, "ok": false, "code": "bad-request", "err": "only plain http and https links open"}
				}
				b, _ := json.Marshal(reply)
				v.Post(b)
				return
			}
			if m.Test == "__done__" {
				done = true
				return
			}
			if m.Test == "__metric__" {
				uiMetrics = append(uiMetrics, m.Msg)
				return
			}
			if m.Test == "__load__" {
				uiFailure, done = "page: "+m.Msg, true
				return
			}
			uiResults = append(uiResults, m.uiResult)
		}
		runOnUI(t, func(hwnd windows.HWND) {
			v, err = New(hwnd, Options{LoaderPath: repoLoader(t), UserDataDir: engineDir(t), Content: content,
				StartPath: "test/test.html", OnMessage: onMessage})
			if err != nil {
				uiFailure = err.Error()
				return
			}
			defer v.Close()
			if !pumpUntil(func() bool { return done }, 60*time.Second) {
				uiFailure = "the page tests did not finish"
			}
		})
	})
	if uiFailure != "" {
		t.Fatal(uiFailure)
	}
	return uiResults
}

// checkUI fails t for every failed page test whose name starts with
// prefix, and if there are none.
func checkUI(t *testing.T, prefix string) {
	t.Helper()
	n := 0
	for _, r := range runUITests(t) {
		if !strings.HasPrefix(r.Test, prefix) {
			continue
		}
		n++
		if !r.OK {
			t.Errorf("%s: %s", r.Test, r.Msg)
		}
	}
	if n == 0 {
		t.Fatalf("no page tests named %q*", prefix)
	}
}

func TestUIDom(t *testing.T)    { checkUI(t, "dom:") }
func TestUISearch(t *testing.T) { checkUI(t, "search:") }
func TestUIList(t *testing.T)   { checkUI(t, "list:") }
func TestUIKeys(t *testing.T)   { checkUI(t, "keys:") }

// TestLockScreenAgentStates: each refusal shows the agent's text and gives
// the form back; with no vault the screen says how to make one.
func TestLockScreenAgentStates(t *testing.T) { checkUI(t, "lock:states:") }

// TestUIVault: the list, search, keyboard and badges.
func TestUIVault(t *testing.T) { checkUI(t, "vault:") }

// TestUIDetail: reveal hiding, TOTP fetching, copy, the lock dialog.
func TestUIDetail(t *testing.T) { checkUI(t, "detail:") }

// TestUIEdit: add and edit forms, item locks, delete, file fields.
func TestUIEdit(t *testing.T) { checkUI(t, "edit:") }

// TestUIHistory, TestUIAudit, TestUIStatus: the read-only screens.
func TestUIHistory(t *testing.T) { checkUI(t, "history:") }
func TestUIAudit(t *testing.T)   { checkUI(t, "audit:") }
func TestUIStatus(t *testing.T)  { checkUI(t, "status:") }

// TestUIDialogs: a route change closes dialogs and empties their fields.
func TestUIDialogs(t *testing.T) { checkUI(t, "dialogs:") }

// TestUIQuick: quick access keys (Enter, Tab, Ctrl+T, Esc).
func TestUIQuick(t *testing.T) { checkUI(t, "quick:") }

// TestUIUnlockRequest: the one-use unlock dialog (desktop spec §10).
func TestUIUnlockRequest(t *testing.T) { checkUI(t, "unlockreq:") }

// TestUnlockClearsPassField: the passphrase field is empty once unlock
// answers, either way.
func TestUnlockClearsPassField(t *testing.T) { checkUI(t, "lock:clear:") }

// TestUIInjection: hostile item data renders as text, and a javascript:
// link reaches only the host (which refuses it).
func TestUIInjection(t *testing.T) {
	checkUI(t, "inject:")
	if !slices.Contains(uiOpenURLs, "javascript:alert(1)") {
		t.Fatalf("the url field did not go to the host's open-url: %q", uiOpenURLs)
	}
}
