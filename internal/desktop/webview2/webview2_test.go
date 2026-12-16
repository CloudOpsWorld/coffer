//go:build windows && webview2

package webview2

import (
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/sys/windows"

	"coffer/internal/desktop/ui"
)

// page builds a test page: index.html loading js/t.js, which runs body.
// post(s) sends a string to the host.
func page(body string, extra ...string) fstest.MapFS {
	fs := fstest.MapFS{
		"index.html": {Data: []byte(`<!doctype html><html><head><meta charset="utf-8"><script src="js/t.js"></script></head><body>` +
			strings.Join(extra, "") + `</body></html>`)},
		"js/t.js": {Data: []byte(`const post = (s) => chrome.webview.postMessage(String(s));
document.addEventListener("securitypolicyviolation", e => post("csp " + e.violatedDirective));
` + body)},
	}
	return fs
}

// recorder collects messages from the page.
type recorder struct {
	mu   sync.Mutex
	msgs []string
	srcs []string
}

func (r *recorder) on(msg []byte, source string) {
	r.mu.Lock()
	r.msgs = append(r.msgs, string(msg))
	r.srcs = append(r.srcs, source)
	r.mu.Unlock()
}

func (r *recorder) has(prefix string) func() bool {
	return func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return slices.ContainsFunc(r.msgs, func(m string) bool { return strings.HasPrefix(m, prefix) })
	}
}

func (r *recorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.msgs)
}

// open runs New in a fresh test window on a locked UI thread and gives f
// the view; f runs on that thread.
func open(t *testing.T, content fstest.MapFS, rec *recorder, f func(v *View)) {
	t.Helper()
	if _, err := RuntimeVersion(); err != nil {
		t.Fatalf("WebView2 runtime: %v", err) // fail, never skip (spike ruling W7)
	}
	loader := repoLoader(t)
	runOnUI(t, func(hwnd windows.HWND) {
		v, err := New(hwnd, Options{
			LoaderPath:  loader,
			UserDataDir: engineDir(t),
			Content:     content,
			StartPath:   "index.html",
			OnMessage:   rec.on,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		f(v)
	})
}

func TestServesEmbeddedWithCSP(t *testing.T) {
	rec := &recorder{}
	open(t, page(`post("loaded");`, `<script>chrome.webview.postMessage("inline-ran")</script>`), rec, func(v *View) {
		if !pumpUntil(rec.has("csp script-src"), 10*time.Second) {
			t.Fatalf("no CSP violation for the inline script; messages %q", rec.all())
		}
		pumpUntil(func() bool { return false }, 300*time.Millisecond)
	})
	if slices.Contains(rec.all(), "inline-ran") {
		t.Fatal("an inline script ran")
	}
}

func TestRefusesOtherOrigins(t *testing.T) {
	rec := &recorder{}
	open(t, page(`
fetch("https://example.com/").then(() => post("fetch-ok")).catch(() => post("fetch-refused"));
setTimeout(() => { location.href = "https://example.com/"; }, 300);
setTimeout(() => post("still-here " + location.href), 1500);
`), rec, func(v *View) {
		if !pumpUntil(rec.has("still-here"), 10*time.Second) {
			t.Fatalf("page gone after navigating away; messages %q", rec.all())
		}
	})
	msgs := rec.all()
	if !slices.Contains(msgs, "fetch-refused") || slices.Contains(msgs, "fetch-ok") {
		t.Fatalf("fetch was not refused: %q", msgs)
	}
	if !slices.Contains(msgs, "still-here "+ui.Origin+"index.html") {
		t.Fatalf("navigation away was not cancelled: %q", msgs)
	}
}

func TestNoNewWindow(t *testing.T) {
	rec := &recorder{}
	open(t, page(`const w = window.open("`+ui.Origin+`index.html"); post("open=" + w);`), rec, func(v *View) {
		if !pumpUntil(rec.has("open="), 10*time.Second) {
			t.Fatalf("no answer; messages %q", rec.all())
		}
	})
	if !slices.Contains(rec.all(), "open=null") {
		t.Fatalf("window.open was not refused: %q", rec.all())
	}
}

func TestSettingsLocked(t *testing.T) {
	rec := &recorder{}
	open(t, page(`post("loaded");`), rec, func(v *View) {
		st, err := v.lockdownState()
		if err != nil {
			t.Fatal(err)
		}
		if len(st) < 13 {
			t.Fatalf("only %d settings read back: %v", len(st), st)
		}
		for name, on := range st {
			if on {
				t.Errorf("setting %s is on", name)
			}
		}
	})
}

func TestRecreateEndsRenderer(t *testing.T) {
	rec := &recorder{}
	open(t, page(`post("loaded " + Date.now());`), rec, func(v *View) {
		if !pumpUntil(rec.has("loaded"), 10*time.Second) {
			t.Fatal("first page did not load")
		}
		before, err := v.RendererPIDs()
		if err != nil || len(before) == 0 {
			t.Fatalf("renderer pids: %v %v", before, err)
		}
		n := len(rec.all())
		if err := v.Recreate(); err != nil {
			t.Fatal(err)
		}
		if !pumpUntil(func() bool { return len(rec.all()) > n }, 10*time.Second) {
			t.Fatal("page did not load after Recreate")
		}
		for _, pid := range before {
			if !waitExit(pid, 5*time.Second) {
				t.Fatalf("renderer %d still running after Recreate", pid)
			}
		}
	})
}

func TestMessageRoundTrip(t *testing.T) {
	rec := &recorder{}
	open(t, page(`
chrome.webview.addEventListener("message", e => post("got " + JSON.stringify(e.data)));
post('{"a":1}');
`), rec, func(v *View) {
		if !pumpUntil(rec.has(`{"a":1}`), 10*time.Second) {
			t.Fatalf("no message; got %q", rec.all())
		}
		if err := v.Post([]byte(`{"b":2}`)); err != nil {
			t.Fatal(err)
		}
		if !pumpUntil(rec.has(`got {"b":2}`), 10*time.Second) {
			t.Fatalf("page did not receive Post; got %q", rec.all())
		}
	})
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.srcs[0] != ui.Origin+"index.html" {
		t.Fatalf("source = %q", rec.srcs[0])
	}
}

func TestUserDataDirWipedAtStart(t *testing.T) {
	dir := engineDir(t)
	stale := dir + `\stale.txt`
	if err := os.WriteFile(stale, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	runOnUI(t, func(hwnd windows.HWND) {
		v, err := New(hwnd, Options{LoaderPath: repoLoader(t), UserDataDir: dir, Content: page(`post("x")`), StartPath: "index.html", OnMessage: rec.on})
		if err != nil {
			t.Fatal(err)
		}
		v.Close()
	})
	if _, err := os.Stat(stale); err == nil {
		t.Fatal("the user data folder was not wiped")
	}
}

func waitExit(pid uint32, d time.Duration) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return true // gone already
	}
	defer windows.CloseHandle(h)
	ev, _ := windows.WaitForSingleObject(h, uint32(d/time.Millisecond))
	return ev == windows.WAIT_OBJECT_0
}
