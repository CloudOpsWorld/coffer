//go:build windows && webview2

package winhost

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/agent"
	"coffer/internal/desktop/bridge"
)

// TestLockDuringRecreate: Win+L drops the page while the agent's own
// "locked" event asks for a drop too; the second arrives while the first
// is still recreating the page. The page must end up with one set of
// handlers: no request handled twice (final review, Critical 1).
func TestLockDuringRecreate(t *testing.T) {
	cfg := testConfig(t)
	fa := &fakeAgent{unlocked: true}
	cfg.Connect = func() (bridge.Agent, error) { return fa, nil }
	a := start(t, cfg)
	type seen struct {
		msg string
		at  time.Time
	}
	var mu sync.Mutex
	var msgs []seen
	a.onUIWait(func() {
		a.onPageMessage = func(m []byte) {
			mu.Lock()
			msgs = append(msgs, seen{string(m), time.Now()})
			mu.Unlock()
		}
	})
	time.Sleep(500 * time.Millisecond)
	mu.Lock()
	msgs = nil
	mu.Unlock()
	a.onUIWait(func() {
		a.onUI(a.dropPage) // the agent's "locked", dispatched inside the next pump
		a.onSessionLock()  // Win+L
	})
	time.Sleep(2500 * time.Millisecond) // let the pages boot and settle
	mu.Lock()
	defer mu.Unlock()
	if len(msgs) == 0 {
		t.Fatal("the page sent nothing after the locks")
	}
	for i := 1; i < len(msgs); i++ {
		if msgs[i].msg == msgs[i-1].msg && msgs[i].at.Sub(msgs[i-1].at) < 50*time.Millisecond {
			t.Fatalf("request handled twice: %s", msgs[i].msg)
		}
	}
}

// TestTrayLockNotBehindPrompt: the tray's Lock now drops the page and
// locks the agent at once, even while the worker waits on a Windows Hello
// prompt (final review, Important 4).
func TestTrayLockNotBehindPrompt(t *testing.T) {
	cfg := testConfig(t)
	fa := &fakeAgent{unlocked: true}
	cfg.Connect = func() (bridge.Agent, error) { return fa, nil }
	a := start(t, cfg)
	var before []uint32
	if !eventually(func() bool {
		a.onUIWait(func() { before, _ = a.view.RendererPIDs() })
		return len(before) > 0
	}) {
		t.Fatal("no renderer")
	}
	prompt := make(chan struct{})
	defer close(prompt)
	a.enqueue(func() { <-prompt }) // a pending prompt holds the worker
	a.onUIWait(a.lockNow)
	if !eventually(func() bool {
		fa.mu.Lock()
		defer fa.mu.Unlock()
		return fa.locks == 1
	}) {
		t.Fatal("the agent was not locked while the worker was busy")
	}
	for _, p := range before {
		if !eventually(func() bool { return !processAlive(p) }) {
			t.Fatalf("renderer %d still runs after Lock now", p)
		}
	}
}

// TestBrowserCrashRecovers: when the engine's browser process dies the
// page comes back (a new environment), never a blank window (final
// review, Important 5).
func TestBrowserCrashRecovers(t *testing.T) {
	cfg := testConfig(t)
	// The dead engine's folder stays mapped by the engine's client library
	// in this process until it exits (the app wipes it at its next start),
	// so it cannot live in t.TempDir.
	udf, err := os.MkdirTemp("", "coffer-crash-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		os.RemoveAll(udf)
		os.RemoveAll(udf + "-quick")
		os.RemoveAll(udf + ".r1")
	})
	cfg.UserDataDir = udf
	fa := &fakeAgent{unlocked: true}
	cfg.Connect = func() (bridge.Agent, error) { return fa, nil }
	a := start(t, cfg)
	var pid uint32
	if !eventually(func() bool {
		a.onUIWait(func() { pid, _ = a.view.BrowserPID() })
		return pid != 0
	}) {
		t.Fatal("no browser process")
	}
	p, err := os.FindProcess(int(pid))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Kill(); err != nil {
		t.Fatal(err)
	}
	if !eventually(func() bool { return !processAlive(pid) }) {
		t.Fatal("browser process did not end")
	}
	var src string
	var now uint32
	if !eventually(func() bool {
		a.onUIWait(func() {
			src = a.view.Source()
			now, _ = a.view.BrowserPID()
		})
		return now != 0 && now != pid && strings.HasSuffix(src, "#vault")
	}) {
		t.Fatalf("page not back after the browser process died: source %q, browser %d", src, now)
	}
}

// panicAgent's TOTP panics, as a bug in an agent call would.
type panicAgent struct{ fakeAgent }

func (p *panicAgent) TOTP(string, string, []byte) ([]byte, agent.TOTPInfo, error) {
	panic("agent call bug")
}

// TestWorkerPanicClearsClipboard: a panic in an agent call on the worker
// does not end the app with a copied value left on the clipboard: the
// request gets an error, the clipboard is cleared, and the app goes on
// (final review, Important 6).
func TestWorkerPanicClearsClipboard(t *testing.T) {
	cfg := testConfig(t)
	pa := &panicAgent{fakeAgent{unlocked: true}}
	cfg.Connect = func() (bridge.Agent, error) { return pa, nil }
	a := start(t, cfg)
	clip := &memClip{}
	a.mu.Lock()
	a.clip = clip
	a.mu.Unlock()
	if err := a.Copy([]byte("copied-s3cret")); err != nil {
		t.Fatal(err)
	}
	req := []byte(`{"id":7,"action":"totp","args":{"item":"github","field":"otp"}}`)
	a.onUIWait(func() { a.onMessage(req, "https://app.coffer.invalid/index.html") })
	if !eventually(func() bool { return clip.held() == nil }) {
		t.Fatal("the copied value stayed on the clipboard after the panic")
	}
	done := make(chan struct{})
	a.enqueue(func() { close(done) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker stopped after the panic")
	}
}

// slowRevealAgent's reveal waits until released, so a lock can come
// while it is under way.
type slowRevealAgent struct {
	fakeAgent
	entered, release chan struct{}
}

func (s *slowRevealAgent) RevealField(n, field string, lp []byte) ([]byte, agent.FieldInfo, error) {
	close(s.entered)
	<-s.release
	return []byte("late-s3cret"), agent.FieldInfo{}, nil
}

// TestLockDropsReplyInFlight: a reveal answered after a lock is never
// posted to the page made by that lock (security review: the secret would
// land in the new renderer's memory).
func TestLockDropsReplyInFlight(t *testing.T) {
	cfg := testConfig(t)
	sa := &slowRevealAgent{fakeAgent: fakeAgent{unlocked: true}, entered: make(chan struct{}), release: make(chan struct{})}
	cfg.Connect = func() (bridge.Agent, error) { return sa, nil }
	a := start(t, cfg)
	var mu sync.Mutex
	var posted [][]byte
	a.onUIWait(func() {
		a.onPost = func(b []byte) {
			mu.Lock()
			posted = append(posted, append([]byte(nil), b...))
			mu.Unlock()
		}
	})
	req := []byte(`{"id":9,"action":"reveal","args":{"item":"github","field":"password"}}`)
	a.onUIWait(func() { a.onMessage(req, "https://app.coffer.invalid/index.html") })
	select {
	case <-sa.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the reveal never reached the agent")
	}
	a.onUIWait(a.dropPage)
	close(sa.release)
	done := make(chan struct{})
	a.enqueue(func() { close(done) })
	<-done
	a.onUIWait(func() {}) // the reply's post, if any, has run
	mu.Lock()
	defer mu.Unlock()
	for _, p := range posted {
		if strings.Contains(string(p), "late-s3cret") {
			t.Fatalf("a reply from before the lock reached the new page: %s", p)
		}
	}
}

// TestLockWipesAttachedFiles: a file attached but not yet saved is wiped
// by a lock, not kept host-side for a later page (security review).
func TestLockWipesAttachedFiles(t *testing.T) {
	cfg := testConfig(t)
	a := start(t, cfg)
	data := []byte("attached-s3cret")
	a.files.mu.Lock()
	a.files.files = map[string][]byte{"tok": data}
	a.files.mu.Unlock()
	a.onUIWait(a.dropPage)
	if _, ok := a.TakeFile("tok"); ok {
		t.Fatal("an attached file outlived the lock")
	}
	if strings.Contains(string(data), "s3cret") {
		t.Fatalf("the attached file's bytes were not wiped: %q", data)
	}
}

// TestReadCappedOneBuffer: a file is read into one buffer of its size, so
// no grown copies of it are left in memory, and an oversize file is
// refused before it is read.
func TestReadCappedOneBuffer(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := readCapped(p, 100)
	if err != nil || string(b) != "0123456789" {
		t.Fatalf("readCapped = %q, %v", b, err)
	}
	if cap(b) > len(b)+1 {
		t.Fatalf("buffer of cap %d for %d bytes: not sized to the file", cap(b), len(b))
	}
	if _, err := readCapped(p, 9); err == nil {
		t.Fatal("an oversize file was accepted")
	}
}

// TestOldQuickPageMidDrop: while a lock remakes the main page, the old
// quick page is still alive and may ask for a value; the reply must not
// reach the quick page made by the same lock (security review).
func TestOldQuickPageMidDrop(t *testing.T) {
	cfg := testConfig(t)
	fa := &fakeAgent{unlocked: true}
	cfg.Connect = func() (bridge.Agent, error) { return fa, nil }
	a := start(t, cfg)
	if a.quickView == nil {
		t.Fatal("no quick page in this test")
	}
	var mu sync.Mutex
	var posted [][]byte
	asked := false
	a.onUIWait(func() {
		a.onPost = func(b []byte) {
			mu.Lock()
			posted = append(posted, append([]byte(nil), b...))
			mu.Unlock()
		}
		a.betweenRecreates = func() {
			if !asked {
				asked = true
				a.enqueueMessage([]byte(`{"id":5,"action":"reveal","args":{"item":"github","field":"password"}}`), "https://app.coffer.invalid/index.html#quick", true)
			}
		}
	})
	a.onUIWait(a.dropPage)
	done := make(chan struct{})
	a.enqueue(func() { close(done) })
	<-done
	a.onUIWait(func() {})
	if !asked {
		t.Fatal("the hook between the two recreates never ran")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range posted {
		if strings.Contains(string(p), "revealed-s3cret") {
			t.Fatalf("the old quick page's reply reached the new one: %s", p)
		}
	}
}
