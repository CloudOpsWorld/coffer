//go:build windows && webview2

package winhost

import (
	"os"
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
