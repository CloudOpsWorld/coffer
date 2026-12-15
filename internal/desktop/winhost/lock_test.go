//go:build windows && webview2

package winhost

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"coffer/internal/agent"
	"coffer/internal/desktop/bridge"
)

// fakeAgent answers what the lock test's page and bridge ask; anything
// else panics (the embedded nil interface).
type fakeAgent struct {
	bridge.Agent
	mu       sync.Mutex
	unlocked bool
	locks    int
}

func (f *fakeAgent) Lock() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.locks++
	f.unlocked = false
	return nil
}

func (f *fakeAgent) Status() (agent.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return agent.Status{Unlocked: f.unlocked, Vault: `C:\x\vault.coffer`}, nil
}

func (f *fakeAgent) RevealField(n, field string, lp []byte) ([]byte, agent.FieldInfo, error) {
	return []byte("revealed-s3cret"), agent.FieldInfo{}, nil
}

func (f *fakeAgent) List(agent.ListFilter) ([]agent.ItemMeta, error) {
	return []agent.ItemMeta{{ID: "i1", Name: "github", Type: "login"}}, nil
}

func (f *fakeAgent) Types() ([]agent.TypeMeta, error) {
	return []agent.TypeMeta{{Type: "login", Main: "password"}}, nil
}

func (f *fakeAgent) Show(n string) (agent.ItemMeta, error) {
	return agent.ItemMeta{ID: "i1", Name: n}, nil
}

// fakeEvents is an event source the test feeds.
type fakeEvents struct {
	ch     chan agent.UIEvent
	closed chan struct{}
	once   sync.Once
	seq    uint64
}

func newFakeEvents() *fakeEvents {
	return &fakeEvents{ch: make(chan agent.UIEvent, 8), closed: make(chan struct{})}
}

func (f *fakeEvents) UIEvents(after uint64) (agent.UIEvents, error) {
	if after == ^uint64(0) { // the first poll: where the ring is now
		return agent.UIEvents{Seq: f.seq, Missed: true}, nil
	}
	select {
	case e := <-f.ch:
		f.seq++
		e.Seq = f.seq
		return agent.UIEvents{Seq: f.seq, Events: []agent.UIEvent{e}}, nil
	case <-f.closed:
		return agent.UIEvents{}, errors.New("closed")
	case <-time.After(200 * time.Millisecond):
		return agent.UIEvents{Seq: f.seq}, nil
	}
}

func (f *fakeEvents) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

// TestLockWhileRevealed: a locked event ends the renderer that held a
// revealed value, reloads the page at #lock, and clears a copied value.
func TestLockWhileRevealed(t *testing.T) {
	fa := &fakeAgent{unlocked: true}
	ev := newFakeEvents()
	cfg := testConfig(t)
	cfg.Connect = func() (bridge.Agent, error) { return fa, nil }
	cfg.Events = func() (EventSource, error) { return ev, nil }
	a := start(t, cfg)
	clip := &memClip{}
	a.mu.Lock()
	a.clip = clip
	a.mu.Unlock()

	var before []uint32
	if !eventually(func() bool {
		a.onUIWait(func() { before, _ = a.view.RendererPIDs() })
		return len(before) > 0
	}) {
		t.Fatal("no renderer")
	}
	// The page asked the agent where to start: unlocked, so the vault.
	if !eventually(func() bool {
		var src string
		a.onUIWait(func() { src = a.view.Source() })
		return strings.HasSuffix(src, "#vault")
	}) {
		var src string
		a.onUIWait(func() { src = a.view.Source() })
		t.Fatalf("page before the lock is %q, want #vault", src)
	}
	// Reveal a value into the page, and copy one.
	req, _ := json.Marshal(map[string]any{"id": 1, "action": "reveal", "args": map[string]any{"item": "github", "field": "password"}})
	a.onUIWait(func() { a.onMessage(req, "https://app.coffer.invalid/index.html") })
	if err := a.Copy([]byte("copied-s3cret")); err != nil {
		t.Fatal(err)
	}

	fa.mu.Lock()
	fa.unlocked = false
	fa.mu.Unlock()
	ev.ch <- agent.UIEvent{Kind: "locked"}

	if !eventually(func() bool { return clip.held() == nil }) {
		t.Fatalf("clipboard still holds %q after the lock", clip.held())
	}
	if !eventually(func() bool {
		var src string
		a.onUIWait(func() { src = a.view.Source() })
		return strings.HasSuffix(src, "#lock")
	}) {
		var src string
		a.onUIWait(func() { src = a.view.Source() })
		t.Fatalf("page after the lock is %q, want #lock", src)
	}
	for _, pid := range before {
		if !eventually(func() bool { return !processAlive(pid) }) {
			var now []uint32
			a.onUIWait(func() { now, _ = a.view.RendererPIDs() })
			t.Fatalf("renderer %d that held the value still runs (renderers now %v)", pid, now)
		}
	}
	var now []uint32
	a.onUIWait(func() { now, _ = a.view.RendererPIDs() })
	for _, pid := range before {
		if slices.Contains(now, pid) {
			t.Fatalf("renderer %d reused", pid)
		}
	}
}

func processAlive(pid uint32) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	ev, _ := windows.WaitForSingleObject(h, 0)
	return ev == uint32(windows.WAIT_TIMEOUT)
}

// TestEventsResyncDropsUsedPage: when the event connection comes up (or
// back) after the page was used, a lock may have been missed meanwhile:
// the page is dropped (fail closed).
func TestEventsResyncDropsUsedPage(t *testing.T) {
	fa := &fakeAgent{unlocked: true}
	ev := newFakeEvents()
	allow := make(chan struct{})
	cfg := testConfig(t)
	cfg.Connect = func() (bridge.Agent, error) { return fa, nil }
	cfg.Events = func() (EventSource, error) {
		select {
		case <-allow:
			return ev, nil
		default:
			return nil, errors.New("not reachable yet")
		}
	}
	a := start(t, cfg)
	// The page boots and asks status (a request served) with no events.
	var before []uint32
	if !eventually(func() bool {
		var src string
		a.onUIWait(func() { src = a.view.Source(); before, _ = a.view.RendererPIDs() })
		return strings.HasSuffix(src, "#vault") && len(before) > 0
	}) {
		t.Fatal("page did not reach #vault")
	}
	close(allow)
	for _, pid := range before {
		if !eventually(func() bool { return !processAlive(pid) }) {
			t.Fatalf("renderer %d of a page used while events were down still runs after the resync", pid)
		}
	}
	// The new page asks status again and, still unlocked, goes back to
	// the vault (and the engine is idle before the test's folder goes).
	if !eventually(func() bool {
		var src string
		a.onUIWait(func() { src = a.view.Source() })
		return strings.HasSuffix(src, "#vault")
	}) {
		t.Fatal("no new page after the drop")
	}
}
