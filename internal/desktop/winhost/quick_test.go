//go:build windows && webview2

package winhost

import (
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"coffer/internal/desktop/bridge"
)

// TestQuickShowsFast: quick access paints within 150 ms of the hotkey
// (desktop spec §9), and hides again on its host-only action.
func TestQuickShowsFast(t *testing.T) {
	cfg := testConfig(t)
	fa := &fakeAgent{unlocked: true}
	cfg.Connect = func() (bridge.Agent, error) { return fa, nil }
	a := start(t, cfg)
	painted := make(chan time.Time, 16)
	a.onUIWait(func() {
		a.onQuickPaint = func() {
			select {
			case painted <- time.Now():
			default:
			}
		}
	})
	time.Sleep(300 * time.Millisecond) // the quick page has loaded
	var worst time.Duration
	for i := range 3 {
		t0 := time.Now()
		postMessage(a.main, wmHotkey, 1, 0)
		select {
		case p := <-painted:
			if d := p.Sub(t0); d > worst {
				worst = d
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("try %d: the quick window never painted", i)
		}
		if !eventually(func() bool { return isVisible(a.quick) }) {
			t.Fatalf("try %d: quick window not visible", i)
		}
		a.onUIWait(func() {
			a.onQuickMessage([]byte(`{"id":9,"action":"quick-hide","args":{}}`), "https://app.coffer.invalid/index.html")
		})
		if !eventually(func() bool { return !isVisible(a.quick) }) {
			t.Fatalf("try %d: quick-hide did not hide it", i)
		}
		for len(painted) > 0 {
			<-painted
		}
	}
	if worst > 150*time.Millisecond {
		t.Fatalf("quick access painted %v after the hotkey (budget 150 ms)", worst)
	}
	t.Logf("worst hotkey-to-paint: %v", worst)
}

func isVisible(h windows.HWND) bool {
	r, _, _ := procIsWindowVisible.Call(uintptr(h))
	return r != 0
}
