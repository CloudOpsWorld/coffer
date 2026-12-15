//go:build windows && webview2

package winhost

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"coffer/internal/desktop/bridge"
)

// testHotkey is one no real install uses.
const testHotkey = "ctrl+shift+alt+f11"

func testConfig(t *testing.T) Config {
	t.Helper()
	loader, err := filepath.Abs(filepath.Join("..", "..", "..", "third_party", "webview2", "x64", "WebView2Loader.dll"))
	if err != nil {
		t.Fatal(err)
	}
	return Config{
		Hotkey:      testHotkey,
		StartHidden: true,
		Instance:    fmt.Sprintf("test-%d-%s", windows.GetCurrentProcessId(), strings.ReplaceAll(t.Name(), "/", "-")),
		Connect:     func() (bridge.Agent, error) { return nil, errors.New("no agent in this test") },
		LoaderPath:  loader,
		UserDataDir: t.TempDir(),
	}
}

func start(t *testing.T, cfg Config) *App {
	t.Helper()
	a, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.Quit()
		if err := a.Wait(); err != nil {
			t.Errorf("Wait: %v", err)
		}
	})
	return a
}

func eventually(cond func() bool) bool {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return true
		}
	}
	return cond()
}

func TestSingleInstance(t *testing.T) {
	cfg := testConfig(t)
	a := start(t, cfg)
	cfg2 := cfg
	cfg2.UserDataDir = t.TempDir()
	if b, err := Start(cfg2); !errors.Is(err, ErrAlreadyRunning) {
		if b != nil {
			b.Quit()
			b.Wait()
		}
		t.Fatalf("second Start = %v, want ErrAlreadyRunning", err)
	}
	if !eventually(func() bool { return a.showCount() == 1 }) {
		t.Fatalf("first instance got %d show messages, want 1", a.showCount())
	}
}

func TestHotkeyTaken(t *testing.T) {
	// Hold the hotkey on a thread of our own for the length of the test.
	held, release := make(chan error), make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		mods, vk, err := parseHotkey(testHotkey)
		if err != nil {
			held <- err
			return
		}
		if r, _, e := procRegisterHotKey.Call(0, 0x7000, uintptr(mods), uintptr(vk)); r == 0 {
			held <- e
			return
		}
		held <- nil
		<-release
		procUnregisterHotKey.Call(0, 0x7000)
	}()
	if err := <-held; err != nil {
		t.Fatalf("pre-register: %v", err)
	}
	defer close(release)
	a := start(t, testConfig(t))
	if !containsNote(a.Notes(), "the shortcut is used by another program") {
		t.Fatalf("Notes = %q", a.Notes())
	}
}

func TestHotkeyFree(t *testing.T) {
	a := start(t, testConfig(t))
	if containsNote(a.Notes(), "shortcut") {
		t.Fatalf("Notes = %q", a.Notes())
	}
}

func TestCaptureAffinity(t *testing.T) {
	a := start(t, testConfig(t))
	for name, h := range map[string]windows.HWND{"main": a.main, "quick": a.quick} {
		var aff uint32
		if r, _, err := procGetWindowDisplayAffinity.Call(uintptr(h), uintptr(unsafe.Pointer(&aff))); r == 0 {
			t.Fatalf("%s: GetWindowDisplayAffinity: %v", name, err)
		}
		if aff != wdaExcludeFromCapture {
			t.Fatalf("%s window affinity = %#x, want 0x11", name, aff)
		}
	}
	if len(a.Notes()) != 0 && containsNote(a.Notes(), "capture") {
		t.Fatalf("Notes = %q", a.Notes())
	}
}

func containsNote(notes []string, s string) bool {
	for _, n := range notes {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}
