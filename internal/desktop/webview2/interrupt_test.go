//go:build windows && webview2

package webview2

import (
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestInterruptedStartFreesFolder: a quit that arrives while Recreate waits
// for the engine's new controller (the app quitting during a lock's page
// drop) ends the wait; the quit must survive it, and the folder must still
// be let go. An engine answer never taken left the engine's client library,
// in this process, holding a metrics file in the folder until the process
// exited (CI: cleanup "Access is denied" on EBWebView\...\*.pma).
func TestInterruptedStartFreesFolder(t *testing.T) {
	dir := engineDir(t) // its cleanup fails the test if the folder stays held
	rec := &recorder{}
	runOnUI(t, func(hwnd windows.HWND) {
		v, err := New(hwnd, Options{LoaderPath: repoLoader(t), UserDataDir: dir,
			Content: page(`post("loaded")`), StartPath: "index.html", OnMessage: rec.on})
		if err != nil {
			t.Fatal(err)
		}
		quitTaken := false
		defer func() {
			if !quitTaken {
				takeQuit() // the next test may run on this thread
			}
		}()
		if !pumpUntil(rec.has("loaded"), 10*time.Second) {
			v.Close()
			t.Fatal("page did not load")
		}
		procPostQuitMessage.Call(0)
		if err := v.Recreate(); err == nil {
			t.Error("Recreate finished although the thread was quitting")
		}
		// As the app does: its loop takes the quit next and closes the
		// view, dispatching nothing more.
		v.Close()
		if quitTaken = takeQuit(); !quitTaken {
			t.Error("the quit was lost: the app would never end")
		}
	})
}

// takeQuit removes a WM_QUIT left in the thread's queue and says whether
// there was one.
func takeQuit() bool {
	const pmRemove, wmQuit = 1, 0x0012
	var msg [48]byte
	r, _, _ := procPeekMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, wmQuit, wmQuit, pmRemove)
	return r != 0 && *(*uint32)(unsafe.Pointer(&msg[8])) == wmQuit
}
