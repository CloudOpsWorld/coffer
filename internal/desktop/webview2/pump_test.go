//go:build windows

package webview2

import (
	"runtime"
	"testing"
	"time"
	"unsafe"
)

// A quit posted while a nested pump runs (Recreate waiting for the new
// page) must reach the thread's own loop: the pump stops and re-posts it.
func TestPumpKeepsQuit(t *testing.T) {
	done := make(chan string, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		postQuit := user32.NewProc("PostQuitMessage")
		getMessage := user32.NewProc("GetMessageW")
		postQuit.Call(7)
		t0 := time.Now()
		if pumpUntil(func() bool { return false }, 2*time.Second) {
			done <- "pump reported done"
			return
		}
		if time.Since(t0) > time.Second {
			done <- "pump ran to its timeout instead of stopping at the quit"
			return
		}
		var msg [48]byte
		ch := make(chan uintptr, 1)
		timer := time.AfterFunc(time.Second, func() { ch <- 99 })
		defer timer.Stop()
		r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if r != 0 {
			done <- "the thread's loop got a message, not the quit"
			return
		}
		if code := *(*uintptr)(unsafe.Pointer(&msg[16])); code != 7 {
			done <- "quit code lost"
			return
		}
		done <- ""
	}()
	select {
	case msg := <-done:
		if msg != "" {
			t.Fatal(msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the quit was swallowed: the thread's loop never saw it")
	}
}
