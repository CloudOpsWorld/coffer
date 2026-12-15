//go:build windows && webview2

package webview2

import (
	"runtime"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
)

type wndClassEx struct {
	size, style                uint32
	wndProc                    uintptr
	clsExtra, wndExtra         int32
	instance, icon, cursor, bg windows.Handle
	menuName, className        *uint16
	iconSm                     windows.Handle
}

var testClass = func() *uint16 {
	name, _ := windows.UTF16PtrFromString("CofferWebView2Test")
	wc := wndClassEx{
		wndProc:   syscall.NewCallback(func(h, m, w, l uintptr) uintptr { r, _, _ := procDefWindowProcW.Call(h, m, w, l); return r }),
		className: name,
	}
	wc.size = uint32(unsafe.Sizeof(wc))
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	return name
}()

// runOnUI runs f on a locked OS thread that owns a fresh 800x600 window
// (not shown: WebView2 renders into hidden parents too).
func runOnUI(t *testing.T, f func(hwnd windows.HWND)) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		const wsOverlappedWindow, wsVisible = 0x00CF0000, 0x10000000
		h, _, err := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(testClass)), 0, wsOverlappedWindow|wsVisible,
			0, 0, 800, 600, 0, 0, 0, 0)
		if h == 0 {
			t.Errorf("CreateWindowEx: %v", err)
			return
		}
		defer procDestroyWindow.Call(h)
		f(windows.HWND(h))
	}()
	<-done
}
