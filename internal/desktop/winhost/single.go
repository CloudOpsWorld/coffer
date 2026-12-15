//go:build windows

package winhost

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// claimInstance takes the per-user single-instance mutex
// Local\coffer-desktop-<user SID>. If another instance holds it, that
// instance's window is told to show itself and ErrAlreadyRunning returned.
func (a *App) claimInstance() error {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("coffer-desktop: user: %w", err)
	}
	name := `Local\coffer-desktop-` + tu.User.Sid.String() + a.suffix()
	h, err := windows.CreateMutex(nil, false, utf16(name))
	if err == windows.ERROR_ALREADY_EXISTS {
		windows.CloseHandle(h)
		a.signalFirst()
		return ErrAlreadyRunning
	}
	if err != nil {
		return fmt.Errorf("coffer-desktop: single-instance mutex: %w", err)
	}
	a.mutex = h
	return nil
}

// signalFirst asks the running instance to show its window, and lets it
// take the foreground.
func (a *App) signalFirst() {
	r, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(utf16(a.mainClass()))), 0)
	if r == 0 {
		return
	}
	var pid uint32
	windows.GetWindowThreadProcessId(windows.HWND(r), &pid)
	allowSetForeground(pid)
	postMessage(windows.HWND(r), registerWindowMessage("coffer-desktop-show"+a.suffix()), 0, 0)
}

var procAllowSetForegroundWindow = user32.NewProc("AllowSetForegroundWindow")

func allowSetForeground(pid uint32) {
	if pid != 0 {
		procAllowSetForegroundWindow.Call(uintptr(pid))
	}
}
