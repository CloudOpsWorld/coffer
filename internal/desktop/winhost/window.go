//go:build windows

package winhost

import (
	"fmt"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ClassName is the main window's class; a second launch finds the first
// instance by it.
const ClassName = "CofferDesktop"

var (
	windowsMu sync.Mutex
	appsByWnd = map[windows.HWND]*App{}
	classes   = map[string]bool{}

	wndProc = syscall.NewCallback(func(h windows.HWND, m uint32, w, l uintptr) uintptr {
		windowsMu.Lock()
		a := appsByWnd[h]
		windowsMu.Unlock()
		if a != nil {
			if r, handled := a.handle(h, m, w, l); handled {
				return r
			}
		}
		r, _, _ := procDefWindowProcW.Call(uintptr(h), uintptr(m), w, l)
		return r
	})
)

func forgetWindow(h windows.HWND) {
	windowsMu.Lock()
	delete(appsByWnd, h)
	windowsMu.Unlock()
}

// registerClass registers a window class once per process.
func registerClass(name string) error {
	windowsMu.Lock()
	defer windowsMu.Unlock()
	if classes[name] {
		return nil
	}
	icon, _, _ := procLoadIconW.Call(0, idiApplication)
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
	wc := wndClassEx{
		wndProc:   wndProc,
		icon:      windows.Handle(icon),
		iconSm:    windows.Handle(icon),
		cursor:    windows.Handle(cursor),
		className: utf16(name),
	}
	wc.size = uint32(unsafe.Sizeof(wc))
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 && err != windows.ERROR_CLASS_ALREADY_EXISTS {
		return fmt.Errorf("coffer-desktop: register window class: %w", err)
	}
	classes[name] = true
	return nil
}

func (a *App) mainClass() string  { return ClassName + a.suffix() }
func (a *App) quickClass() string { return ClassName + "Quick" + a.suffix() }

func (a *App) createWindows() error {
	for _, c := range []string{a.mainClass(), a.quickClass()} {
		if err := registerClass(c); err != nil {
			return err
		}
	}
	const (
		wsOverlappedWindow = 0x00CF0000
		wsPopup            = 0x80000000
		wsExToolWindow     = 0x00000080
		wsExTopmost        = 0x00000008
		cwUseDefault       = 0x80000000
	)
	create := func(exStyle, style uintptr, class, title string, w, h int32) (windows.HWND, error) {
		r, _, err := procCreateWindowExW.Call(exStyle, uintptr(unsafe.Pointer(utf16(class))), uintptr(unsafe.Pointer(utf16(title))),
			style, cwUseDefault, cwUseDefault, uintptr(w), uintptr(h), 0, 0, 0, 0)
		if r == 0 {
			return 0, fmt.Errorf("coffer-desktop: create window: %w", err)
		}
		hw := windows.HWND(r)
		windowsMu.Lock()
		appsByWnd[hw] = a
		windowsMu.Unlock()
		return hw, nil
	}
	var err error
	if a.main, err = create(0, wsOverlappedWindow, a.mainClass(), "coffer", 1100, 720); err != nil {
		return err
	}
	// The quick-access window: borderless, topmost, no taskbar button;
	// hidden until the hotkey.
	if a.quick, err = create(wsExToolWindow|wsExTopmost, wsPopup, a.quickClass(), "coffer quick access", quickW, quickH); err != nil {
		return err
	}
	return nil
}

// handle is the window procedure of both windows.
func (a *App) handle(h windows.HWND, m uint32, w, l uintptr) (uintptr, bool) {
	switch {
	case m == wmAppRun:
		a.runQueued()
	case m == wmAppQuit:
		procPostQuitMessage.Call(0)
	case m == wmClose:
		procShowWindow.Call(uintptr(h), swHide) // closing hides; Quit is in the tray
	case m == wmSize && h == a.main:
		if a.view != nil {
			a.view.Resize(clientRect(h))
		}
	case m == wmSize && h == a.quick:
		if a.quickView != nil {
			a.quickView.Resize(clientRect(h))
		}
	case m == wmActivate && h == a.quick:
		if w&0xFFFF == 0 { // WA_INACTIVE: the person went elsewhere
			a.hideQuick()
		}
		return 0, false
	case m == wmPaint && h == a.quick:
		if a.onQuickPaint != nil {
			a.onQuickPaint()
		}
		return 0, false // DefWindowProc validates
	case m == wmHotkey:
		a.quickAccess()
	case m == wmAppTray:
		a.onTray(l)
	case m == wmWTSSessionChange:
		if w == wtsSessionLock {
			a.onSessionLock()
		}
	case m == a.showMsg && a.showMsg != 0:
		a.mu.Lock()
		a.shows++
		a.mu.Unlock()
		a.showMain()
	case m == a.taskbarMsg && a.taskbarMsg != 0:
		a.addTray() // Explorer restarted: the icon is gone
	default:
		return 0, false
	}
	return 0, true
}

// showMain shows, raises and focuses the main window.
func (a *App) showMain() {
	procShowWindow.Call(uintptr(a.main), swShow)
	procSetForegroundWindow.Call(uintptr(a.main))
	if a.view != nil {
		a.view.Focus()
	}
}

// bringToFront shows the main window for a one-use unlock request:
// restored if minimised, raised and focused. Windows may refuse the focus
// to a background process; the taskbar button then flashes until the
// person comes to it (best effort, ruling P2-12).
func (a *App) bringToFront() {
	if isIconic(a.main) {
		procShowWindow.Call(uintptr(a.main), swRestore)
	} else {
		procShowWindow.Call(uintptr(a.main), swShow)
	}
	if r, _, _ := procSetForegroundWindow.Call(uintptr(a.main)); r == 0 {
		fi := flashWInfo{hwnd: a.main, flags: flashwAll | flashwTimerNoFG}
		fi.size = uint32(unsafe.Sizeof(fi))
		procFlashWindowEx.Call(uintptr(unsafe.Pointer(&fi)))
	}
	if a.view != nil {
		a.view.Focus()
	}
}

func isIconic(h windows.HWND) bool {
	r, _, _ := procIsIconic.Call(uintptr(h))
	return r != 0
}

// flashWInfo is FLASHWINFO.
type flashWInfo struct {
	size    uint32
	hwnd    windows.HWND
	flags   uint32
	count   uint32
	timeout uint32
}

const (
	flashwAll       = 0x3 // FLASHW_ALL: caption and taskbar button
	flashwTimerNoFG = 0xc // FLASHW_TIMERNOFG: until the window comes to the foreground
)

var dpiOnce sync.Once

// setDPIAware makes the process per-monitor DPI aware (v2), once.
func setDPIAware() {
	dpiOnce.Do(func() {
		if procSetProcessDpiAwarenessContext.Find() == nil {
			const perMonitorAwareV2 = ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
			procSetProcessDpiAwarenessContext.Call(perMonitorAwareV2)
		}
	})
}
