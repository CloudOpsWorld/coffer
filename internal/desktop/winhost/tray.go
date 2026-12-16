//go:build windows

package winhost

import (
	"io"
	"unsafe"

	"golang.org/x/sys/windows"
)

type notifyIconData struct {
	cbSize           uint32
	hWnd             windows.HWND
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            windows.Handle
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     windows.Handle
}

const (
	nimAdd     = 0
	nimDelete  = 2
	nifMessage = 0x1
	nifIcon    = 0x2
	nifTip     = 0x4
	trayID     = 1

	menuOpen  = 1
	menuQuick = 2
	menuLock  = 3
	menuQuit  = 4
)

func (a *App) trayData() notifyIconData {
	d := notifyIconData{hWnd: a.main, uID: trayID, uFlags: nifMessage | nifIcon | nifTip, uCallbackMessage: wmAppTray}
	d.cbSize = uint32(unsafe.Sizeof(d))
	icon, _, _ := procLoadIconW.Call(0, idiApplication)
	d.hIcon = windows.Handle(icon)
	copy(d.szTip[:len(d.szTip)-1], windows.StringToUTF16("coffer"))
	return d
}

// addTray adds the tray icon; Status says so if it cannot.
func (a *App) addTray() {
	d := a.trayData()
	if r, _, _ := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&d))); r == 0 {
		a.setNote("tray", "the tray icon could not be added")
		return
	}
	a.trayOK = true
	a.setNote("tray", "")
}

func (a *App) removeTray() {
	if a.trayOK {
		d := a.trayData()
		procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&d)))
		a.trayOK = false
	}
}

// onTray handles a tray icon mouse event (lParam: the mouse message).
func (a *App) onTray(l uintptr) {
	switch uint32(l) {
	case wmLButtonUp, wmLButtonDblClk:
		a.showMain()
	case wmRButtonUp, wmContextMenu:
		a.trayMenu()
	}
}

func (a *App) trayMenu() {
	m, _, _ := procCreatePopupMenu.Call()
	if m == 0 {
		return
	}
	defer procDestroyMenu.Call(m)
	const mfString, mfSeparator = 0x0, 0x800
	for _, it := range []struct {
		id    uintptr
		label string
	}{{menuOpen, "Open coffer"}, {menuQuick, "Quick access"}, {menuLock, "Lock now"}, {0, ""}, {menuQuit, "Quit"}} {
		if it.id == 0 {
			procAppendMenuW.Call(m, mfSeparator, 0, 0)
			continue
		}
		procAppendMenuW.Call(m, mfString, it.id, uintptr(unsafe.Pointer(utf16(it.label))))
	}
	var pt struct{ x, y int32 }
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(uintptr(a.main)) // so the menu closes when clicking elsewhere
	const tpmReturnCmd, tpmRightButton = 0x100, 0x2
	cmd, _, _ := procTrackPopupMenu.Call(m, tpmReturnCmd|tpmRightButton, uintptr(pt.x), uintptr(pt.y), 0, uintptr(a.main), 0)
	postMessage(a.main, wmNull, 0, 0)
	switch cmd {
	case menuOpen:
		a.showMain()
	case menuQuick:
		a.quickAccess()
	case menuLock:
		a.lockNow()
	case menuQuit:
		a.Quit()
	}
}

// lockNow drops a copied value and the page's data at once (UI thread),
// and locks the agent over a connection of its own.
func (a *App) lockNow() {
	a.clearClipboard()
	a.dropPage()
	// Its own connection: never queued behind a prompt on the worker, and
	// never dropped from a full queue.
	go func() {
		ag, err := a.cfg.Connect()
		if err == nil {
			err = ag.Lock()
			if c, ok := ag.(io.Closer); ok {
				c.Close()
			}
		}
		if err != nil {
			logf("lock: %v", err)
		}
	}()
}
