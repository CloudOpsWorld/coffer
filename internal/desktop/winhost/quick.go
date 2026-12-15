//go:build windows

package winhost

import (
	"encoding/json"
	"unsafe"

	"golang.org/x/sys/windows"

	"coffer/internal/desktop/bridge"
)

// Quick access (desktop spec §7.5): a borderless, topmost, capture-excluded
// window with its own page at index.html#quick, created hidden at start,
// shown on the hotkey centred on the active monitor, hidden on Esc, on
// losing focus and after a copy (the page asks with quick-hide).

// Quick window size in 96-DPI pixels.
const quickW, quickH = 640, 420

// quickAccess shows the quick window on the monitor the person is using.
// UI thread.
func (a *App) quickAccess() {
	if a.quickView == nil {
		a.showMain() // no quick page (it failed to start): the main window
		return
	}
	fg, _, _ := procGetForegroundWindow.Call()
	const monitorDefaultToNearest = 2
	mon, _, _ := procMonitorFromWindow.Call(fg, monitorDefaultToNearest)
	mi := monitorInfo{}
	mi.size = uint32(unsafe.Sizeof(mi))
	procGetMonitorInfoW.Call(mon, uintptr(unsafe.Pointer(&mi)))
	dpi, _, _ := procGetDpiForWindow.Call(uintptr(a.quick))
	if dpi == 0 {
		dpi = 96
	}
	w, h := int32(quickW*dpi/96), int32(quickH*dpi/96)
	wa := mi.work
	x := wa.Left + (wa.Right-wa.Left-w)/2
	y := wa.Top + (wa.Bottom-wa.Top-h)/3 // a little above centre
	const hwndTopmost = ^uintptr(0)      // (HWND)-1
	const swpShowWindow = 0x0040
	procSetWindowPos.Call(uintptr(a.quick), hwndTopmost, uintptr(x), uintptr(y), uintptr(w), uintptr(h), swpShowWindow)
	procSetForegroundWindow.Call(uintptr(a.quick))
	a.quickView.Resize(clientRect(a.quick))
	a.quickView.Focus()
	a.quickView.Post([]byte(`{"event":"quick-show"}`))
}

// hideQuick hides the quick window. UI thread.
func (a *App) hideQuick() {
	procShowWindow.Call(uintptr(a.quick), swHide)
}

type monitorInfo struct {
	size  uint32
	mon   windows.Rect
	work  windows.Rect
	flags uint32
}

// hostAction is a request of the quick page the host answers itself, never
// the bridge: quick-hide hides the window, quick-open shows the main one.
func hostAction(msg []byte) (id uint32, action string, ok bool) {
	var head struct {
		ID     uint32 `json:"id"`
		Action string `json:"action"`
	}
	if json.Unmarshal(msg, &head) != nil {
		return 0, "", false
	}
	switch head.Action {
	case "quick-hide", "quick-open":
		return head.ID, head.Action, true
	}
	return 0, "", false
}

// onQuickMessage receives a message of the quick page on the UI thread.
func (a *App) onQuickMessage(msg []byte, source string) {
	if id, action, ok := hostAction(msg); ok {
		if action == "quick-open" {
			a.hideQuick()
			a.showMain()
		} else {
			a.hideQuick()
		}
		if out, err := json.Marshal(bridge.Reply{ID: id, OK: true}); err == nil && a.quickView != nil {
			a.quickView.Post(out)
		}
		return
	}
	a.enqueueMessage(msg, source, true)
}
