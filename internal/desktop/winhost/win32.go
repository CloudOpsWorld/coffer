//go:build windows

package winhost

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	wtsapi32 = windows.NewLazySystemDLL("wtsapi32.dll")
	ole32    = windows.NewLazySystemDLL("ole32.dll")

	procRegisterClassExW              = user32.NewProc("RegisterClassExW")
	procCreateWindowExW               = user32.NewProc("CreateWindowExW")
	procDestroyWindow                 = user32.NewProc("DestroyWindow")
	procDefWindowProcW                = user32.NewProc("DefWindowProcW")
	procShowWindow                    = user32.NewProc("ShowWindow")
	procSetForegroundWindow           = user32.NewProc("SetForegroundWindow")
	procIsIconic                      = user32.NewProc("IsIconic")
	procFlashWindowEx                 = user32.NewProc("FlashWindowEx")
	procGetMessageW                   = user32.NewProc("GetMessageW")
	procTranslateMessage              = user32.NewProc("TranslateMessage")
	procDispatchMessageW              = user32.NewProc("DispatchMessageW")
	procPostMessageW                  = user32.NewProc("PostMessageW")
	procPostQuitMessage               = user32.NewProc("PostQuitMessage")
	procFindWindowW                   = user32.NewProc("FindWindowW")
	procRegisterWindowMessageW        = user32.NewProc("RegisterWindowMessageW")
	procRegisterHotKey                = user32.NewProc("RegisterHotKey")
	procUnregisterHotKey              = user32.NewProc("UnregisterHotKey")
	procSetWindowDisplayAffinity      = user32.NewProc("SetWindowDisplayAffinity")
	procGetWindowDisplayAffinity      = user32.NewProc("GetWindowDisplayAffinity")
	procGetClientRect                 = user32.NewProc("GetClientRect")
	procLoadIconW                     = user32.NewProc("LoadIconW")
	procLoadCursorW                   = user32.NewProc("LoadCursorW")
	procCreatePopupMenu               = user32.NewProc("CreatePopupMenu")
	procAppendMenuW                   = user32.NewProc("AppendMenuW")
	procTrackPopupMenu                = user32.NewProc("TrackPopupMenu")
	procDestroyMenu                   = user32.NewProc("DestroyMenu")
	procGetCursorPos                  = user32.NewProc("GetCursorPos")
	procSetProcessDpiAwarenessContext = user32.NewProc("SetProcessDpiAwarenessContext")
	procIsWindowVisible               = user32.NewProc("IsWindowVisible")
	procMessageBoxW                   = user32.NewProc("MessageBoxW")
	procSetWindowPos                  = user32.NewProc("SetWindowPos")
	procMonitorFromWindow             = user32.NewProc("MonitorFromWindow")
	procGetMonitorInfoW               = user32.NewProc("GetMonitorInfoW")
	procGetForegroundWindow           = user32.NewProc("GetForegroundWindow")
	procGetDpiForWindow               = user32.NewProc("GetDpiForWindow")

	procShellNotifyIconW = shell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW    = shell32.NewProc("ShellExecuteW")

	procWTSRegisterSessionNotification   = wtsapi32.NewProc("WTSRegisterSessionNotification")
	procWTSUnRegisterSessionNotification = wtsapi32.NewProc("WTSUnRegisterSessionNotification")

	procCoInitializeEx   = ole32.NewProc("CoInitializeEx")
	procCoCreateInstance = ole32.NewProc("CoCreateInstance")
	procCoTaskMemFree    = ole32.NewProc("CoTaskMemFree")
)

const (
	wmNull                = 0x0000
	wmSize                = 0x0005
	wmActivate            = 0x0006
	wmPaint               = 0x000F
	wmClose               = 0x0010
	wmHotkey              = 0x0312
	wmWTSSessionChange    = 0x02B1
	wmLButtonUp           = 0x0202
	wmLButtonDblClk       = 0x0203
	wmRButtonUp           = 0x0205
	wmContextMenu         = 0x007B
	wmApp                 = 0x8000
	wmAppRun              = wmApp + 1 // run queued UI-thread functions
	wmAppQuit             = wmApp + 2
	wmAppTray             = wmApp + 3 // tray icon callback
	wtsSessionLock        = 0x7
	swHide                = 0
	swShow                = 5
	swShowNormal          = 1
	swRestore             = 9
	wdaNone               = 0x0
	wdaExcludeFromCapture = 0x11
	idiApplication        = 32512
	idcArrow              = 32512
)

type msg struct {
	hwnd    windows.HWND
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
	private uint32
}

type wndClassEx struct {
	size, style                uint32
	wndProc                    uintptr
	clsExtra, wndExtra         int32
	instance, icon, cursor, bg windows.Handle
	menuName, className        *uint16
	iconSm                     windows.Handle
}

func utf16(s string) *uint16 {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		p, _ = windows.UTF16PtrFromString("")
	}
	return p
}

func postMessage(h windows.HWND, m uint32, w, l uintptr) bool {
	r, _, _ := procPostMessageW.Call(uintptr(h), uintptr(m), w, l)
	return r != 0
}

func registerWindowMessage(name string) uint32 {
	r, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(utf16(name))))
	return uint32(r)
}

func clientRect(h windows.HWND) windows.Rect {
	var r windows.Rect
	procGetClientRect.Call(uintptr(h), uintptr(unsafe.Pointer(&r)))
	return r
}

// comCall invokes method i of the COM object obj (see webview2.call).
//
//go:uintptrescapes
func comCall(obj unsafe.Pointer, i int, args ...uintptr) uintptr {
	vtbl := *(*unsafe.Pointer)(obj)
	fn := *(*uintptr)(unsafe.Add(vtbl, uintptr(i)*unsafe.Sizeof(uintptr(0))))
	all := append([]uintptr{uintptr(obj)}, args...)
	r, _, _ := syscall.SyscallN(fn, all...)
	return r
}

func comRelease(obj unsafe.Pointer) {
	if obj != nil {
		comCall(obj, 2)
	}
}

func unsafeMsg(m *msg) unsafe.Pointer { return unsafe.Pointer(m) }
