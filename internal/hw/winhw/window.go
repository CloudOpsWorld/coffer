//go:build windows

package winhw

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The owner window of a Windows Hello prompt.
//
// NCRYPT_WINDOW_HANDLE_PROPERTY must name a parent window, and the KSP is
// asked not to show UI without one. An auto-started agent has no console
// and no window, so each prompt gets its own window: created on a goroutine
// locked to its OS thread (a window belongs to the thread that created it,
// and that thread must pump its messages), shown as a zero-size tool window
// (a window that was never shown cannot become the foreground window), then
// SetForegroundWindow. The Windows Hello UI, which runs in another process,
// is owned by that window. coffer does not call
// AllowSetForegroundWindow(ASFW_ANY): that would let every process on the
// desktop take the foreground while the user expects the Hello dialog
// (audit E-05).
//
// Windows only lets a process take the foreground in narrow cases
// (Microsoft Learn, SetForegroundWindow remarks): e.g. it is the
// foreground process, was started by it, received the last input event,
// or was granted the right with AllowSetForegroundWindow by a process that
// has it. A detached agent qualifies only through that grant, so the coffer
// client (the process the user just typed into) calls
// AllowSetForegroundWindow(<agent pid>) before each request (see
// internal/agent/foreground_windows.go). If the grant is missing or was
// lost (the user typed elsewhere meanwhile), SetForegroundWindow fails and
// Windows shows the prompt without focus, flashing its taskbar button.
//
// Thread. The goroutine never unlocks its OS thread: a thread that owned a
// window keeps a USER message queue, so it ends with the goroutine instead
// of going back to the scheduler (audit E-09). It keeps a handle to itself
// open until the window is released, so its thread ID cannot be reused
// while coffer may still post WM_QUIT to it (audit E-07).

var (
	user32                  = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassExW    = user32.NewProc("RegisterClassExW")
	procCreateWindowExW     = user32.NewProc("CreateWindowExW")
	procDestroyWindow       = user32.NewProc("DestroyWindow")
	procShowWindow          = user32.NewProc("ShowWindow")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procGetMessageW         = user32.NewProc("GetMessageW")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procDispatchMessageW    = user32.NewProc("DispatchMessageW")
	procPostThreadMessageW  = user32.NewProc("PostThreadMessageW")
	procDefWindowProcW      = user32.NewProc("DefWindowProcW")
	procGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
)

const (
	ownerClassName = "CofferHelloPromptOwner"
	wsPopup        = 0x80000000
	wsExToolWindow = 0x00000080
	wsExTopmost    = 0x00000008
	swShowNormal   = 1
	wmQuit         = 0x0012
	errClassExists = 1410 // ERROR_CLASS_ALREADY_EXISTS

	// releaseWait bounds how long releasing a prompt owner window waits
	// for its thread.
	releaseWait = 5 * time.Second
)

// lastForeground records whether the last owner window became the
// foreground window (diagnostics for the realhw tests).
var lastForeground atomic.Bool

type wndClassEx struct {
	size       uint32
	style      uint32
	wndProc    uintptr
	clsExtra   int32
	wndExtra   int32
	instance   windows.Handle
	icon       windows.Handle
	cursor     windows.Handle
	background windows.Handle
	menuName   *uint16
	className  *uint16
	iconSm     windows.Handle
}

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
	private uint32
}

var (
	classOnce sync.Once
	classErr  error
	classInst windows.Handle
)

// registerOwnerClass registers the window class once. Its window
// procedure is DefWindowProcW itself, so no Go callback is needed.
func registerOwnerClass() error {
	classOnce.Do(func() {
		if err := user32.Load(); err != nil {
			classErr = err
			return
		}
		if err := windows.GetModuleHandleEx(0, nil, &classInst); err != nil {
			classErr = fmt.Errorf("GetModuleHandleEx: %w", err)
			return
		}
		name, _ := windows.UTF16PtrFromString(ownerClassName)
		wc := wndClassEx{wndProc: procDefWindowProcW.Addr(), instance: classInst, className: name}
		wc.size = uint32(unsafe.Sizeof(wc))
		r, _, e := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		if r == 0 && !errors.Is(e, windows.Errno(errClassExists)) {
			classErr = fmt.Errorf("RegisterClassExW: %w", e)
		}
	})
	return classErr
}

// postQuit posts WM_QUIT to thread tid; false if the post failed (the
// thread is gone, or its posted-message queue is full). A variable for the
// tests.
var postQuit = func(tid uint32) bool {
	r, _, _ := procPostThreadMessageW.Call(uintptr(tid), wmQuit, 0, 0)
	return r != 0
}

var (
	errQuitNotTaken   = errors.New("its message queue stays full, so it does not take WM_QUIT")
	errThreadNotEnded = errors.New("it did not stop")
)

// quitThread ends a window thread: it posts WM_QUIT to tid, retrying while
// the post fails (any process on the desktop can fill the thread's posted-
// message queue), until done is closed or wait has passed. It never posts
// once done is closed, and the caller keeps a handle to the thread open
// until quitThread returns, so tid always names that thread (audit E-07).
func quitThread(tid uint32, done <-chan struct{}, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		select {
		case <-done:
			return nil
		default:
		}
		if postQuit(tid) {
			break
		}
		if time.Now().After(deadline) {
			return errQuitNotTaken
		}
		select {
		case <-done:
			return nil
		case <-time.After(20 * time.Millisecond):
		}
	}
	select {
	case <-done:
		return nil
	case <-time.After(time.Until(deadline) + time.Second):
		return errThreadNotEnded
	}
}

// openSelf returns a handle to the calling thread (SYNCHRONIZE): while it
// is open, the thread's ID is not given to another thread.
func openSelf() (windows.Handle, error) {
	h, err := windows.OpenThread(windows.SYNCHRONIZE, false, windows.GetCurrentThreadId())
	if err != nil {
		return 0, fmt.Errorf("OpenThread: %w", err)
	}
	return h, nil
}

// ownerWindowForPrompt creates a prompt owner window on its own locked OS
// thread and returns its HWND and a release func that destroys it and ends
// the thread (idempotent).
func ownerWindowForPrompt() (uintptr, func(), error) {
	if err := registerOwnerClass(); err != nil {
		return 0, nil, err
	}
	type made struct {
		hwnd   uintptr
		tid    uint32
		thread windows.Handle
		err    error
	}
	ch := make(chan made, 1)
	done := make(chan struct{})
	go func() {
		// Never unlocked: the thread exits with the goroutine (audit E-09).
		runtime.LockOSThread()
		defer close(done)
		th, err := openSelf()
		if err != nil {
			ch <- made{err: err}
			return
		}
		cls, _ := windows.UTF16PtrFromString(ownerClassName)
		title, _ := windows.UTF16PtrFromString("coffer")
		// Centre of the primary monitor (SM_CXSCREEN, SM_CYSCREEN), in case
		// the Hello dialog is placed relative to its owner.
		cx, _, _ := procGetSystemMetrics.Call(0)
		cy, _, _ := procGetSystemMetrics.Call(1)
		hwnd, _, e := procCreateWindowExW.Call(wsExToolWindow|wsExTopmost, uintptr(unsafe.Pointer(cls)),
			uintptr(unsafe.Pointer(title)), wsPopup, cx/2, cy/2, 0, 0, 0, 0, uintptr(classInst), 0)
		if hwnd == 0 {
			windows.CloseHandle(th)
			ch <- made{err: fmt.Errorf("CreateWindowExW: %w", e)}
			return
		}
		defer procDestroyWindow.Call(hwnd)
		procShowWindow.Call(hwnd, swShowNormal)
		fg, _, _ := procSetForegroundWindow.Call(hwnd)
		lastForeground.Store(fg != 0)
		ch <- made{hwnd: hwnd, tid: windows.GetCurrentThreadId(), thread: th}
		var m msg
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 { // WM_QUIT or error
				return
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()
	w := <-ch
	if w.err != nil {
		<-done
		return 0, nil, w.err
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			// If the thread does not take WM_QUIT (a flooded queue), its
			// zero-size window stays until the process ends; the handle is
			// closed anyway, since nothing is posted to it any more.
			_ = quitThread(w.tid, done, releaseWait)
			windows.CloseHandle(w.thread)
		})
	}
	return w.hwnd, release, nil
}
