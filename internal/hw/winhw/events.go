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

// Lock events: the agent re-locks when the session locks or the machine
// is about to sleep.
//
// Window type. The brief asked for a message-only window, but "A
// message-only window ... does not receive broadcast messages" (Microsoft
// Learn, Window Features, "Message-Only Windows"), and WM_POWERBROADCAST is
// broadcast to top-level windows. So the watcher is a hidden top-level
// window (WS_POPUP | WS_EX_TOOLWINDOW, never shown: no taskbar button, not
// visible). Session notifications are not broadcasts:
// WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) sends
// WM_WTSSESSION_CHANGE to that window directly.
//
// Sleep. On Modern Standby machines the Desktop Activity Moderator only
// delivers WM_POWERBROADCAST/PBT_APMSUSPEND to desktop apps that opted in
// with RegisterSuspendResumeNotification(hwnd, DEVICE_NOTIFY_WINDOW_HANDLE)
// (Microsoft Learn, "Desktop Activity Moderator", Solution), so the window
// registers that too. Where both the broadcast and the registration arrive
// the duplicate "sleep" is coalesced by the channel. A machine that enters
// connected standby without a suspend sends no PBT_APMSUSPEND at all; the
// session lock that normally accompanies screen-off is then the signal.
//
// Thread. A window belongs to the thread that created it and that thread
// must pump its messages, so each watcher owns a goroutine locked to its OS
// thread for life (the thread is never unlocked, so it ends with the
// goroutine and its message queue is never reused). The window procedure
// runs only on that thread; it never blocks on the consumer: events go into
// a small buffered channel and are dropped when it is full (one pending
// lock is enough to re-lock).
//
// Spoofing. Any process on the same desktop at the same or higher
// integrity can post look-alike messages to the window. The worst it can
// do is cause a re-lock (fail safe), or close the window, which closes the
// channel visibly rather than silencing it.

// Lock events (the same strings as linuxhw).
const (
	EventScreenLock = "screen-lock"
	EventSleep      = "sleep"
)

const (
	eventClassName = "CofferLockEvents"
	eventQueue     = 4

	wmDestroy          = 0x0002
	wmNCDestroy        = 0x0082
	wmTimer            = 0x0113
	wmPowerBroadcast   = 0x0218 // WM_POWERBROADCAST
	wmWTSSessionChange = 0x02B1 // WM_WTSSESSION_CHANGE
	pbtAPMSuspend      = 0x4    // PBT_APMSUSPEND
	wtsSessionLock     = 0x7    // WTS_SESSION_LOCK
	wtsSessionUnlock   = 0x8    // WTS_SESSION_UNLOCK

	notifyForThisSession     = 0 // NOTIFY_FOR_THIS_SESSION
	deviceNotifyWindowHandle = 0 // DEVICE_NOTIFY_WINDOW_HANDLE

	// WTSRegisterSessionNotification fails with RPC_S_INVALID_BINDING
	// when called before Remote Desktop Services is up (Microsoft Learn,
	// WTSRegisterSessionNotification remarks), which an agent started at
	// logon can hit; the window thread retries once a second.
	rpcSInvalidBinding = 1702
	wtsRetryTimer      = 1
	wtsRetryMillis     = 1000
	wtsRetryMax        = 120
)

var (
	wtsapi32                                = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSRegisterSessionNotification      = wtsapi32.NewProc("WTSRegisterSessionNotification")
	procWTSUnRegisterSessionNotification    = wtsapi32.NewProc("WTSUnRegisterSessionNotification")
	procRegisterSuspendResumeNotification   = user32.NewProc("RegisterSuspendResumeNotification")
	procUnregisterSuspendResumeNotification = user32.NewProc("UnregisterSuspendResumeNotification")
	procSendMessageW                        = user32.NewProc("SendMessageW")
	procPostQuitMessage                     = user32.NewProc("PostQuitMessage")
	procIsWindow                            = user32.NewProc("IsWindow")
	procSetTimer                            = user32.NewProc("SetTimer")
	procKillTimer                           = user32.NewProc("KillTimer")
)

// decodeEvent maps a window message to a lock event ("" for none).
func decodeEvent(msg uint32, wParam uintptr) string {
	switch {
	case msg == wmWTSSessionChange && wParam == wtsSessionLock:
		return EventScreenLock
	case msg == wmPowerBroadcast && wParam == pbtAPMSuspend:
		return EventSleep
	}
	return ""
}

// EventWatch is a running lock-event watcher.
type EventWatch struct {
	ch     chan string
	hwnd   uintptr
	tid    uint32
	thread windows.Handle // the window thread, open until Close (audit E-07)
	done   chan struct{}
	once   sync.Once
	closed sync.Once // closes thread

	closing atomic.Bool
	err     atomic.Pointer[error] // why the watcher stopped on its own

	// Owned by the window thread.
	wtsOK    bool
	wtsTries int
	suspend  uintptr // HPOWERNOTIFY
}

// LockEvents starts a watcher for the life of the process and returns its
// channel: EventScreenLock on WTS_SESSION_LOCK of this session, EventSleep
// on PBT_APMSUSPEND. Use WatchLockEvents for a watcher that can be closed.
func LockEvents() (<-chan string, error) {
	w, err := WatchLockEvents()
	if err != nil {
		return nil, err
	}
	return w.C(), nil
}

// C returns the event channel. It is closed when the watcher stops
// (Close, or the window was destroyed by someone else; see Err).
func (w *EventWatch) C() <-chan string { return w.ch }

// Err reports why the watcher stopped on its own (nil while running or
// after Close).
func (w *EventWatch) Err() error {
	if e := w.err.Load(); e != nil {
		return *e
	}
	return nil
}

// closeWait bounds how long Close waits for the window thread.
const closeWait = 5 * time.Second

// Close unregisters the notifications, destroys the window, ends the
// window thread and closes the channel. It is idempotent.
//
// PostThreadMessageW fails while the thread's posted-message queue is
// full (any process on the desktop can flood it), so the WM_QUIT is
// retried, and Close gives up after closeWait with an error rather than
// hang the agent's exit (the thread then ends with the process). Nothing
// is posted once the thread has ended, and the watcher holds a handle to
// its thread until then, so the WM_QUIT never reaches a thread that reused
// the ID (audit E-07).
func (w *EventWatch) Close() error {
	w.once.Do(func() { w.closing.Store(true) })
	switch err := quitThread(w.tid, w.done, closeWait); err {
	case nil:
		w.closed.Do(func() { windows.CloseHandle(w.thread) })
		return nil
	case errQuitNotTaken:
		return errors.New("winhw: the lock-event window thread does not take WM_QUIT (its message queue stays full)")
	default:
		return errors.New("winhw: the lock-event window thread did not stop")
	}
}

// InjectForTest delivers a synthetic window message to the watcher window
// (synchronously, through SendMessageW), as if Windows had sent it. It is
// the test hook for the message decoding; any same-desktop process can do
// the same with SendMessage, and the worst outcome is a re-lock.
func (w *EventWatch) InjectForTest(msg uint32, wParam, lParam uintptr) error {
	select {
	case <-w.done:
		return errors.New("winhw: lock-event watcher is closed")
	default:
	}
	if r, _, _ := procIsWindow.Call(w.hwnd); r == 0 {
		return errors.New("winhw: lock-event window is gone")
	}
	procSendMessageW.Call(w.hwnd, uintptr(msg), wParam, lParam)
	return nil
}

func (w *EventWatch) emit(ev string) {
	select {
	case w.ch <- ev:
	default: // a re-lock is already pending
	}
}

func (w *EventWatch) fail(err error) {
	if !w.closing.Load() {
		w.err.CompareAndSwap(nil, &err)
	}
}

// Window routing: the window procedure is one process-wide callback
// (windows.NewCallback callbacks are never freed and their number is
// capped), so it finds its watcher by HWND.
var (
	watchMu      sync.Mutex
	watchers     = map[uintptr]*EventWatch{}
	eventClassMu sync.Mutex
	eventClassOK bool
	eventInst    windows.Handle
)

func lookupWatcher(hwnd uintptr) *EventWatch {
	watchMu.Lock()
	defer watchMu.Unlock()
	return watchers[hwnd]
}

func registerEventClass() error {
	eventClassMu.Lock()
	defer eventClassMu.Unlock()
	if eventClassOK {
		return nil
	}
	if err := user32.Load(); err != nil {
		return err
	}
	if err := wtsapi32.Load(); err != nil {
		return err
	}
	if err := windows.GetModuleHandleEx(0, nil, &eventInst); err != nil {
		return fmt.Errorf("GetModuleHandleEx: %w", err)
	}
	name, _ := windows.UTF16PtrFromString(eventClassName)
	wc := wndClassEx{wndProc: windows.NewCallback(eventWndProc), instance: eventInst, className: name}
	wc.size = uint32(unsafe.Sizeof(wc))
	r, _, e := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	if r == 0 && !errors.Is(e, windows.Errno(errClassExists)) {
		return fmt.Errorf("RegisterClassExW: %w", e)
	}
	eventClassOK = true
	return nil
}

func eventWndProc(hwnd, umsg, wParam, lParam uintptr) uintptr {
	m := uint32(umsg) // UINT: the upper half of the register is undefined
	if w := lookupWatcher(hwnd); w != nil {
		switch m {
		case wmWTSSessionChange:
			if ev := decodeEvent(m, wParam); ev != "" {
				w.emit(ev)
			}
			return 0
		case wmPowerBroadcast:
			if ev := decodeEvent(m, wParam); ev != "" {
				w.emit(ev)
			}
			return 1 // TRUE
		case wmTimer:
			if wParam == wtsRetryTimer {
				w.retryWTS(hwnd)
				return 0
			}
		case wmDestroy:
			w.unregister(hwnd)
			if !w.closing.Load() {
				w.fail(errors.New("winhw: the lock-event window was closed"))
			}
			procPostQuitMessage.Call(0)
			return 0
		case wmNCDestroy:
			watchMu.Lock()
			delete(watchers, hwnd)
			watchMu.Unlock()
		}
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, umsg, wParam, lParam)
	return r
}

// registerWTS asks for this session's WTS notifications. It returns
// retry=true when Remote Desktop Services is not up yet.
func (w *EventWatch) registerWTS(hwnd uintptr) (retry bool, err error) {
	r, _, e := procWTSRegisterSessionNotification.Call(hwnd, notifyForThisSession)
	if r != 0 {
		w.wtsOK = true
		return false, nil
	}
	if errors.Is(e, windows.Errno(rpcSInvalidBinding)) {
		return true, nil
	}
	return false, fmt.Errorf("WTSRegisterSessionNotification: %w", e)
}

// retryWTS runs on WM_TIMER while the session service was not ready.
func (w *EventWatch) retryWTS(hwnd uintptr) {
	w.wtsTries++
	retry, err := w.registerWTS(hwnd)
	if !retry || w.wtsTries >= wtsRetryMax {
		procKillTimer.Call(hwnd, wtsRetryTimer)
	}
	if err == nil && retry && w.wtsTries >= wtsRetryMax {
		err = errors.New("WTSRegisterSessionNotification: Remote Desktop Services did not start")
	}
	if err != nil {
		// Stop visibly (the channel closes) rather than run without
		// screen-lock events.
		w.fail(fmt.Errorf("winhw: %w", err))
		procDestroyWindow.Call(hwnd)
	}
}

// unregister undoes the registrations (window thread, window still valid).
func (w *EventWatch) unregister(hwnd uintptr) {
	if w.wtsOK {
		procWTSUnRegisterSessionNotification.Call(hwnd)
		w.wtsOK = false
	}
	if w.suspend != 0 {
		procUnregisterSuspendResumeNotification.Call(w.suspend)
		w.suspend = 0
	}
	procKillTimer.Call(hwnd, wtsRetryTimer)
}

// WatchLockEvents starts a lock-event watcher: a hidden top-level window on
// its own OS thread, registered for this session's WTS notifications and
// for suspend/resume. Close stops it.
func WatchLockEvents() (*EventWatch, error) {
	if err := registerEventClass(); err != nil {
		return nil, fmt.Errorf("winhw: lock events: %w", err)
	}
	w := &EventWatch{ch: make(chan string, eventQueue), done: make(chan struct{})}
	started := make(chan error, 1)
	go func() {
		// Never unlocked: the thread exits with the goroutine.
		runtime.LockOSThread()
		defer close(w.done)
		defer close(w.ch)
		if err := w.start(); err != nil {
			started <- err
			return
		}
		started <- nil
		var m msg
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 { // WM_QUIT (Close, or WM_DESTROY) or error
				break
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
		// Close: the window still exists; WM_DESTROY unregisters.
		if r, _, _ := procIsWindow.Call(w.hwnd); r != 0 {
			procDestroyWindow.Call(w.hwnd)
		}
	}()
	if err := <-started; err != nil {
		<-w.done
		if w.thread != 0 {
			windows.CloseHandle(w.thread)
		}
		return nil, fmt.Errorf("winhw: lock events: %w", err)
	}
	return w, nil
}

// start creates and registers the window (on the locked thread).
func (w *EventWatch) start() error {
	cls, _ := windows.UTF16PtrFromString(eventClassName)
	title, _ := windows.UTF16PtrFromString("coffer lock events")
	hwnd, _, e := procCreateWindowExW.Call(wsExToolWindow, uintptr(unsafe.Pointer(cls)),
		uintptr(unsafe.Pointer(title)), wsPopup, 0, 0, 0, 0, 0, 0, uintptr(eventInst), 0)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW: %w", e)
	}
	th, err := openSelf()
	if err != nil {
		procDestroyWindow.Call(hwnd)
		return err
	}
	w.hwnd = hwnd
	w.tid = windows.GetCurrentThreadId()
	w.thread = th
	watchMu.Lock()
	watchers[hwnd] = w
	watchMu.Unlock()
	fail := func(err error) error {
		w.closing.Store(true)
		procDestroyWindow.Call(hwnd) // WM_DESTROY unregisters
		return err
	}
	h, _, e := procRegisterSuspendResumeNotification.Call(hwnd, deviceNotifyWindowHandle)
	if h == 0 {
		return fail(fmt.Errorf("RegisterSuspendResumeNotification: %w", e))
	}
	w.suspend = h
	retry, err := w.registerWTS(hwnd)
	if err != nil {
		return fail(err)
	}
	if retry {
		if r, _, e := procSetTimer.Call(hwnd, wtsRetryTimer, wtsRetryMillis, 0); r == 0 {
			return fail(fmt.Errorf("SetTimer: %w", e))
		}
	}
	return nil
}
