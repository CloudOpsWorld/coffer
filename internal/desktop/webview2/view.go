//go:build windows

package webview2

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"coffer/internal/desktop/ui"
)

// Options configure a View.
type Options struct {
	// LoaderPath is the absolute path of WebView2Loader.dll; "" means next
	// to the executable (DefaultLoaderPath).
	LoaderPath string
	// UserDataDir is the engine profile folder. It is deleted and
	// recreated before the engine starts (desktop spec §8.3).
	UserDataDir string
	// Content is served at ui.Origin.
	Content fs.FS
	// StartPath is the page to open, e.g. "index.html" or "index.html#quick".
	StartPath string
	// OnMessage receives each string message the top-level page posts, as
	// UTF-8, and its source URI. msg is wiped when OnMessage returns: it
	// must not be kept.
	OnMessage func(msg []byte, source string)
	// OnProcessFailed is told when an engine process fails, e.g.
	// "render-exited" or "browser-exited".
	OnProcessFailed func(kind string)
}

// View is one WebView2 in a parent window.
type View struct {
	parent    windows.HWND
	o         Options
	env       unsafe.Pointer
	ctl       unsafe.Pointer
	wv        unsafe.Pointer
	keys      []uintptr // handlers to free at Close
	closed    bool
	starting  bool          // start is running (it pumps messages)
	restarts  int           // engine restarts after its browser process ended
	createEnv *windows.Proc // the loader's CreateCoreWebView2EnvironmentWithOptions
}

// readyTimeout bounds environment and controller creation.
const readyTimeout = 30 * time.Second

// New starts the engine in parent and opens o.StartPath. It pumps window
// messages until the page is navigating, and fails if any lockdown setting
// cannot be applied.
func New(parent windows.HWND, o Options) (*View, error) {
	if o.Content == nil || o.StartPath == "" || o.OnMessage == nil || o.UserDataDir == "" {
		return nil, errors.New("webview2: Content, StartPath, OnMessage and UserDataDir are required")
	}
	if !allowedNavigation(ui.Origin + o.StartPath) {
		return nil, fmt.Errorf("webview2: start path %q is not a page", o.StartPath)
	}
	if o.LoaderPath == "" {
		p, err := DefaultLoaderPath()
		if err != nil {
			return nil, err
		}
		o.LoaderPath = p
	}
	dll, err := loadLoader(o.LoaderPath)
	if err != nil {
		return nil, err
	}
	create, err := dll.FindProc("CreateCoreWebView2EnvironmentWithOptions")
	if err != nil {
		return nil, err
	}
	if err := os.RemoveAll(o.UserDataDir); err != nil {
		return nil, fmt.Errorf("webview2: wipe user data folder: %w", err)
	}
	if old, _ := filepath.Glob(o.UserDataDir + ".r*"); len(old) > 0 { // folders of restarts in an earlier run
		for _, d := range old {
			os.RemoveAll(d)
		}
	}
	if err := os.MkdirAll(o.UserDataDir, 0o700); err != nil {
		return nil, err
	}
	const coinitApartmentThreaded = 0x2
	if r, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded); int32(r) < 0 {
		return nil, hr("CoInitializeEx (the thread must be single-threaded apartment)", r)
	}
	v := &View{parent: parent, o: o, createEnv: create}
	if err := v.newEnv(); err != nil {
		v.Close()
		return nil, err
	}
	if err := v.start(); err != nil {
		v.Close()
		return nil, err
	}
	return v, nil
}

// start creates a controller, locks it down, installs the handlers and
// navigates to the start page.
func (v *View) start() error {
	// start pumps messages while it waits; a message must not start the
	// view again inside it (two handler sets on one page).
	if v.starting {
		return errors.New("webview2: the page is already being started")
	}
	v.starting = true
	defer func() { v.starting = false }()
	var ctlErr error
	done := false
	var got uintptr // this start's own controller
	h, key := newHandler(&iidControllerCompleted, func(result, ctl uintptr) uintptr {
		done = true
		if ctlErr = hr("create controller", result); ctlErr == nil {
			got = ctl
			addRef(ptr(ctl))
		}
		return sOK
	})
	v.keys = append(v.keys, key)
	if err := hr("CreateCoreWebView2Controller", call(v.env, envCreateController, uintptr(v.parent), uintptr(h))); err != nil {
		return err
	}
	if !pumpUntil(func() bool { return done }, readyTimeout) {
		// The engine answers even when we stop waiting (the thread is
		// quitting). An answer never taken leaves the engine's client
		// library holding the user data folder until the process exits, so
		// it is taken here and the controller it brings closed.
		settle(func() bool { return done })
		if got != 0 {
			call(ptr(got), ctlClose)
			release(ptr(got))
		}
		return errors.New("webview2: the controller was not created in time")
	}
	if ctlErr != nil {
		return ctlErr
	}
	v.ctl = ptr(got)
	if err := hr("get_CoreWebView2", call(v.ctl, ctlGetWebView, uintptr(unsafe.Pointer(&v.wv)))); err != nil {
		return err
	}
	if err := v.lockdown(); err != nil {
		return err
	}
	if err := v.installHandlers(); err != nil {
		return err
	}
	v.fitParent()
	call(v.ctl, ctlPutIsVisible, 1)
	start, err := windows.UTF16PtrFromString(ui.Origin + v.o.StartPath)
	if err != nil {
		return err
	}
	return hr("Navigate", call(v.wv, wvNavigate, uintptr(unsafe.Pointer(start))))
}

// newEnv creates the engine environment (its browser process) on the
// view's user data folder.
func (v *View) newEnv() error {
	var envErr error
	done := false
	h, key := newHandler(&iidEnvCompleted, func(result, env uintptr) uintptr {
		done = true
		if envErr = hr("create environment", result); envErr == nil {
			v.env = ptr(env)
			addRef(v.env)
		}
		return sOK
	})
	v.keys = append(v.keys, key)
	udf, err := windows.UTF16PtrFromString(v.folder())
	if err != nil {
		return err
	}
	scrubEnv() // no inherited override reaches the engine
	r, _, _ := v.createEnv.Call(0, uintptr(unsafe.Pointer(udf)), 0, uintptr(h))
	if err := hr("CreateCoreWebView2EnvironmentWithOptions", r); err != nil {
		return err
	}
	if !pumpUntil(func() bool { return done }, readyTimeout) {
		settle(func() bool { return done }) // as in start
		return errors.New("webview2: the environment was not created in time")
	}
	return envErr
}

// Restart recovers from the engine's browser process ending: the old
// controls are closed with it, so a new environment is created and the
// start page opened in it.
func (v *View) Restart() error {
	if v.closed {
		return errors.New("webview2: view closed")
	}
	if v.starting {
		return errors.New("webview2: the page is already being started")
	}
	v.closeController()
	release(v.env)
	v.env = nil
	// The dead browser's processes may still hold its folder; the new one
	// gets a fresh folder (Microsoft: wait for BrowserProcessExited before
	// reusing it). The old one is removed when it is free.
	old := v.folder()
	v.restarts++
	if err := os.RemoveAll(v.folder()); err != nil {
		return fmt.Errorf("webview2: wipe user data folder: %w", err)
	}
	if err := os.MkdirAll(v.folder(), 0o700); err != nil {
		return err
	}
	if err := v.newEnv(); err != nil {
		return err
	}
	if err := v.start(); err != nil {
		return err
	}
	go removeWhenFree(old)
	return nil
}

// folder is the engine's user data folder: o.UserDataDir, or after a
// restart o.UserDataDir.rN.
func (v *View) folder() string {
	if v.restarts == 0 {
		return v.o.UserDataDir
	}
	return fmt.Sprintf("%s.r%d", v.o.UserDataDir, v.restarts)
}

// removeWhenFree deletes a dead engine's folder once it is let go (at most
// a minute; the engine's client library may map a file in it until the app
// exits, and New wipes it at the next start).
func removeWhenFree(dir string) {
	for i := 0; i < 60; i++ {
		if os.RemoveAll(dir) == nil {
			return
		}
		time.Sleep(time.Second)
	}
}

// Recreate closes the controller, which ends its renderer process and
// everything the page held in memory (spike ruling W4), and opens the start
// page in a new one (desktop spec §8.6).
func (v *View) Recreate() error {
	if v.closed {
		return errors.New("webview2: view closed")
	}
	if v.starting {
		return errors.New("webview2: the page is already being started")
	}
	v.closeController()
	return v.start()
}

func (v *View) closeController() {
	if v.ctl != nil {
		call(v.ctl, ctlClose)
	}
	release(v.wv)
	release(v.ctl)
	v.wv, v.ctl = nil, nil
}

// Close ends the view. The engine's processes let go of the user data
// folder shortly after, not by the time Close returns.
func (v *View) Close() {
	if v.closed {
		return
	}
	v.closed = true
	v.closeController()
	release(v.env)
	v.env = nil
	freeHandlers(v.keys)
	v.keys = nil
}

// Post sends a JSON value to the page (its "message" event). json is not
// kept; the UTF-16 copy made for the call is wiped.
func (v *View) Post(json []byte) error {
	if v.wv == nil {
		return errors.New("webview2: no page")
	}
	u := utf16Secret(json)
	defer wipe16(u)
	return hr("PostWebMessageAsJson", call(v.wv, wvPostWebMessageAsJSON, uintptr(unsafe.Pointer(&u[0]))))
}

// Resize sets the view's bounds within the parent's client area.
func (v *View) Resize(r windows.Rect) {
	if v.ctl != nil {
		call(v.ctl, ctlPutBounds, uintptr(unsafe.Pointer(&r))) // RECT by value = pointer to a copy on x64
	}
}

// Focus moves keyboard focus into the page.
func (v *View) Focus() {
	if v.ctl != nil {
		call(v.ctl, ctlMoveFocus, moveFocusReasonProgramme)
	}
}

var procGetClientRect = windows.NewLazySystemDLL("user32.dll").NewProc("GetClientRect")

func (v *View) fitParent() {
	var r windows.Rect
	procGetClientRect.Call(uintptr(v.parent), uintptr(unsafe.Pointer(&r)))
	v.Resize(r)
}

// Source is the page's current URL, fragment included ("" with no page).
func (v *View) Source() string {
	if v.wv == nil {
		return ""
	}
	var p unsafe.Pointer
	if call(v.wv, wvGetSource, uintptr(unsafe.Pointer(&p))) != sOK {
		return ""
	}
	return coTaskString(p)
}

// RendererPIDs lists the engine's renderer processes (tests, and checks
// that a lock ended the page's).
func (v *View) RendererPIDs() ([]uint32, error) { return v.pids(processKindRenderer) }

// BrowserPID is the engine's main browser process (0 if none).
func (v *View) BrowserPID() (uint32, error) {
	p, err := v.pids(processKindBrowser)
	if err != nil || len(p) == 0 {
		return 0, err
	}
	return p[0], nil
}

func (v *View) pids(want int32) ([]uint32, error) {
	if v.env == nil {
		return nil, errors.New("webview2: no environment")
	}
	e8, err := queryInterface(v.env, &iidEnvironment8)
	if err != nil {
		return nil, err
	}
	defer release(e8)
	var coll unsafe.Pointer
	if err := hr("GetProcessInfos", call(e8, env8GetProcessInfos, uintptr(unsafe.Pointer(&coll)))); err != nil {
		return nil, err
	}
	defer release(coll)
	var n uint32
	call(coll, collGetCount, uintptr(unsafe.Pointer(&n)))
	var pids []uint32
	for i := uint32(0); i < n; i++ {
		var info unsafe.Pointer
		if call(coll, collGetAt, uintptr(i), uintptr(unsafe.Pointer(&info))) != sOK {
			continue
		}
		var pid uint32
		var kind int32
		call(info, infoGetPID, uintptr(unsafe.Pointer(&pid)))
		call(info, infoGetKind, uintptr(unsafe.Pointer(&kind)))
		release(info)
		if kind == want {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// RuntimeVersion reports the installed Evergreen WebView2 Runtime version
// (registry value "pv", machine-wide or per-user), or an error if none is
// installed.
func RuntimeVersion() (string, error) {
	const key = `Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`
	for _, k := range []struct {
		root windows.Handle
		path string
	}{
		{windows.HKEY_LOCAL_MACHINE, `SOFTWARE\WOW6432Node\` + key},
		{windows.HKEY_LOCAL_MACHINE, `SOFTWARE\` + key},
		{windows.HKEY_CURRENT_USER, `SOFTWARE\` + key},
	} {
		if pv := regString(k.root, k.path, "pv"); pv != "" && pv != "0.0.0.0" {
			return pv, nil
		}
	}
	return "", errors.New("the Microsoft Edge WebView2 Runtime is not installed")
}

// regString reads a REG_SZ value, or "".
func regString(root windows.Handle, path, name string) string {
	p, _ := windows.UTF16PtrFromString(path)
	n, _ := windows.UTF16PtrFromString(name)
	var h windows.Handle
	if windows.RegOpenKeyEx(root, p, 0, windows.KEY_QUERY_VALUE, &h) != nil {
		return ""
	}
	defer windows.RegCloseKey(h)
	var typ, size uint32
	if windows.RegQueryValueEx(h, n, nil, &typ, nil, &size) != nil || typ != windows.REG_SZ || size < 2 || size > 1024 {
		return ""
	}
	buf := make([]uint16, size/2)
	if windows.RegQueryValueEx(h, n, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &size) != nil {
		return ""
	}
	return windows.UTF16ToString(buf)
}

var (
	user32                          = windows.NewLazySystemDLL("user32.dll")
	procPeekMessageW                = user32.NewProc("PeekMessageW")
	procPostQuitMessage             = user32.NewProc("PostQuitMessage")
	procTranslateMessage            = user32.NewProc("TranslateMessage")
	procDispatchMessageW            = user32.NewProc("DispatchMessageW")
	procMsgWaitForMultipleObjectsEx = user32.NewProc("MsgWaitForMultipleObjectsEx")
)

// pumpUntil dispatches this thread's window messages until done reports
// true (checked after each message) or timeout passes.
func pumpUntil(done func() bool, timeout time.Duration) bool {
	const pmRemove, qsAllInput, mwmoInputAvailable, wmQuit = 1, 0x04FF, 0x4, 0x0012
	deadline := time.Now().Add(timeout)
	var msg [48]byte
	for !done() {
		left := time.Until(deadline)
		if left <= 0 {
			return false
		}
		if r, _, _ := procPeekMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, pmRemove); r != 0 {
			if *(*uint32)(unsafe.Pointer(&msg[8])) == wmQuit {
				// The thread is quitting: hand the quit back to its own
				// loop (MSG.wParam is the exit code) and stop waiting.
				procPostQuitMessage.Call(*(*uintptr)(unsafe.Pointer(&msg[16])))
				return false
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
			continue
		}
		wait := min(left, 10*time.Millisecond)
		procMsgWaitForMultipleObjectsEx.Call(0, 0, uintptr(wait/time.Millisecond), qsAllInput, mwmoInputAvailable)
	}
	return true
}

// settleTimeout bounds settle.
const settleTimeout = 5 * time.Second

// settle pumps messages until done or settleTimeout: it lets the engine
// finish an operation whose waiter gave up. A quit it meets (PeekMessage
// returns WM_QUIT whatever its filter) is put back when it ends.
func settle(done func() bool) {
	const pmRemove, wmQuit = 1, 0x0012
	deadline := time.Now().Add(settleTimeout)
	var msg [48]byte
	quit, code := false, uintptr(0)
	for !done() && time.Now().Before(deadline) {
		if r, _, _ := procPeekMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, pmRemove); r != 0 {
			if *(*uint32)(unsafe.Pointer(&msg[8])) == wmQuit {
				quit, code = true, *(*uintptr)(unsafe.Pointer(&msg[16]))
				continue
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
			continue
		}
		time.Sleep(time.Millisecond)
	}
	if quit {
		procPostQuitMessage.Call(code)
	}
}
