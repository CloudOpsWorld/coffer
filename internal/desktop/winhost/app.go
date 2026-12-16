//go:build windows

// Package winhost is the desktop app's Windows host: the window around the
// page, the tray, the hotkey, capture exclusion, session-lock handling,
// native file dialogs, and the bridge.Host the page's requests reach
// (desktop spec §6, §7.5, §8).
//
// Threading: one locked OS thread (a COM single-threaded apartment) owns
// the windows and the WebView2 and pumps messages; it never blocks on the
// agent. One worker goroutine runs every bridge request and agent call in
// order; it reaches the UI thread through onUI/onUIWait.
package winhost

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"coffer/internal/clipboard"
	"coffer/internal/desktop/bridge"
	"coffer/internal/desktop/ui"
	"coffer/internal/desktop/webview2"
	"coffer/internal/secmem"
)

// ErrAlreadyRunning is returned by Start after it showed the first
// instance's window.
var ErrAlreadyRunning = errors.New("coffer-desktop is already running")

// DefaultHotkey opens quick access (desktop spec §7.5).
const DefaultHotkey = "ctrl+shift+space"

// Config configures the app.
type Config struct {
	Hotkey      string // "" = DefaultHotkey
	StartHidden bool   // start in the tray

	// Instance, if set, suffixes the single-instance mutex, the window
	// class and the show message, so tests never meet a real install.
	Instance string
	// Connect returns the agent; nil = the agent of the coffer.exe next to
	// this executable (started if needed).
	Connect func() (bridge.Agent, error)
	// Events returns a second agent connection for the UI event long
	// poll; nil = another connection to the same agent.
	Events func() (EventSource, error)
	// ShowError tells the person about a failure the app cannot recover
	// from by itself; nil = a message box.
	ShowError func(text string)
	// LoaderPath and UserDataDir: "" = next to the executable, and
	// %LOCALAPPDATA%\coffer\webview2.
	LoaderPath, UserDataDir string
}

// App is the running app.
type App struct {
	cfg        Config
	main       windows.HWND
	quick      windows.HWND
	view       *webview2.View
	quickView  *webview2.View // quick access's own page (#quick)
	br         *bridge.Bridge
	agent      *lazyAgent
	mutex      windows.Handle
	showMsg    uint32
	taskbarMsg uint32
	hotkeyOK   bool
	trayOK     bool
	sessionOK  bool

	mu               sync.Mutex
	notes            map[string]string // kind → note shown in Status
	shows            int
	closed           bool
	uiQueue          []func()
	work             chan job
	files            fileStore
	clip             clipboard.Clipboard
	clipStop         func()
	events           EventSource  // the live event connection, closed by tearDown
	pageUsed         bool         // the page served a request since it was last dropped
	onQuickPaint     func()       // tests: called on the quick window's WM_PAINT
	onPageMessage    func([]byte) // tests: each message of the main page
	onPost           func([]byte) // tests: each reply posted to a page
	betweenRecreates func()       // tests: run in a drop after the main page is remade, before the quick one
	pageGen          [2]uint64 // per page (main, quick), bumped as a drop remakes it (a.mu): replies to an older page are wiped
	dropping         bool         // UI thread: dropPage is recreating the pages
	dropAgain        bool         // UI thread: another drop was asked for meanwhile
	done             chan struct{}
	waitErr          error
	quitOnce         sync.Once
	closeOnce        sync.Once
}

// job is one unit of worker work: a page message or a host action.
type job struct {
	msg    []byte
	source string
	quick  bool   // from the quick page: the reply goes there
	gen    uint64 // the page generation that asked (pageGen)
	fn     func()
}

// workQueue bounds the page's pending requests; past it, requests are
// answered busy at once rather than block the UI thread.
const workQueue = 64

// Start starts the app: a second instance shows the first one's window and
// returns ErrAlreadyRunning.
func Start(cfg Config) (*App, error) {
	if cfg.Hotkey == "" {
		cfg.Hotkey = DefaultHotkey
	}
	if cfg.Connect == nil {
		cfg.Connect = defaultConnect
	}
	if cfg.Events == nil {
		cfg.Events = defaultEvents
	}
	if cfg.UserDataDir == "" {
		base, err := os.UserCacheDir() // %LOCALAPPDATA%
		if err != nil {
			return nil, err
		}
		cfg.UserDataDir = filepath.Join(base, "coffer", "webview2")
	}
	a := &App{
		cfg:   cfg,
		notes: map[string]string{},
		work:  make(chan job, workQueue),
		done:  make(chan struct{}),
		agent: &lazyAgent{connect: cfg.Connect},
		clip:  clipboard.System(),
	}
	a.br = bridge.New(a.agent, a)
	started := make(chan error, 1)
	go a.uiThread(started)
	if err := <-started; err != nil {
		return nil, err
	}
	go a.worker()
	go a.watchEvents()
	return a, nil
}

// Run starts the app and waits for the user to quit. A second instance
// returns nil after showing the first.
func Run(cfg Config) error {
	a, err := Start(cfg)
	if errors.Is(err, ErrAlreadyRunning) {
		return nil
	}
	if err != nil {
		return err
	}
	return a.Wait()
}

// Wait returns when the app has quit.
func (a *App) Wait() error {
	<-a.done
	return a.waitErr
}

// Quit ends the app (as the tray's Quit does).
func (a *App) Quit() {
	a.quitOnce.Do(func() { postMessage(a.main, wmAppQuit, 0, 0) })
}

// Notes implements bridge.Host: what Status shows about the host.
func (a *App) Notes() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, k := range []string{"capture", "hotkey", "tray", "session"} {
		if n := a.notes[k]; n != "" {
			out = append(out, n)
		}
	}
	return out
}

func (a *App) setNote(kind, note string) {
	a.mu.Lock()
	a.notes[kind] = note
	a.mu.Unlock()
	if note != "" {
		log.Printf("coffer-desktop: %s", note)
	}
}

func (a *App) showCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.shows
}

// uiThread owns the windows and the engine for the app's whole life.
func (a *App) uiThread(started chan<- error) {
	runtime.LockOSThread() // never unlocked: the thread ends with the app
	defer close(a.done)
	if err := a.setUp(); err != nil {
		a.tearDown()
		started <- err
		return
	}
	started <- nil
	var m msg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafeMsg(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafeMsg(&m)))
		procDispatchMessageW.Call(uintptr(unsafeMsg(&m)))
	}
	a.tearDown()
}

func (a *App) setUp() error {
	if err := a.claimInstance(); err != nil {
		return err
	}
	setDPIAware()
	const coinitApartmentThreaded = 0x2
	procCoInitializeEx.Call(0, coinitApartmentThreaded)
	a.showMsg = registerWindowMessage("coffer-desktop-show" + a.suffix())
	a.taskbarMsg = registerWindowMessage("TaskbarCreated")
	if err := a.createWindows(); err != nil {
		return err
	}
	a.applyCapture(true)
	a.registerHotkey()
	a.addTray()
	a.registerSession()
	v, err := webview2.New(a.main, webview2.Options{
		LoaderPath:      a.cfg.LoaderPath,
		UserDataDir:     a.cfg.UserDataDir,
		Content:         ui.FS,
		StartPath:       "index.html",
		OnMessage:       a.onMessage,
		OnProcessFailed: a.onProcessFailed,
	})
	if err != nil {
		return fmt.Errorf("coffer-desktop: browser engine: %w", err)
	}
	a.view = v
	// Quick access's page, loaded now so the hotkey only shows it (§9).
	qv, err := webview2.New(a.quick, webview2.Options{
		LoaderPath:      a.cfg.LoaderPath,
		UserDataDir:     a.cfg.UserDataDir + "-quick", // its own: each view wipes its folder at start
		Content:         ui.FS,
		StartPath:       "index.html#quick",
		OnMessage:       a.onQuickMessage,
		OnProcessFailed: a.onQuickProcessFailed,
	})
	if err != nil {
		log.Printf("coffer-desktop: quick access page: %v; the hotkey opens the main window", err)
	} else {
		a.quickView = qv
	}
	if !a.cfg.StartHidden {
		a.showMain()
	}
	return nil
}

func (a *App) tearDown() {
	a.closeOnce.Do(func() {
		a.mu.Lock()
		a.closed = true
		queued := a.uiQueue
		a.uiQueue = nil
		events := a.events
		a.mu.Unlock()
		if events != nil {
			events.Close() // ends a poll under way
		}
		a.files.wipeAll()
		for _, f := range queued {
			f() // on this thread, before the view closes: waiting workers go on
		}
		if a.quickView != nil {
			a.quickView.Close()
			a.quickView = nil
		}
		if a.view != nil {
			a.view.Close()
			a.view = nil
		}
		a.unregisterSession()
		a.removeTray()
		a.unregisterHotkey()
		for _, h := range []windows.HWND{a.quick, a.main} {
			if h != 0 {
				forgetWindow(h)
				procDestroyWindow.Call(uintptr(h))
			}
		}
		if a.mutex != 0 {
			windows.CloseHandle(a.mutex)
		}
		a.clearClipboard() // the 30 s timer dies with the process
		close(a.work)
		a.agent.close()
	})
}

// onMessage receives a page message on the UI thread. msg is wiped when
// this returns, so it is copied for the worker.
func (a *App) onMessage(msg []byte, source string) {
	if a.onPageMessage != nil {
		a.onPageMessage(msg)
	}
	a.enqueueMessage(msg, source, false)
}

// enqueueMessage hands a page message (copied: msg is wiped when the
// callback returns) to the worker; past the queue it answers busy at once.
func (a *App) enqueueMessage(msg []byte, source string, quick bool) {
	cp := append([]byte(nil), msg...)
	a.mu.Lock()
	gen := a.pageGen[pageIndex(quick)]
	a.mu.Unlock()
	select {
	case a.work <- job{msg: cp, source: source, quick: quick, gen: gen}:
	default:
		var head struct {
			ID uint32 `json:"id"`
		}
		json.Unmarshal(cp, &head)
		secmem.Wipe(cp)
		out, _ := json.Marshal(bridge.Reply{ID: head.ID, Code: "busy", Err: "too many requests at once"})
		if v := a.viewFor(quick); v != nil {
			v.Post(out)
		}
	}
}

// current: the page that asked (generation gen) is still the one shown. A
// lock made a new page since, and a reply meant for the old one (it may
// hold a revealed value) must not reach it.
func (a *App) current(quick bool, gen uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pageGen[pageIndex(quick)] == gen
}

func pageIndex(quick bool) int {
	if quick {
		return 1
	}
	return 0
}

// newPageGen starts a page's new generation. Call it right before that
// page is remade, with no message pumped in between: its old page can then
// send nothing more, and anything it sent before is stale.
func (a *App) newPageGen(quick bool) {
	a.mu.Lock()
	a.pageGen[pageIndex(quick)]++
	a.mu.Unlock()
}

// viewFor is the page a reply goes to. UI thread.
func (a *App) viewFor(quick bool) *webview2.View {
	if quick {
		return a.quickView
	}
	return a.view
}

func (a *App) onQuickProcessFailed(kind string) {
	log.Printf("coffer-desktop: quick access engine process failed: %s", kind)
	if a.quickView != nil {
		a.hideQuick()
		// After this engine callback returns: the engine does not complete
		// a new controller while one of its callbacks is running.
		a.onUI(func() { a.recoverPage(a.quickView, kind, "quick access") })
	}
}

func (a *App) onProcessFailed(kind string) {
	log.Printf("coffer-desktop: browser engine process failed: %s", kind)
	if a.view != nil {
		a.onUI(func() { a.recoverPage(a.view, kind, "the window") }) // as above
	}
}

// recoverPage brings a page back after an engine process failed: a renderer
// gets a new controller; the browser process (which closes every control
// with it) a new environment too. What cannot be brought back is said, not
// left as a blank window. UI thread.
func (a *App) recoverPage(v *webview2.View, kind, what string) {
	if v == nil {
		return
	}
	var err error
	switch kind {
	case "render-exited", "render-unresponsive":
		err = v.Recreate()
	case "browser-exited":
		err = v.Restart()
	default:
		return
	}
	if err != nil {
		logf("recover %s after %s: %v", what, kind, err)
		a.showError("coffer could not restart " + what + " after its browser engine stopped (" + kind + "). Quit coffer from the tray and start it again.")
	}
}

func (a *App) showError(text string) {
	if a.cfg.ShowError != nil {
		a.cfg.ShowError(text)
		return
	}
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString("coffer")
	const mbIconError = 0x10
	procMessageBoxW.Call(uintptr(a.main), uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), mbIconError)
}

// worker runs page requests and host actions in order, off the UI thread.
func (a *App) worker() {
	for j := range a.work {
		a.runJob(j)
	}
}

// runJob runs one job. A panic in it (a bug in an agent call, say) does
// not end the app with a copied value on the clipboard: the clipboard is
// cleared, the agent connection dropped, the request answered with an
// error, and the worker goes on.
func (a *App) runJob(j job) {
	var id uint32
	if j.fn == nil {
		var head struct {
			ID uint32 `json:"id"`
		}
		json.Unmarshal(j.msg, &head)
		id = head.ID
	}
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		logf("a request failed unexpectedly; the clipboard was cleared") // no value: it may hold a secret
		secmem.Wipe(j.msg)
		a.clearClipboard()
		a.agent.close()
		if j.fn == nil {
			out, _ := json.Marshal(bridge.Reply{ID: id, Code: "error", Err: "That did not work. Try again."})
			quick := j.quick
			a.onUI(func() {
				if v := a.viewFor(quick); v != nil && a.current(quick, j.gen) {
					v.Post(out)
				}
			})
		}
	}()
	if j.fn != nil {
		j.fn()
		return
	}
	a.mu.Lock()
	a.pageUsed = true
	a.mu.Unlock()
	reply := a.br.Handle(j.msg, j.source, true) // WebMessageReceived is the top-level page's
	quick := j.quick
	if !a.onUI(func() {
		if v := a.viewFor(quick); v != nil && a.current(quick, j.gen) {
			if a.onPost != nil {
				a.onPost(reply)
			}
			v.Post(reply)
		}
		secmem.Wipe(reply)
	}) {
		secmem.Wipe(reply)
	}
}

// enqueue runs fn on the worker.
func (a *App) enqueue(fn func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}
	select {
	case a.work <- job{fn: fn}:
	default:
		log.Printf("coffer-desktop: busy; action dropped")
	}
}

// onUI runs f on the UI thread, later. After the app closed it runs
// nothing and returns false.
func (a *App) onUI(f func()) bool {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return false
	}
	a.uiQueue = append(a.uiQueue, f)
	a.mu.Unlock()
	postMessage(a.main, wmAppRun, 0, 0)
	return true
}

// onUIWait runs f on the UI thread and waits for it; false: the app closed
// and f did not run. Never call it from the UI thread.
func (a *App) onUIWait(f func()) bool {
	ch := make(chan struct{})
	if !a.onUI(func() { defer close(ch); f() }) {
		return false
	}
	<-ch
	return true
}

func (a *App) runQueued() {
	a.mu.Lock()
	q := a.uiQueue
	a.uiQueue = nil
	a.mu.Unlock()
	for _, f := range q {
		f()
	}
}

func (a *App) suffix() string {
	if a.cfg.Instance == "" {
		return ""
	}
	return "-" + a.cfg.Instance
}
