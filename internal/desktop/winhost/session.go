//go:build windows

package winhost

import "log"

// registerSession asks for session lock notifications.
func (a *App) registerSession() {
	const notifyForThisSession = 0
	if r, _, _ := procWTSRegisterSessionNotification.Call(uintptr(a.main), notifyForThisSession); r == 0 {
		a.setNote("session", "the app is not told when Windows locks; it still locks with the agent")
		return
	}
	a.sessionOK = true
}

func (a *App) unregisterSession() {
	if a.sessionOK {
		procWTSUnRegisterSessionNotification.Call(uintptr(a.main))
		a.sessionOK = false
	}
}

// onSessionLock drops what the page holds, and a copied value, when
// Windows locks. The agent locks itself through its own session watcher.
func (a *App) onSessionLock() {
	a.clearClipboard()
	a.dropPage()
}

// dropPage ends the page's renderer and everything it held, and reloads
// the page (desktop spec §8.6; spike ruling W4). UI thread only.
func (a *App) dropPage() {
	if a.view == nil {
		return
	}
	// A drop asked for while one is recreating (Win+L and the agent's own
	// "locked" arrive together; the recreate pumps messages) runs once more
	// afterwards instead of inside it.
	if a.dropping {
		a.dropAgain = true
		return
	}
	a.dropping = true
	defer func() { a.dropping = false }()
	for {
		a.dropAgain = false
		a.dropOnce()
		if !a.dropAgain || a.view == nil {
			return
		}
	}
}

func (a *App) dropOnce() {
	a.mu.Lock()
	a.pageUsed = false
	a.mu.Unlock()
	a.files.wipeAll() // files attached on the old page
	a.newPageGen(false) // Recreate closes the old page before it pumps a message
	if err := a.view.Recreate(); err != nil {
		logf("recreate the page: %v", err)
	}
	if a.betweenRecreates != nil {
		a.betweenRecreates()
	}
	if a.quickView != nil {
		a.hideQuick()
		a.newPageGen(true) // the old quick page lived on until here
		if err := a.quickView.Recreate(); err != nil {
			logf("recreate the quick page: %v", err)
		}
	}
}

func logf(format string, args ...any) { log.Printf("coffer-desktop: "+format, args...) }
