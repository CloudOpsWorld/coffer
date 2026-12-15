//go:build windows

package winhost

// quickAccess opens quick access. Until its page exists (plan Task 13) it
// shows the main window; the quick window is already created, hidden and
// capture-excluded.
func (a *App) quickAccess() { a.showMain() }
