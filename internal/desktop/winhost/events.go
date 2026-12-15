//go:build windows

package winhost

import (
	"encoding/json"
	"time"

	"coffer/internal/agent"
)

// EventSource is the agent connection the app long-polls for UI events.
// It is a connection of its own, so a poll's 25 s wait never holds up a
// request of the page's.
type EventSource interface {
	UIEvents(after uint64) (agent.UIEvents, error)
	Close() error
}

// resync asks the agent where its event ring is now (it answers Missed at
// once, being ahead of any seq).
const resync = ^uint64(0)

// watchEvents long-polls the agent until the app closes. A locked event
// ends the page and a copied value (desktop spec Ã‚Â§8.6); other events go to
// the page. Events lost (Missed after the first poll) and a broken
// connection count as a lock: whatever was missed may have been one, and
// a fresh page asks the agent where to start.
func (a *App) watchEvents() {
	defer func() {
		if r := recover(); r != nil {
			a.clearClipboard() // a crash must not leave a copied value behind
			panic(r)
		}
	}()
	after := resync
	var src EventSource
	defer func() {
		if src != nil {
			a.setEvents(nil)
			src.Close()
		}
	}()
	for {
		if src == nil {
			s, err := a.cfg.Events()
			if err != nil {
				if !a.pause(2 * time.Second) {
					return
				}
				continue
			}
			if !a.setEvents(s) {
				s.Close()
				return
			}
			src = s
		}
		r, err := src.UIEvents(after)
		if err != nil {
			if a.isClosed() {
				return
			}
			a.setEvents(nil)
			src.Close()
			src = nil
			if after != resync {
				a.onLocked()
			}
			after = resync
			if !a.pause(time.Second) {
				return
			}
			continue
		}
		if r.Missed {
			// Events were lost, or this is a (re)sync: a lock may have
			// passed unseen. Fail closed if the page may hold anything.
			if after != resync || a.pageWasUsed() {
				a.onLocked()
			}
			after = r.Seq
			continue
		}
		after = r.Seq
		for _, e := range r.Events {
			a.onUIEvent(e)
		}
	}
}

func (a *App) onUIEvent(e agent.UIEvent) {
	if e.Kind == "locked" {
		a.onLocked()
		return
	}
	main, quick := eventPosts(e)
	if main == nil {
		return
	}
	a.onUI(func() {
		if e.Kind == "unlock-request" {
			a.bringToFront() // the person must see who is asking (desktop spec §10)
		}
		if a.view != nil {
			a.view.Post(main)
		}
		if a.quickView != nil && quick != nil {
			a.quickView.Post(quick)
		}
	})
}

// eventPosts is what e posts to the main page and to the quick view (nil:
// nothing). One-use unlock events go to the main page only: it alone shows
// the request dialog (ruling P2-12).
func eventPosts(e agent.UIEvent) (main, quick []byte) {
	if e.Unlock != nil {
		b, err := json.Marshal(map[string]any{"event": e.Kind, "unlock": e.Unlock})
		if err != nil {
			return nil, nil
		}
		return b, nil
	}
	b, err := json.Marshal(map[string]any{"event": e.Kind, "items": e.Items})
	if err != nil {
		return nil, nil
	}
	return b, b
}

// onLocked clears a copied value that is still the app's, and ends the
// page's renderer with everything it held; the new page opens at #lock.
func (a *App) onLocked() {
	a.clearClipboard()
	a.onUI(a.dropPage)
}

// setEvents records the live event source, so tearDown can close it and
// end a poll; it refuses once the app closed.
func (a *App) setEvents(s EventSource) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed && s != nil {
		return false
	}
	a.events = s
	return true
}

// pageWasUsed reports whether the page served a request since it was
// last dropped (so it may hold something from an unlocked vault).
func (a *App) pageWasUsed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pageUsed
}

func (a *App) isClosed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closed
}

// pause waits d, or less if the app ends; it reports whether to go on.
func (a *App) pause(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-a.done:
		return false
	case <-t.C:
		return !a.isClosed()
	}
}
