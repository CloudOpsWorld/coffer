package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"time"

	"coffer/internal/audit"
	"coffer/internal/policy"
)

// uiRingSize is how many UI events the agent keeps for long polls.
const uiRingSize = 256

// uiEventsWait is how long a ui-events request with nothing new waits
// before answering an empty list (a variable for tests).
var uiEventsWait = 25 * time.Second

// uiRing holds the newest UI events (lock state and item changes, never a
// value) for the desktop app's long poll (desktop spec §5.3). It has its
// own mutex, never s.mu, and emit never blocks: a lock emits while it
// wipes and must not wait for pollers (known-limitations §41).
type uiRing struct {
	mu     sync.Mutex
	seq    uint64
	events []UIEvent     // oldest first, at most uiRingSize
	wake   chan struct{} // closed and replaced on every emit
}

// emit appends an event and wakes every waiting poller.
func (u *uiRing) emit(kind string, items []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.seq++
	u.events = append(u.events, UIEvent{Seq: u.seq, Kind: kind, Items: items})
	if len(u.events) > uiRingSize {
		u.events = append(u.events[:0:0], u.events[len(u.events)-uiRingSize:]...)
	}
	if u.wake != nil {
		close(u.wake)
		u.wake = nil
	}
}

// emitUnlock appends an unlock-request or unlock-ended event (for app
// pollers only: see since).
func (u *uiRing) emitUnlock(kind string, r UnlockRequest) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.seq++
	u.events = append(u.events, UIEvent{Seq: u.seq, Kind: kind, Unlock: &r})
	if len(u.events) > uiRingSize {
		u.events = append(u.events[:0:0], u.events[len(u.events)-uiRingSize:]...)
	}
	if u.wake != nil {
		close(u.wake)
		u.wake = nil
	}
}

// since returns the events newer than after, or Missed when after is
// older than the ring keeps (or ahead of this agent: a restarted agent);
// with nothing new it returns a channel closed by the next emit. Unless
// app, unlock events are left out (ruling P2-6).
func (u *uiRing) since(after uint64, app bool) (UIEvents, <-chan struct{}) {
	u.mu.Lock()
	defer u.mu.Unlock()
	r := UIEvents{Seq: u.seq, Events: []UIEvent{}}
	if after > u.seq || len(u.events) > 0 && after+1 < u.events[0].Seq {
		r.Missed = true
		return r, nil
	}
	for _, e := range u.events {
		if e.Unlock != nil && !app {
			continue
		}
		if e.Seq > after {
			r.Events = append(r.Events, e)
		}
	}
	if len(r.Events) > 0 {
		return r, nil
	}
	if u.wake == nil {
		u.wake = make(chan struct{})
	}
	return r, u.wake
}

// opUIEvents answers the events after q.Args["after"], waiting up to
// uiEventsWait for one. It takes no agent lock, is not activity (it never
// touches the idle clock) and is not audited.
func (s *Server) opUIEvents(ctx context.Context, cs *connState, q *Request) Response {
	var after uint64
	if a := q.Args["after"]; a != "" {
		n, err := strconv.ParseUint(a, 10, 64)
		if err != nil {
			return fail(ErrBadRequest)
		}
		after = n
	}
	app := s.isApp(cs)
	if app {
		s.attachApp(cs)
	}
	r, wake := s.ui.since(after, app)
	if wake != nil {
		t := time.NewTimer(uiEventsWait)
		defer t.Stop()
		for wake != nil {
			select {
			case <-wake:
				r, wake = s.ui.since(after, app) // nothing new for this poller: wait on
			case <-t.C:
				r, _ = s.ui.since(after, app)
				wake = nil
			case <-ctx.Done():
				wake = nil
			}
		}
	}
	return okData(r)
}

// opUICapture records that the desktop app turned its screen-capture
// exclusion off or on. It releases nothing, so there is no presence
// prompt; it works while locked, as an unkeyed entry. While unlocked the
// entry is keyed, and a failed write fails the op (the app then keeps the
// exclusion as it was). Repeats within the refusal window are counted,
// not written one by one.
func (s *Server) opUICapture(r policy.Requester, q *Request) Response {
	var action string
	switch q.Args["excluded"] {
	case "true":
		action = audit.ActionCaptureOn
	case "false":
		action = audit.ActionCaptureOff
	default:
		return fail(ErrBadRequest)
	}
	e := event(audit.KindUICapture, &r)
	e.Action, e.Decision, e.Method = action, "allow", "app"
	s.lockMu()
	defer s.mu.Unlock()
	// Any local process may send this: limited like a refusal (once per
	// window per requester and action, the rest counted), so it cannot
	// flood the log or eat its disk.
	write, suppressed := s.limitRefusal(refusalKey{e.Requester, "ui-capture " + action}, "")
	if !write {
		return Response{OK: true}
	}
	if suppressed > 0 {
		e.Method += fmt.Sprintf(" (+%d similar suppressed)", suppressed)
	}
	if s.v == nil {
		s.appendLocked(e)
		return Response{OK: true}
	}
	if err := s.appendKeyed(e); err != nil {
		return fail(err)
	}
	return Response{OK: true}
}

// itemsChanged emits items-changed after a successful item op (put,
// delete, an item-lock op), naming the item: the planned change's ID, or
// for a new item the ID in the answer.
func (s *Server) itemsChanged(op, id string, resp Response) {
	switch op {
	case "put", "delete", opLockSet, opLockChange, opLockRemove, opAppUnlock:
	default:
		return
	}
	if !resp.OK {
		return
	}
	if id == "" {
		var m struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(resp.Data, &m) != nil || m.ID == "" {
			return
		}
		id = m.ID
	}
	s.endHoldsFor(id, "item-changed")
	s.ui.emit("items-changed", []string{id})
}
