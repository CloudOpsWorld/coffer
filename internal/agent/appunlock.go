package agent

// One-use unlock of locked items for SSH and git through the desktop app
// (desktop spec §10, §11; plan 2026-12-16-desktop-app-2-one-use-unlock).

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/policy"
	"coffer/internal/vault"
)

// Ops: opAppUnlock turns an item's app-unlock setting on or off;
// opUnlockOnce and opUnlockCancel answer a held request.
const (
	opAppUnlock    = "item-app-unlock"
	opUnlockOnce   = "unlock-once"
	opUnlockCancel = "unlock-cancel"
)

// planAppUnlock resolves item-app-unlock (s.mu held). Turning it on needs
// the item's SSH key or git field inside its lock (vault.AppUnlockField);
// off is always allowed.
func planAppUnlock(v *vault.Vault, a map[string]string) (change, error) {
	cur, err := getUser(v, a["name"])
	if err != nil {
		return change{}, err
	}
	ch := change{item: cur.Name, id: cur.ID, version: cur.Version,
		action: audit.ActionAppUnlockOff, reason: "stop one-use unlock through the app",
		summary: "one-use unlock through the desktop app: off"}
	ch.field, _ = vault.AppUnlockField(cur)
	if a["on"] == "true" {
		ch.action, ch.reason = audit.ActionAppUnlockOn, "allow one-use unlock through the app"
		ch.summary = "one-use unlock through the desktop app: on (" + ch.field + ")"
		if _, ok := vault.AppUnlockField(cur); !ok {
			return ch, badRequest("one-use unlock needs the item's SSH private key, password or token to be locked")
		}
	}
	return ch, nil
}

// opSetAppUnlock applies a confirmed item-app-unlock (s.mu held, the item's
// version re-checked by mutate) and records it as a put.
func (s *Server) opSetAppUnlock(v *vault.Vault, r *policy.Requester, ch change) Response {
	if err := v.SetAppUnlock(ch.id, ch.version, ch.action == audit.ActionAppUnlockOn); err != nil {
		return s.failApproved(r, opAppUnlock, ch, err)
	}
	saved, err := savedItem(v, ch.id, "")
	if err != nil {
		s.discardLocked(opAppUnlock, r)
		return fail(err)
	}
	s.gate.Revoke(ch.id)
	e := event(audit.KindPut, r)
	e.Item, e.ItemID, e.Method, e.Action, e.Field = saved.Name, saved.ID, ch.summary, ch.action, ch.field
	if err := s.appendKeyed(e); err != nil {
		s.discardLocked(opAppUnlock, r)
		return fail(err)
	}
	return okData(metaOf(saved))
}

// attachApp counts cs as an attached app (once): a verified connection
// that polls ui-events. It stays attached until it closes (ruling P2-5).
func (s *Server) attachApp(cs *connState) {
	s.attachMu.Lock()
	defer s.attachMu.Unlock()
	if !cs.attached {
		cs.attached = true
		s.attachedApps++
	}
}

// detachApp ends cs's attachment when its connection closes.
func (s *Server) detachApp(cs *connState) {
	s.attachMu.Lock()
	defer s.attachMu.Unlock()
	if cs.attached {
		cs.attached = false
		s.attachedApps--
	}
}

// appAttached reports whether some attached app can answer an unlock
// request.
func (s *Server) appAttached() bool {
	s.attachMu.Lock()
	defer s.attachMu.Unlock()
	return s.attachedApps > 0
}

// appUnlockWait bounds the wait for the app's answer to a held request
// (desktop spec §10.3), not the prompt and derivation that follow it.
var appUnlockWait = 60 * time.Second

// maxHolds bounds the requests held at once (one per item as well), so a
// same-user process cannot flood the app with dialogs or the event ring
// (ruling P2-8). A variable for tests.
var maxHolds = 4

// hold is one SSH or git request waiting for the app (holdMu).
type hold struct {
	item   string
	answer chan holdAnswer // buffered: the one claim
	ended  chan struct{}   // closed by a lock or a change of the item
	closed bool
	why    string // why ended was closed: "locked" | "item-changed"
}

// holdAnswer is the app's answer: its unlock-once request (whose secret
// is the lock password), or nil for unlock-cancel. The held request sends
// the outcome of its release on done; the answering handler waits for it,
// so the request (and its secret box) outlives the borrow (ruling P2-7).
type holdAnswer struct {
	req  *Request
	done chan error // buffered
}

// endHolds fails every held request: the vault locked. Called where a
// lock emits "locked".
func (s *Server) endHolds() { s.endHoldsFor("", "locked") }

// endHoldsFor fails the held requests for item (every one if item is ""),
// recording why. An item that changed (edited, deleted, its lock or its
// app-unlock changed) ends its holds at once, so the app's dialog closes
// rather than waiting for an answer that can only be refused.
func (s *Server) endHoldsFor(item, why string) {
	s.holdMu.Lock()
	defer s.holdMu.Unlock()
	for _, h := range s.holds {
		if !h.closed && (item == "" || h.item == item) {
			h.closed, h.why = true, why
			close(h.ended)
		}
	}
}

// endedWhy is why h.ended was closed.
func (s *Server) endedWhy(h *hold) string {
	s.holdMu.Lock()
	defer s.holdMu.Unlock()
	return h.why
}

// AppUnlockReady reports whether a request for an app-unlock item can be
// held: an app is attached (sshagent.Backend: such keys are then listed).
func (s *Server) AppUnlockReady() bool { return s.appAttached() }

// newRequestID returns 128 random bits in hex.
func newRequestID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// validRequestID: 32 lowercase hex characters.
func validRequestID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// holdChain is the requester chain an unlock request and its entries name.
func holdChain(r policy.Requester) []string {
	c := append([]string{displayExe(r)}, r.Chain...)
	return c[:min(len(c), 5)]
}

// holdForApp holds a release of locked field name of it over SSH or git
// (q) for the attached app (desktop spec §10.3): it emits unlock-request,
// waits up to appUnlockWait for unlock-once or unlock-cancel, and returns
// the app's request (the lock password's source) and finish, which the
// caller must call once with the release's outcome; finish returns the
// error for the SSH or git client. Called with s.mu held, the vault open
// and the item's lock gate passed; returns with s.mu held. A refusal (no
// app, over the cap, timeout, cancel, the client gone) is on record and
// is ErrItemLocked; a lock meanwhile is ErrLocked.
func (s *Server) holdForApp(ctx context.Context, r policy.Requester, q *fieldReq, it vault.Item, name, auditAction string,
	v *vault.Vault) (*Request, func(error) error, error) {
	q.appOnce = true
	op := q.kind + "; app-unlock-once"
	refuse := func(decision, why string) error {
		err := fmt.Errorf("%w: the %s is locked with an item lock; one-use unlock through the app: %s", ErrItemLocked, name, why)
		s.refusedUnpromptedItem(r, decision, op, it.Name, it.ID, name, auditAction, nil)
		return err
	}
	if !s.appAttached() {
		return nil, nil, refuse("item-locked", "no coffer app is open")
	}
	id, err := newRequestID()
	if err != nil {
		return nil, nil, err
	}
	h := &hold{item: it.ID, answer: make(chan holdAnswer, 1), ended: make(chan struct{})}
	s.holdMu.Lock()
	busy := len(s.holds) >= maxHolds
	for _, o := range s.holds {
		busy = busy || o.item == it.ID
	}
	if !busy {
		if s.holds == nil {
			s.holds = map[string]*hold{}
		}
		s.holds[id] = h
	}
	s.holdMu.Unlock()
	if busy {
		return nil, nil, refuse("item-locked", "another request is waiting for the app")
	}
	if v.Wiped() { // a lock that wiped without s.mu, before the hold was listed
		s.dropHold(id)
		return nil, nil, ErrLocked
	}
	chain := holdChain(r)
	req := UnlockRequest{ID: id, Item: it.ID, Field: name, Channel: channelName(*q), Chain: chain,
		Host: q.host, Forwarded: q.forwarded, SecondsLeft: int((appUnlockWait + time.Second - 1) / time.Second)}
	e := event(q.kind, &r)
	e.Item, e.ItemID, e.Field, e.Action, e.Key = it.Name, it.ID, name, auditAction, q.keyFP
	e.Decision, e.Method = "app-unlock-requested", op+"; chain "+strings.Join(chain, " <- ")
	if q.note != "" {
		e.Method += "; " + q.note
	}
	if write, suppressed := s.limitRefusal(refusalKey{displayExe(r), "app-unlock-requested " + q.kind}, it.ID); write {
		if suppressed > 0 {
			e.Method += fmt.Sprintf(" (+%d similar suppressed)", suppressed)
		}
		s.appendRefusal(e)
	}
	s.ui.emitUnlock("unlock-request", req)
	s.mu.Unlock()

	t := time.NewTimer(appUnlockWait)
	var a *holdAnswer
	why := ""
	select {
	case got := <-h.answer:
		a = &got
	case <-t.C:
		why = "timeout"
	case <-ctx.Done():
		why = "client-gone"
	case <-h.ended:
		why = s.endedWhy(h)
	}
	t.Stop()
	if a == nil && !s.dropHold(id) {
		got := <-h.answer // claimed as the wait ended: the claim is there
		a = &got
	}
	s.ui.emitUnlock("unlock-ended", UnlockRequest{ID: id})
	s.lockMu()
	if a != nil && a.req == nil {
		why = "cancelled"
		a.done <- nil // the cancel itself succeeded
		a = nil
	}
	if a != nil && (why == "client-gone" || why == "locked") {
		a.done <- ErrItemLocked // answered, but nobody is left to use it
		a = nil
	}
	if a != nil && why == "item-changed" {
		a.done <- fmt.Errorf("%w: the item changed while the request waited", ErrConflict)
		a = nil
	}
	if a != nil {
		q.note = strings.TrimPrefix(q.note+"; app-unlock-once", "; ")
		done := a.done
		return a.req, func(err error) error {
			done <- err
			if err == nil || errors.Is(err, ErrLocked) {
				return err
			}
			return fmt.Errorf("%w: the %s is locked with an item lock; one-use unlock through the app failed: %s",
				ErrItemLocked, name, hw.CleanText(err.Error()))
		}, nil
	}
	if why == "locked" {
		return nil, nil, ErrLocked
	}
	texts := map[string]string{"timeout": "the app did not answer in time", "client-gone": "the requester went away",
		"cancelled": "cancelled in the app", "item-changed": "the item changed while the request waited"}
	return nil, nil, refuse(why, texts[why])
}

// dropHold removes hold id; false if it was already claimed.
func (s *Server) dropHold(id string) bool {
	s.holdMu.Lock()
	defer s.holdMu.Unlock()
	if _, ok := s.holds[id]; !ok {
		return false
	}
	delete(s.holds, id)
	return true
}

// opUnlockOnce answers unlock-once (Secret: part lock) and unlock-cancel
// for a held request: only from the app (desktop spec §10.8), first
// answer wins. unlock-once waits for the held request's release, which
// reads the lock password from this request, and answers its outcome.
func (s *Server) opUnlockOnce(cs *connState, q *Request) Response {
	r := cs.r
	id := q.Args["request"]
	cancel := q.Op == opUnlockCancel
	if len(q.Args) != 1 || !validRequestID(id) {
		return fail(ErrBadRequest)
	}
	if err := q.withSecret(func() error {
		if cancel {
			if len(q.Secret) > 0 {
				return ErrBadRequest
			}
			return nil
		}
		lock, newLock, err := lockParts(q)
		if err != nil || lock == nil || newLock != nil {
			return ErrBadRequest
		}
		return nil
	}); err != nil {
		return fail(err)
	}
	if !s.isApp(cs) {
		s.lockMu()
		if write, suppressed := s.limitRefusal(refusalKey{displayExe(r), "not-the-app " + q.Op}, ""); write {
			e := event(audit.KindDenied, &r)
			e.Decision, e.Method = "not-the-app", q.Op+": only the installed coffer app may answer an unlock request"
			if suppressed > 0 {
				e.Method += fmt.Sprintf(" (+%d similar suppressed)", suppressed)
			}
			s.appendRefusal(e)
		}
		s.mu.Unlock()
		return fail(ErrDenied)
	}
	s.holdMu.Lock()
	h := s.holds[id]
	delete(s.holds, id)
	s.holdMu.Unlock()
	if h == nil {
		return fail(fmt.Errorf("%w: no such unlock request (answered, ended or timed out)", ErrNotFound))
	}
	a := holdAnswer{done: make(chan error, 1)}
	if !cancel {
		a.req = q
	}
	h.answer <- a
	if err := <-a.done; err != nil {
		return fail(err)
	}
	return Response{OK: true}
}
