package agent

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"sync"
	"testing"
	"time"

	"coffer/internal/team/client"
	"coffer/internal/team/proto"
	"coffer/internal/vault"
)

// arm makes st stall every request from now on.
func (st *stalling) arm() {
	st.mu.Lock()
	st.armed = true
	st.mu.Unlock()
}

func newStall() *stalling { return &stalling{stalled: make(chan struct{}, 1)} }

// lockCase sets up a world where who's next team op (op, args, secret)
// makes a network call through st.
type lockCase struct {
	name string
	who  string
	prep func(w *teamWorld, st *stalling) (op string, args map[string]string, secret []byte)
}

var lockCases = []lockCase{
	{"sync", "carol", func(w *teamWorld, st *stalling) (string, map[string]string, []byte) {
		w.found()
		w.admit("carol", st.dial)
		return "team-sync", nil, nil
	}},
	{"get", "carol", func(w *teamWorld, st *stalling) (string, map[string]string, []byte) {
		w.found()
		w.admit("carol", st.dial)
		item := w.put("k", "x")
		w.grant("carol", item, "1h", "")
		return "team-get", map[string]string{"item": item}, nil
	}},
	{"put", "alice", func(w *teamWorld, st *stalling) (string, map[string]string, []byte) {
		w.dials["alice"] = st.dial
		w.found()
		return "team-put", map[string]string{"scope": "ops", "name": "n"}, tcontent("v")
	}},
	{"approve", "alice", func(w *teamWorld, st *stalling) (string, map[string]string, []byte) {
		w.dials["alice"] = st.dial
		w.found()
		w.admit("carol", nil)
		item := w.put("k", "x")
		var rq map[string]string
		w.do("carol", "team-request", map[string]string{"item": item, "duration": "1h"}, nil, &rq)
		w.sync("alice")
		return "team-approve", map[string]string{"request": rq["request"], "duration": "1h"}, nil
	}},
	{"requests", "alice", func(w *teamWorld, st *stalling) (string, map[string]string, []byte) {
		w.dials["alice"] = st.dial
		w.found()
		w.admit("carol", nil)
		item := w.put("k", "x")
		w.request("carol", item, "alice")
		return "team-requests", nil, nil
	}},
	{"cosign", "bob", func(w *teamWorld, st *stalling) (string, map[string]string, []byte) {
		w.dials["bob"] = st.dial
		w.found()
		var p PendingInfo
		w.do("alice", "team-propose", map[string]string{"change": "scope-create", "scope": "eng"}, nil, &p)
		return "team-cosign", map[string]string{"id": p.ID}, nil
	}},
	{"invite", "alice", func(w *teamWorld, st *stalling) (string, map[string]string, []byte) {
		w.dials["alice"] = st.dial
		w.found()
		return "team-invite", nil, nil
	}},
	{"join", "carol", func(w *teamWorld, st *stalling) (string, map[string]string, []byte) {
		w.found()
		code := w.do("alice", "team-invite", nil, nil, nil)
		w.agent("carol", st.dial)
		return "team-join", map[string]string{"name": "carol"}, code
	}},
	{"join-wait", "carol", func(w *teamWorld, st *stalling) (string, map[string]string, []byte) {
		w.found()
		w.dials["carol"] = st.dial
		w.inviteJoin("carol", "ops")
		w.do("alice", "team-invite", nil, nil, nil) // an open invite: carol's polls reach a session
		return "team-join-wait", map[string]string{"timeout": "30"}, nil
	}},
	{"admit", "alice", func(w *teamWorld, st *stalling) (string, map[string]string, []byte) {
		w.dials["alice"] = st.dial
		w.found()
		_, fp := w.inviteJoin("carol", "ops")
		return "team-admit", map[string]string{"join": w.joinOf("alice", "carol").ID, "fingerprint": fp}, nil
	}},
	{"admit-cosign", "bob", func(w *teamWorld, st *stalling) (string, map[string]string, []byte) {
		st.typ = proto.TypeCoSignEntry
		w.dials["bob"] = st.dial
		w.found()
		_, fp := w.inviteJoin("carol", "ops")
		w.do("alice", "team-admit", map[string]string{"join": w.joinOf("alice", "carol").ID, "fingerprint": fp}, nil, nil)
		return "team-admit", map[string]string{"join": w.joinOf("bob", "carol").ID, "fingerprint": fp}, nil
	}},
	{"invite-cancel", "alice", func(w *teamWorld, st *stalling) (string, map[string]string, []byte) {
		st.typ = proto.TypeInviteCancel
		w.dials["alice"] = st.dial
		w.found()
		code := w.do("alice", "team-invite", nil, nil, nil)
		return "team-invite-cancel", nil, code
	}},
	{"found-finish", "alice", func(w *teamWorld, st *stalling) (string, map[string]string, []byte) {
		w.dials["alice"] = st.dial
		w.stopBeforeFinish = true
		w.found()
		return "team-found-finish", nil, w.answer
	}},
}

// TestTeamLockDuringEveryNetworkOp (B12): for every op that calls the
// server, a server that never answers blocks neither status, list,
// team-status nor lock; the lock returns within a second, the session's
// team secrets are zero, and the op returns ErrLocked.
func TestTeamLockDuringEveryNetworkOp(t *testing.T) {
	for _, k := range lockCases {
		t.Run(k.name, func(t *testing.T) {
			w := newTeamWorld(t)
			st := newStall()
			op, args, secret := k.prep(w, st)
			e := w.env[k.who]
			done := make(chan error, 1)
			st.arm()
			go func() {
				_, err := e.client(t).Team(op, args, secret, nil)
				done <- err
			}()
			select {
			case <-st.stalled:
			case err := <-done:
				t.Fatalf("%s returned before any network call: %v", op, err)
			case <-time.After(10 * time.Second):
				t.Fatal("no network call")
			}
			e.srv.mu.Lock()
			ts := e.srv.team
			e.srv.mu.Unlock()
			c := w.cl[k.who]
			quick := func(what string, fn func() error) {
				t.Helper()
				start := time.Now()
				err := fn()
				if d := time.Since(start); d > time.Second {
					t.Fatalf("%s took %v during a stalled %s", what, d, op)
				}
				if err != nil && what != "team-status" {
					t.Fatalf("%s: %v", what, err)
				}
			}
			quick("status", func() error { _, err := c.Status(); return err })
			quick("list", func() error { _, err := c.List(ListFilter{}); return err })
			quick("team-status", func() error { _, err := c.Team("team-status", nil, nil, nil); return err })
			quick("lock", c.Lock)
			if ts != nil && (!ts.c.Keys().Zero() || !ts.c.Cache().Zero()) {
				t.Fatal("team secrets not zero after the lock")
			}
			select {
			case err := <-done:
				if !errors.Is(err, ErrLocked) {
					t.Fatalf("interrupted %s: %v", op, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s did not return", op)
			}
		})
	}
}

// TestTeamWipeOutside: a lock while s.mu is busy (wipeOutside) zeroes the
// session's team secrets at once, without s.mu, and the stalled op
// returns ErrLocked once s.mu is free.
func TestTeamWipeOutside(t *testing.T) {
	w := newTeamWorld(t)
	st := newStall()
	w.found()
	w.admit("carol", st.dial)
	item := w.put("k", "x")
	w.grant("carol", item, "1h", "")
	e := w.env["carol"]
	st.arm()
	done := make(chan error, 1)
	go func() {
		_, err := e.client(t).Team("team-get", map[string]string{"item": item}, nil, nil)
		done <- err
	}()
	<-st.stalled
	e.srv.mu.Lock()
	ts := e.srv.team
	e.srv.lockAll("test", nil, false) // s.mu busy: wipeOutside
	zero := ts.c.Keys().Zero() && ts.c.Cache().Zero()
	e.srv.mu.Unlock()
	if !zero {
		t.Fatal("wipeOutside left team secrets")
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrLocked) {
			t.Fatalf("op after wipeOutside: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("op did not return")
	}
}

// TestTeamOldSessionCommitsNothing: after lock and unlock, a sync of the
// old session (as its background loop would run) commits nothing.
func TestTeamOldSessionCommitsNothing(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	e := w.env["alice"]
	e.srv.mu.Lock()
	old := e.srv.team
	before := old.lastSync
	e.srv.mu.Unlock()
	c := w.cl["alice"]
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	w.do("alice", "team-status", nil, nil, nil) // loads the new session
	if _, err := e.srv.teamSyncNow(t.Context(), old, nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("old session sync: %v", err)
	}
	e.srv.mu.Lock()
	defer e.srv.mu.Unlock()
	if e.srv.team == old || old.lastSync != before {
		t.Fatal("the old session committed")
	}
}

// TestTeamLockDuringPrompt: a lock while the approve prompt is open ends
// the op with ErrLocked even if the prompt then approves; nothing is
// recorded or sent.
func TestTeamLockDuringPrompt(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	var rq map[string]string
	w.do("carol", "team-request", map[string]string{"item": item, "duration": "1h"}, nil, &rq)
	w.sync("alice")
	g := w.gates["alice"]
	g.set(2)
	e := w.env["alice"]
	done := make(chan error, 1)
	go func() {
		_, err := e.client(t).Team("team-approve", map[string]string{"request": rq["request"], "duration": "1h"}, nil, nil)
		done <- err
	}()
	<-g.entered
	if err := w.cl["alice"].Lock(); err != nil {
		t.Fatal(err)
	}
	close(g.release)
	if err := <-done; !errors.Is(err, ErrLocked) {
		t.Fatalf("approve after a lock in its prompt: %v", err)
	}
	g.set(0)
	w.sync("carol")
	if n := len(w.internal("carol", vault.TypeTeamGrant)); n != 0 {
		t.Fatalf("a grant was sent: %d", n)
	}
	for _, ev := range e.events(t) {
		if ev.Kind == "team-approve" {
			t.Fatal("approval recorded")
		}
	}
}

// TestTeamGetWithheldWhenAuditFails: content opened through a grant is
// not released when its audit entry cannot be anchored.
func TestTeamGetWithheldWhenAuditFails(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "hunter2")
	w.grant("carol", item, "1h", "")
	e := w.env["carol"]
	for range 2 { // another writer moved the counter: saves fail (R20)
		if _, err := e.ctr.Increment(); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := w.cl["carol"].Call(Request{Op: "team-get", Args: map[string]string{"item": item}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.Secret != nil {
		t.Fatalf("content released without an anchored audit entry: %+v", resp)
	}
}

// TestTeamRefusedPromptsNoSideEffects: a refused approve, admit or put
// prompt changes nothing on the server or in the vault.
func TestTeamRefusedPromptsNoSideEffects(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	var rq map[string]string
	w.do("carol", "team-request", map[string]string{"item": item, "duration": "1h"}, nil, &rq)
	w.sync("alice")
	w.gates["alice"].set(1)
	if _, err := w.cl["alice"].Team("team-approve", map[string]string{"request": rq["request"], "duration": "1h"}, nil, nil); !errors.Is(err, ErrDenied) {
		t.Fatalf("approve: %v", err)
	}
	if _, err := w.cl["alice"].Team("team-put", map[string]string{"scope": "ops", "name": "n2"}, tcontent("v"), nil); !errors.Is(err, ErrDenied) {
		t.Fatalf("put: %v", err)
	}
	w.gates["alice"].set(0)
	code := w.do("alice", "team-invite", nil, nil, nil)
	w.agent("dave", nil)
	w.do("dave", "team-join", map[string]string{"name": "dave"}, code, nil)
	w.sync("alice")
	var joins []JoinInfo
	w.do("alice", "team-admit-list", nil, nil, &joins)
	w.gates["alice"].set(1)
	if _, err := w.cl["alice"].Team("team-admit", map[string]string{"join": joins[0].ID, "scope": "ops", "fingerprint": joins[0].Fingerprint}, nil, nil); !errors.Is(err, ErrDenied) {
		t.Fatalf("admit: %v", err)
	}
	w.gates["alice"].set(0)
	w.sync("carol")
	if n := len(w.internal("carol", vault.TypeTeamGrant)); n != 0 {
		t.Fatal("a refused approval sent a grant")
	}
	var list []TeamItemInfo
	w.do("alice", "team-list", nil, nil, &list)
	if len(list) != 1 {
		t.Fatalf("a refused put stored an item: %+v", list)
	}
	var ps []PendingInfo
	w.do("bob", "team-pending", nil, nil, &ps)
	if len(ps) != 0 {
		t.Fatalf("a refused admit proposed: %+v", ps)
	}
	w.do("alice", "team-admit-list", nil, nil, &joins)
	if len(joins) != 1 {
		t.Fatal("a refused admit dropped the join request")
	}
}

// ackStall stalls MailAck only.
func ackStall() *stalling {
	st := newStall()
	st.typ = proto.TypeMailAck
	return st
}

// TestTeamAckAfterPersist (R27, agent level): when the agent acknowledges
// its mail, what the mail carried is already in the vault.
func TestTeamAckAfterPersist(t *testing.T) {
	w := newTeamWorld(t)
	st := ackStall()
	w.found()
	w.admit("carol", st.dial)
	item := w.put("k", "x")
	var rq map[string]string
	w.do("carol", "team-request", map[string]string{"item": item, "duration": "1h"}, nil, &rq)
	w.sync("alice")
	w.do("alice", "team-approve", map[string]string{"request": rq["request"], "duration": "1h"}, nil, nil)
	st.arm()
	e := w.env["carol"]
	done := make(chan error, 1)
	go func() {
		_, err := e.client(t).Team("team-sync", nil, nil, nil)
		done <- err
	}()
	select {
	case <-st.stalled: // at the MailAck
	case err := <-done:
		t.Fatalf("sync ended without an ack: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("no ack sent")
	}
	if n := len(w.internal("carol", vault.TypeTeamGrant)); n != 1 {
		t.Fatalf("the grant was not in the vault before the ack: %d", n)
	}
	_ = w.cl["carol"].Lock()
	<-done
}

// hookDial runs fn before the first request of type typ is sent.
func hookDial(typ uint16, fn func()) client.DialFunc {
	var once sync.Once
	return func(ctx context.Context, addr string, sg crypto.Signer, node ed25519.PublicKey, knock []byte) (client.Conn, error) {
		c, err := client.Dial(ctx, addr, sg, node, knock)
		if err != nil {
			return nil, err
		}
		return &hookConn{Conn: c, typ: typ, fn: func() { once.Do(fn) }}, nil
	}
}

type hookConn struct {
	client.Conn
	typ uint16
	fn  func()
}

func (c *hookConn) WriteFrame(typ uint16, b []byte) error {
	if typ == c.typ {
		c.fn()
	}
	return c.Conn.WriteFrame(typ, b)
}

// TestTeamJoinSurvivesConcurrentOp (B2): another team op from a local
// socket during team-join (it loads the new identity's session) does not
// make the join lose its audit entry or its saved identity.
func TestTeamJoinSurvivesConcurrentOp(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	code := w.do("alice", "team-invite", nil, nil, nil)
	var e *env
	w.agent("carol", hookDial(proto.TypeJoinRequest, func() {
		_, _ = e.client(t).Team("team-status", nil, nil, nil)
	}))
	e = w.env["carol"]
	w.do("carol", "team-join", map[string]string{"name": "carol"}, code, nil)
	var joined bool
	for _, ev := range e.events(t) {
		joined = joined || ev.Kind == "team-join"
	}
	if !joined {
		t.Fatal("join not audited")
	}
}

// TestTeamApproveAuditedBeforeSent (B3): the approval is in the audit log
// before the server receives it; if sending fails, a refusal follows.
func TestTeamApproveAuditedBeforeSent(t *testing.T) {
	w := newTeamWorld(t)
	var e *env
	var before bool
	w.dials["alice"] = hookDial(proto.TypePostApproval, func() {
		for _, ev := range e.events(t) {
			before = before || ev.Kind == "team-approve"
		}
	})
	w.found()
	e = w.env["alice"]
	w.admit("carol", nil)
	item := w.put("k", "x")
	w.grant("carol", item, "1h", "")
	if !before {
		t.Fatal("approval sent before it was recorded")
	}
}

// TestTeamCosignAuditedBeforeSent (B3): the co-signature is in the audit
// log before the server receives it.
func TestTeamCosignAuditedBeforeSent(t *testing.T) {
	w := newTeamWorld(t)
	var before, hooked bool
	w.dials["bob"] = hookDial(proto.TypeCoSignEntry, func() {
		hooked = true
		for _, ev := range w.env["bob"].events(t) {
			before = before || ev.Kind == "team-log" && ev.Action == "cosign"
		}
	})
	w.found() // bob co-signs the scope "ops"
	if !hooked || !before {
		t.Fatalf("co-signature sent before it was recorded (hooked %v)", hooked)
	}
}

// TestReshareLockMidJob (P2-16, lock safety): the server never answers
// alice's PostSubShares; a lock meanwhile wipes her identity and cache at
// once, the background job ends with ErrLocked and records nothing, and
// after the unlock the next tick does her part and the epoch completes.
func TestReshareLockMidJob(t *testing.T) {
	w := newTeamWorld(t)
	st := newStall()
	st.typ = proto.TypePostSubShares
	w.dials["alice"] = st.dial
	w.found()
	w.put("db", "hunter2")
	w.admit("dave", nil)
	w.govern("alice", "bob", map[string]string{"change": "scope-admin-add", "scope": "ops", "member": "dave"})
	e := w.env["alice"]
	ts := w.session("alice")
	st.arm()
	done := make(chan struct{})
	go func() {
		e.srv.teamReshare(ts)
		close(done)
	}()
	select {
	case <-st.stalled:
	case <-done:
		t.Fatal("the re-share ended before PostSubShares")
	case <-time.After(10 * time.Second):
		t.Fatal("no PostSubShares")
	}
	if err := w.cl["alice"].Lock(); err != nil {
		t.Fatal(err)
	}
	if !ts.c.Keys().Zero() || !ts.c.Cache().Zero() {
		t.Fatal("team secrets not zero after the lock")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the re-share did not return after the lock")
	}
	if _, err := ts.c.Reshare(t.Context()); !errors.Is(err, client.ErrLocked) {
		t.Fatalf("the locked session's re-share: %v", err)
	}
	if n := len(w.reshareEvents("alice")); n != 0 {
		t.Fatalf("%d re-share events from the interrupted job", n)
	}
	st.mu.Lock()
	st.armed = false
	st.mu.Unlock()
	if _, err := w.cl["alice"].Unlock(pass); err != nil {
		t.Fatal(err)
	}
	ts2 := w.session("alice")
	// The stalled request was written: the server may hold alice's
	// sub-shares (then she is a frozen sender and derives next), or not
	// (then she sends again). Either way the next tick does her part.
	e.srv.teamTick(ts2) // a sync, then the jobs
	if len(w.reshareEvents("alice")) == 0 {
		t.Fatal("the next tick did no job")
	}
	w.reshareNow("alice", "bob", "dave")
	if !w.derived("alice", "bob", "dave") {
		t.Fatal("the epoch did not complete")
	}
}
