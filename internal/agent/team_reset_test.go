package agent

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/team/client"
	"coffer/internal/team/proto"
	"coffer/internal/vault"
)

// lastPrompt is the newest prompt reason containing sub ("" if none).
func lastPrompt(g *teamGate, sub string) string {
	rs := g.prompted()
	for i := len(rs) - 1; i >= 0; i-- {
		if strings.Contains(rs[i], sub) {
			return rs[i]
		}
	}
	return ""
}

// TestTeamApproveDefaultOneUse (R34): with no uses argument a grant is
// one use, fetched from the server, and the prompt says so.
func TestTeamApproveDefaultOneUse(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	w.grant("carol", item, "1h", "")
	p := lastPrompt(w.gates["alice"], "approve:")
	if !strings.Contains(p, "one use, fetched from the server; a revoke takes effect at once") {
		t.Fatalf("approve prompt: %q", p)
	}
	if s := w.do("carol", "team-get", map[string]string{"item": item}, nil, nil); string(s) != "x" {
		t.Fatalf("get %q", s)
	}
	for _, it := range w.internal("carol", vault.TypeTeamGrant) {
		if _, ok := it.Field("a"); ok {
			t.Fatal("a default grant cached its parts")
		}
	}
	if _, err := w.cl["carol"].Team("team-get", map[string]string{"item": item}, nil, nil); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("second use of a default grant: %v", err)
	}
}

// TestTeamApproveUnlimitedExplicit (R34): uses=0 is unlimited until the
// grant ends, kept on the device, and the prompt names the end and when a
// revoke takes effect.
func TestTeamApproveUnlimitedExplicit(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	w.grant("carol", item, "1h", "0")
	p := lastPrompt(w.gates["alice"], "approve:")
	end := w.f.Clock.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if !strings.Contains(p, "unlimited uses until "+end+"; a revoke takes effect at the member's next sync") {
		t.Fatalf("approve prompt: %q (want the end %s)", p, end)
	}
	for range 3 {
		if s := w.do("carol", "team-get", map[string]string{"item": item}, nil, nil); string(s) != "x" {
			t.Fatalf("get %q", s)
		}
	}
}

func resetEvents(e *env, t *testing.T) []audit.Event {
	var out []audit.Event
	for _, ev := range e.events(t) {
		if ev.Kind == audit.KindTeamReset {
			out = append(out, ev)
		}
	}
	return out
}

// TestTeamResetUnfinishedFounding (R35): a founding that never finished is
// removed without abandon, after a prompt, and founding can start again.
func TestTeamResetUnfinishedFounding(t *testing.T) {
	w := newTeamWorld(t)
	w.stopBeforeFinish = true
	w.found()
	w.gates["alice"].set(1)
	if _, err := w.cl["alice"].Team("team-reset", nil, nil, nil); !errors.Is(err, ErrDenied) {
		t.Fatalf("refused reset: %v", err)
	}
	if len(w.internal("alice", vault.TypeTeamIdentity)) != 1 {
		t.Fatal("a refused reset removed the identity")
	}
	w.gates["alice"].set(0)
	w.do("alice", "team-reset", nil, nil, nil)
	if p := lastPrompt(w.gates["alice"], "reset:"); !strings.Contains(p, "founding not finished") {
		t.Fatalf("reset prompt: %q", p)
	}
	if len(w.internal("alice", vault.TypeTeamIdentity)) != 0 {
		t.Fatal("identity kept")
	}
	evs := resetEvents(w.env["alice"], t)
	if len(evs) != 1 || evs[0].Action != "reset" || evs[0].Decision != "allow" {
		t.Fatalf("reset audit: %+v", evs)
	}
	if _, err := w.cl["alice"].Team("team-status", nil, nil, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("status after reset: %v", err)
	}
	// Founding can start again.
	w.stopBeforeFinish = false
	sec := encodeParts([]Part{{Name: "token", Value: w.f.Token[:]}, {Name: "knock", Value: w.f.BootKnock}})
	w.do("alice", "team-found-start", map[string]string{"name": "alice", "team": "acme", "server": w.f.Addr,
		"node": client.B64.EncodeToString(w.f.Node), "witnesses": client.B64.EncodeToString(w.f.WitnessKeys()[0]), "quorum": "1"}, sec, nil)
}

// TestTeamResetJoinInterruptedByLock (R35): a lock during team-join leaves
// the identity marked unfinished; the retry is refused, team-reset with
// abandon=1 removes it (its admission cannot be checked), and a new
// invite joins.
func TestTeamResetJoinInterruptedByLock(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	code := w.do("alice", "team-invite", nil, nil, nil)
	st := newStall()
	w.agent("carol", st.dial)
	st.arm()
	done := make(chan error, 1)
	go func() {
		_, err := w.env["carol"].client(t).Team("team-join", map[string]string{"name": "carol"}, code, nil)
		done <- err
	}()
	select {
	case <-st.stalled:
	case <-time.After(10 * time.Second):
		t.Fatal("no join request")
	}
	if err := w.cl["carol"].Lock(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrLocked) {
		t.Fatalf("interrupted join: %v", err)
	}
	st.mu.Lock()
	st.armed = false
	st.mu.Unlock()
	if _, err := w.cl["carol"].Unlock(pass); err != nil {
		t.Fatal(err)
	}
	code2 := w.do("alice", "team-invite", nil, nil, nil)
	if _, err := w.cl["carol"].Team("team-join", map[string]string{"name": "carol"}, code2, nil); err == nil || !strings.Contains(err.Error(), "already holds a team identity") {
		t.Fatalf("join over an unfinished identity: %v", err)
	}
	// The join is not admitted, which the server does not tell apart
	// from an unreachable server: the admission cannot be checked, so
	// only abandon=1 removes the identity.
	if _, err := w.cl["carol"].Team("team-reset", nil, nil, nil); err == nil || !strings.Contains(err.Error(), "admission could not be checked") {
		t.Fatalf("soft reset of an unchecked join: %v", err)
	}
	w.do("carol", "team-reset", map[string]string{"abandon": "1"}, nil, nil)
	if p := lastPrompt(w.gates["carol"], "ABANDON"); !strings.Contains(p, "admission could not be checked") {
		t.Fatalf("reset prompt: %q", p)
	}
	w.do("carol", "team-join", map[string]string{"name": "carol"}, code2, nil)
	for _, it := range w.internal("carol", vault.TypeTeamIdentity) {
		if _, ok := it.Field("joining"); ok {
			t.Fatal("a completed join kept its marker")
		}
	}
}

// TestTeamResetActiveNeedsAbandon (R35): an active member identity is
// refused without abandon=1; with it the prompt warns, and the identity
// and its cached grants go.
func TestTeamResetActiveNeedsAbandon(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	w.grant("carol", item, "1h", "0")
	w.do("carol", "team-get", map[string]string{"item": item}, nil, nil)
	before := len(w.gates["carol"].prompted())
	if _, err := w.cl["carol"].Team("team-reset", nil, nil, nil); err == nil || !strings.Contains(err.Error(), "abandon=1 removes it") {
		t.Fatalf("reset of an active identity: %v", err)
	}
	if len(w.gates["carol"].prompted()) != before {
		t.Fatal("a refused reset prompted")
	}
	w.gates["carol"].set(1)
	if _, err := w.cl["carol"].Team("team-reset", map[string]string{"abandon": "1"}, nil, nil); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied abandon: %v", err)
	}
	if len(w.internal("carol", vault.TypeTeamIdentity)) != 1 || len(w.internal("carol", vault.TypeTeamGrant)) != 1 {
		t.Fatal("a denied abandon removed items")
	}
	w.gates["carol"].set(0)
	w.do("carol", "team-reset", map[string]string{"abandon": "1"}, nil, nil)
	p := lastPrompt(w.gates["carol"], "ABANDON")
	for _, want := range []string{"ACTIVE member identity", "1 cached grants", "cannot be undone", "new invite"} {
		if !strings.Contains(p, want) {
			t.Fatalf("abandon prompt %q lacks %q", p, want)
		}
	}
	if len(w.internal("carol", vault.TypeTeamIdentity)) != 0 || len(w.internal("carol", vault.TypeTeamGrant)) != 0 {
		t.Fatal("abandon kept team items")
	}
	evs := resetEvents(w.env["carol"], t)
	if len(evs) != 1 || evs[0].Action != "abandon" {
		t.Fatalf("abandon audit: %+v", evs)
	}
	if _, err := w.cl["carol"].Team("team-get", map[string]string{"item": item}, nil, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get after abandon: %v", err)
	}
}

// TestTeamJoinMarkerClearedOnceAdmitted (R35): a join interrupted by a
// lock after the server took the request is finished once the log admits
// the member; the identity is then active and reset needs abandon=1.
func TestTeamJoinMarkerClearedOnceAdmitted(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	code := w.do("alice", "team-invite", nil, nil, nil)
	st := newStall()
	st.typ = proto.TypeJoinRequest
	w.agent("carol", st.dial)
	st.arm()
	done := make(chan error, 1)
	go func() {
		_, err := w.env["carol"].client(t).Team("team-join", map[string]string{"name": "carol"}, code, nil)
		done <- err
	}()
	select {
	case <-st.stalled:
	case <-time.After(10 * time.Second):
		t.Fatal("no join request")
	}
	if err := w.cl["carol"].Lock(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrLocked) {
		t.Fatalf("interrupted join: %v", err)
	}
	st.mu.Lock()
	st.armed = false
	st.mu.Unlock()
	if _, err := w.cl["carol"].Unlock(pass); err != nil {
		t.Fatal(err)
	}
	w.sync("alice")
	var joins []JoinInfo
	w.do("alice", "team-admit-list", nil, nil, &joins)
	if len(joins) != 1 {
		t.Fatalf("the server did not take the join: %+v", joins)
	}
	var p PendingInfo
	w.do("alice", "team-admit", map[string]string{"join": joins[0].ID, "scope": "ops"}, nil, &p)
	w.do("bob", "team-cosign", map[string]string{"id": p.ID}, nil, nil)
	w.f.CoSign()
	w.sync("carol")
	for _, it := range w.internal("carol", vault.TypeTeamIdentity) {
		if _, ok := it.Field("joining"); ok {
			t.Fatal("an admitted member kept the joining marker")
		}
	}
	if _, err := w.cl["carol"].Team("team-reset", nil, nil, nil); err == nil || !strings.Contains(err.Error(), "abandon=1 removes it") {
		t.Fatalf("reset of an admitted member: %v", err)
	}
}

// TestTeamFoundFinishAfterResetPinsNothing: a team-reset and a new
// team-found-start while team-found-finish waits in its prompt leave the
// new identity without a pinned genesis, and the finish is refused.
func TestTeamFoundFinishAfterResetPinsNothing(t *testing.T) {
	w := newTeamWorld(t)
	w.stopBeforeFinish = true
	w.found()
	g := w.gates["alice"]
	g.set(2)
	g.mu.Lock()
	entered, release := g.entered, g.release
	g.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		_, err := w.env["alice"].client(t).Team("team-found-finish", nil, w.answer, nil)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("found-finish did not prompt")
	}
	g.set(0)
	w.do("alice", "team-reset", nil, nil, nil)
	sec := encodeParts([]Part{{Name: "token", Value: w.f.Token[:]}, {Name: "knock", Value: w.f.BootKnock}})
	w.do("alice", "team-found-start", map[string]string{"name": "alice", "team": "acme2", "server": w.f.Addr,
		"node": client.B64.EncodeToString(w.f.Node), "witnesses": client.B64.EncodeToString(w.f.WitnessKeys()[0]), "quorum": "1"}, sec, nil)
	close(release)
	if err := <-done; err == nil || !strings.Contains(err.Error(), "identity changed") {
		t.Fatalf("found-finish over a new identity: %v", err)
	}
	ids := w.internal("alice", vault.TypeTeamIdentity)
	if len(ids) != 1 {
		t.Fatalf("%d identities", len(ids))
	}
	if _, ok := ids[0].Field("genesis"); ok {
		t.Fatal("the new identity got the old founding's genesis pinned")
	}
	if _, ok := ids[0].Field("founding"); !ok {
		t.Fatal("the new founding's marker was cleared")
	}
}

// TestTeamPersistChecksIdentity: a session persists only into the
// identity item it was loaded from.
func TestTeamPersistChecksIdentity(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	e := w.env["alice"]
	e.srv.mu.Lock()
	defer e.srv.mu.Unlock()
	ts := e.srv.team
	if ts == nil {
		t.Fatal("no session")
	}
	if err := e.srv.teamPersistLocked(e.srv.v, ts); err != nil {
		t.Fatalf("persist: %v", err)
	}
	ts.itemID = "another item"
	if err := e.srv.teamPersistLocked(e.srv.v, ts); !errors.Is(err, errIdentityChanged) {
		t.Fatalf("persist into another identity: %v", err)
	}
}

// TestTeamFoundFinishResume: resume=1 needs the genesis an earlier
// team-found-finish pinned; without it it refuses before any prompt and
// pins nothing. After a real interruption it finishes, and its prompt
// names the co-founder and fingerprint.
func TestTeamFoundFinishResume(t *testing.T) {
	w := newTeamWorld(t)
	var drop atomic.Bool
	w.dials["alice"] = func(ctx context.Context, addr string, sg crypto.Signer, node ed25519.PublicKey, knock []byte) (client.Conn, error) {
		c, err := client.Dial(ctx, addr, sg, node, knock)
		if err != nil {
			return nil, err
		}
		return &replyDrop{Conn: c, drop: &drop}, nil
	}
	w.stopBeforeFinish = true
	w.found()
	before := len(w.gates["alice"].prompted())
	if _, err := w.cl["alice"].Team("team-found-finish", map[string]string{"resume": "1"}, w.answer, nil); err == nil ||
		!strings.Contains(err.Error(), "already pinned") {
		t.Fatalf("resume of an unpinned founding: %v", err)
	}
	if len(w.gates["alice"].prompted()) != before {
		t.Fatal("an unpinned resume prompted")
	}
	ids := w.internal("alice", vault.TypeTeamIdentity)
	if _, ok := ids[0].Field("genesis"); ok {
		t.Fatal("an unpinned resume pinned a genesis")
	}
	if _, ok := ids[0].Field("founding"); !ok {
		t.Fatal("an unpinned resume cleared the founding")
	}
	// A real interruption: the genesis is pinned and the server takes it,
	// but its answer is lost.
	drop.Store(true)
	if _, err := w.cl["alice"].Team("team-found-finish", nil, w.answer, nil); err == nil {
		t.Fatal("finish with a lost answer succeeded")
	}
	drop.Store(false)
	w.do("alice", "team-found-finish", map[string]string{"resume": "1"}, w.answer, nil)
	p := lastPrompt(w.gates["alice"], "finish founding")
	if !strings.Contains(p, `with "bob" (fingerprint `) {
		t.Fatalf("resume prompt: %q", p)
	}
	w.f.CoSign()
	w.sync("alice")
}

// replyDrop loses the server's answer to the genesis append while drop
// is set (the server has processed it).
type replyDrop struct {
	client.Conn
	drop *atomic.Bool
	boot bool
}

func (c *replyDrop) WriteFrame(typ uint16, b []byte) error {
	c.boot = typ == proto.TypeAppendLog && c.drop.Load()
	return c.Conn.WriteFrame(typ, b)
}

func (c *replyDrop) ReadFrame() (uint16, []byte, error) {
	typ, b, err := c.Conn.ReadFrame()
	if c.boot && err == nil {
		return 0, nil, errors.New("connection reset")
	}
	return typ, b, err
}

// TestTeamFailedSaveRetriedBeforeAck (R27): a sync whose vault save fails
// sends no Ack; the next sync saves before it acknowledges, even though
// nothing new arrived.
func TestTeamFailedSaveRetriedBeforeAck(t *testing.T) {
	w := newTeamWorld(t)
	var mu sync.Mutex
	saves, failNext, savesAtAck := 0, false, []int{}
	w.dials["carol"] = func(ctx context.Context, addr string, sg crypto.Signer, node ed25519.PublicKey, knock []byte) (client.Conn, error) {
		c, err := client.Dial(ctx, addr, sg, node, knock)
		if err != nil {
			return nil, err
		}
		return &ackSpy{Conn: c, fn: func() { mu.Lock(); savesAtAck = append(savesAtAck, saves); mu.Unlock() }}, nil
	}
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	var rq map[string]string
	w.do("carol", "team-request", map[string]string{"item": item, "duration": "1h"}, nil, &rq)
	w.sync("alice")
	w.do("alice", "team-approve", map[string]string{"request": rq["request"], "duration": "1h"}, nil, nil)
	real := saveVault
	carolV := w.env["carol"].srv.v
	saveVault = func(v *vault.Vault) error {
		mu.Lock()
		defer mu.Unlock()
		if v == carolV {
			if failNext {
				failNext = false
				return errors.New("disk full")
			}
			saves++
		}
		return real(v)
	}
	t.Cleanup(func() { saveVault = real })
	mu.Lock()
	failNext, savesAtAck = true, nil
	mu.Unlock()
	if _, err := w.cl["carol"].Team("team-sync", nil, nil, nil); err == nil {
		t.Fatal("a sync whose save failed succeeded")
	}
	mu.Lock()
	if len(savesAtAck) != 0 {
		t.Fatal("acknowledged mail the vault failed to save")
	}
	mu.Unlock()
	w.sync("carol")
	mu.Lock()
	defer mu.Unlock()
	if len(savesAtAck) == 0 || savesAtAck[0] < 1 {
		t.Fatalf("acked before the retried save: saves at ack %v", savesAtAck)
	}
}

// ackSpy runs fn as each MailAck is sent.
type ackSpy struct {
	client.Conn
	fn func()
}

func (c *ackSpy) WriteFrame(typ uint16, b []byte) error {
	if typ == proto.TypeMailAck {
		c.fn()
	}
	return c.Conn.WriteFrame(typ, b)
}

// TestTeamResetAdmittedJoinNeedsAbandon: a join interrupted by a lock that
// the log already admitted is active: reset without abandon checks the
// verified log first and refuses.
func TestTeamResetAdmittedJoinNeedsAbandon(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	code := w.do("alice", "team-invite", nil, nil, nil)
	st := newStall()
	st.typ = proto.TypeJoinRequest
	w.agent("carol", st.dial)
	st.arm()
	done := make(chan error, 1)
	go func() {
		_, err := w.env["carol"].client(t).Team("team-join", map[string]string{"name": "carol"}, code, nil)
		done <- err
	}()
	select {
	case <-st.stalled:
	case <-time.After(10 * time.Second):
		t.Fatal("no join request")
	}
	if err := w.cl["carol"].Lock(); err != nil {
		t.Fatal(err)
	}
	<-done
	st.mu.Lock()
	st.armed = false
	st.mu.Unlock()
	if _, err := w.cl["carol"].Unlock(pass); err != nil {
		t.Fatal(err)
	}
	w.sync("alice")
	var joins []JoinInfo
	w.do("alice", "team-admit-list", nil, nil, &joins)
	var p PendingInfo
	w.do("alice", "team-admit", map[string]string{"join": joins[0].ID, "scope": "ops"}, nil, &p)
	w.do("bob", "team-cosign", map[string]string{"id": p.ID}, nil, nil)
	w.f.CoSign()
	// carol has not synced: her identity still carries the marker.
	before := len(w.gates["carol"].prompted())
	if _, err := w.cl["carol"].Team("team-reset", nil, nil, nil); err == nil || !strings.Contains(err.Error(), "abandon=1 removes it") {
		t.Fatalf("soft reset of an admitted join: %v", err)
	}
	if len(w.gates["carol"].prompted()) != before || len(w.internal("carol", vault.TypeTeamIdentity)) != 1 {
		t.Fatal("the refused reset prompted or removed the identity")
	}
}

// TestTeamResetJoinServerUnreachable: with the server unreachable a
// "joining" identity's admission cannot be checked; reset without abandon
// is refused before any prompt, and abandon=1 shows the ABANDON prompt.
func TestTeamResetJoinServerUnreachable(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	code := w.do("alice", "team-invite", nil, nil, nil)
	var down atomic.Bool
	st := newStall()
	st.typ = proto.TypeJoinRequest
	w.agent("carol", func(ctx context.Context, addr string, sg crypto.Signer, node ed25519.PublicKey, knock []byte) (client.Conn, error) {
		if down.Load() {
			return nil, errors.New("connection refused")
		}
		return st.dial(ctx, addr, sg, node, knock)
	})
	st.arm()
	done := make(chan error, 1)
	go func() {
		_, err := w.env["carol"].client(t).Team("team-join", map[string]string{"name": "carol"}, code, nil)
		done <- err
	}()
	select {
	case <-st.stalled:
	case <-time.After(10 * time.Second):
		t.Fatal("no join request")
	}
	if err := w.cl["carol"].Lock(); err != nil {
		t.Fatal(err)
	}
	<-done
	if _, err := w.cl["carol"].Unlock(pass); err != nil {
		t.Fatal(err)
	}
	// Admitted meanwhile, but carol cannot reach the server to see it.
	w.sync("alice")
	var joins []JoinInfo
	w.do("alice", "team-admit-list", nil, nil, &joins)
	var p PendingInfo
	w.do("alice", "team-admit", map[string]string{"join": joins[0].ID, "scope": "ops"}, nil, &p)
	w.do("bob", "team-cosign", map[string]string{"id": p.ID}, nil, nil)
	w.f.CoSign()
	down.Store(true)
	before := len(w.gates["carol"].prompted())
	if _, err := w.cl["carol"].Team("team-reset", nil, nil, nil); err == nil || !strings.Contains(err.Error(), "admission could not be checked") {
		t.Fatalf("soft reset with the server unreachable: %v", err)
	}
	if len(w.gates["carol"].prompted()) != before || len(w.internal("carol", vault.TypeTeamIdentity)) != 1 {
		t.Fatal("the refused reset prompted or removed the identity")
	}
	w.do("carol", "team-reset", map[string]string{"abandon": "1"}, nil, nil)
	pr := lastPrompt(w.gates["carol"], "ABANDON")
	for _, want := range []string{"may be an ACTIVE member", "admission could not be checked", "cannot be undone"} {
		if !strings.Contains(pr, want) {
			t.Fatalf("abandon prompt %q lacks %q", pr, want)
		}
	}
	if len(w.internal("carol", vault.TypeTeamIdentity)) != 0 {
		t.Fatal("abandon kept the identity")
	}
}
