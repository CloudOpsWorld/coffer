package agent

import (
	"bytes"
	"errors"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/team/client"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/vault"
)

// headWithGenesis returns the encoded co-signed head b naming genesis g.
func headWithGenesis(t *testing.T, b []byte, g [32]byte) []byte {
	t.Helper()
	ch, err := proto.UnmarshalCoSigned(b)
	if err != nil {
		t.Fatal(err)
	}
	ch.Head.GenesisHash = g
	return proto.MarshalCoSigned(ch)
}

// forkHead returns the encoded co-signed head b with another root.
func forkHead(t *testing.T, b []byte) []byte {
	t.Helper()
	ch, err := proto.UnmarshalCoSigned(b)
	if err != nil {
		t.Fatal(err)
	}
	ch.Head.Root[0] ^= 1
	return proto.MarshalCoSigned(ch)
}

// Task 11: invites and two-admin admission (spec §9.2), the clock (§10.2,
// Review Focus 1) and the newcomer's knock key (N13).

// joinOut is team-join's answer.
type joinOut struct {
	Fingerprint string `json:"fingerprint"`
	Team        string `json:"team"`
	Scope       string `json:"scope"`
}

// waitOut is team-join-wait's answer.
type waitOut struct {
	Admitted    bool   `json:"admitted"`
	Fingerprint string `json:"fingerprint"`
	LogSize     uint64 `json:"log_size"`
}

// invite has alice invite to scope and name join with the code; it returns
// the code and the fingerprint team-join shows.
func (w *teamWorld) inviteJoin(name, scope string) ([]byte, string) {
	w.t.Helper()
	var args map[string]string
	if scope != "" {
		args = map[string]string{"scope": scope}
	}
	code := w.do("alice", "team-invite", args, nil, nil)
	if _, ok := w.cl[name]; !ok {
		w.agent(name, nil)
	}
	var j joinOut
	w.do(name, "team-join", map[string]string{"name": name}, code, &j)
	if j.Fingerprint == "" {
		w.t.Fatalf("team-join showed no fingerprint: %+v", j)
	}
	return code, j.Fingerprint
}

// joinOf returns admin's inbox entry for name's join request.
func (w *teamWorld) joinOf(admin, name string) JoinInfo {
	w.t.Helper()
	w.sync(admin)
	var joins []JoinInfo
	w.do(admin, "team-admit-list", nil, nil, &joins)
	for _, j := range joins {
		if j.Name == name {
			return j
		}
	}
	w.t.Fatalf("%s has no join request from %s: %+v", admin, name, joins)
	return JoinInfo{}
}

func (w *teamWorld) pending(admin string) []PendingInfo {
	w.t.Helper()
	var ps []PendingInfo
	w.do(admin, "team-pending", nil, nil, &ps)
	return ps
}

func (w *teamWorld) joinWait(name string) waitOut {
	w.t.Helper()
	var o waitOut
	w.do(name, "team-join-wait", map[string]string{"timeout": "1"}, nil, &o)
	return o
}

// TestJoinTwoAdmins: the invite names a scope; the newcomer sees its
// fingerprint; one admin's admit (typing it) leaves the newcomer pending;
// a second admin's admit (typing it too) makes it a member; the member's
// sync verifies the log back to the pinned genesis, and each admin's
// comparison is on record (local audit and a signed event on the server).
func TestJoinTwoAdmins(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	_, fp := w.inviteJoin("carol", "ops")
	if o := w.joinWait("carol"); o.Admitted || o.Fingerprint != fp {
		t.Fatalf("before admission: %+v", o)
	}
	j := w.joinOf("alice", "carol")
	if j.Fingerprint != fp || j.Scope != "ops" || j.InvitedBy != "alice" {
		t.Fatalf("join request %+v (fingerprint %s)", j, fp)
	}
	// The admin types what the newcomer reads out: case, spaces and
	// dashes do not matter.
	typed := strings.ToLower(strings.ReplaceAll(fp, "-", " "))
	w.do("alice", "team-admit", map[string]string{"join": j.ID, "fingerprint": typed}, nil, nil)
	if ps := w.pending("bob"); len(ps) != 1 || !strings.Contains(ps[0].Change, fp) {
		t.Fatalf("pending after one admit: %+v", ps)
	}
	w.f.CoSign()
	if o := w.joinWait("carol"); o.Admitted {
		t.Fatal("one admin's admit made a member")
	}
	jb := w.joinOf("bob", "carol")
	w.do("bob", "team-admit", map[string]string{"join": jb.ID, "fingerprint": fp}, nil, nil)
	w.f.CoSign()
	o := w.joinWait("carol")
	if !o.Admitted || o.Fingerprint != fp {
		t.Fatalf("after two admits: %+v", o)
	}
	var st, ast TeamStatus
	w.do("carol", "team-status", nil, nil, &st)
	w.sync("alice")
	w.do("alice", "team-status", nil, nil, &ast)
	if st.Me != "carol" || !slicesEqual(st.Scopes, []string{"ops"}) || st.LogSize != ast.LogSize || st.LogSize < 3 {
		t.Fatalf("carol's status %+v (alice's log %d)", st, ast.LogSize)
	}
	for _, it := range w.internal("carol", vault.TypeTeamIdentity) {
		if _, ok := it.Field("joining"); ok {
			t.Fatal("admitted member kept the joining marker")
		}
	}
	// The inbox entry goes once the log shows the member.
	var joins []JoinInfo
	w.do("alice", "team-admit-list", nil, nil, &joins)
	if len(joins) != 0 {
		t.Fatalf("join request kept after admission: %+v", joins)
	}
	for _, admin := range []string{"alice", "bob"} {
		var compared bool
		for _, ev := range w.env[admin].events(t) {
			if ev.Kind == audit.KindTeamAdmit && strings.Contains(ev.Method, "compared fingerprint "+fp) && strings.Contains(ev.Method, " at ") {
				compared = true
			}
		}
		if !compared {
			t.Fatalf("%s's comparison not audited", admin)
		}
	}
	if n, _ := filepath.Glob(filepath.Join(w.f.Dir, "audit", "*", "*")); len(n) < 2 {
		t.Fatalf("%d signed audit events on the server, want the two comparisons", len(n))
	}
}

func slicesEqual(a, b []string) bool { return strings.Join(a, ",") == strings.Join(b, ",") }

// TestAdmitWrongFingerprint: a mistyped fingerprint is refused before any
// prompt, and nothing is signed or proposed; the same holds for the second
// admin.
func TestAdmitWrongFingerprint(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	_, fp := w.inviteJoin("carol", "ops")
	j := w.joinOf("alice", "carol")
	wrong := []byte(fp)
	if wrong[0] == 'A' {
		wrong[0] = 'B'
	} else {
		wrong[0] = 'A'
	}
	before := len(w.gates["alice"].prompted())
	_, err := w.cl["alice"].Team("team-admit", map[string]string{"join": j.ID, "fingerprint": string(wrong)}, nil, nil)
	if !errors.Is(err, ErrBadRequest) || !strings.Contains(err.Error(), "fingerprint typed does not match") {
		t.Fatalf("wrong fingerprint: %v", err)
	}
	if _, err := w.cl["alice"].Team("team-admit", map[string]string{"join": j.ID}, nil, nil); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("no fingerprint: %v", err)
	}
	if len(w.gates["alice"].prompted()) != before {
		t.Fatal("a refused fingerprint reached the prompt")
	}
	if ps := w.pending("bob"); len(ps) != 0 {
		t.Fatalf("a mistyped fingerprint proposed: %+v", ps)
	}
	var denied bool
	for _, ev := range w.env["alice"].events(t) {
		if ev.Kind == audit.KindDenied && strings.Contains(ev.Method, "team-admit") && strings.Contains(ev.Method, "fingerprint typed does not match") {
			denied = true
		}
	}
	if !denied {
		t.Fatal("refused fingerprint not audited")
	}
	// The second admin mistypes too: nothing is co-signed.
	w.do("alice", "team-admit", map[string]string{"join": j.ID, "fingerprint": fp}, nil, nil)
	jb := w.joinOf("bob", "carol")
	if _, err := w.cl["bob"].Team("team-admit", map[string]string{"join": jb.ID, "fingerprint": string(wrong)}, nil, nil); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("second admin's wrong fingerprint: %v", err)
	}
	w.f.CoSign()
	if o := w.joinWait("carol"); o.Admitted {
		t.Fatal("admitted on a mistyped co-signature")
	}
	if ps := w.pending("bob"); len(ps) != 1 {
		t.Fatalf("pending after the refused co-sign: %+v", ps)
	}
}

// TestAdmitSameAdminTwice: the admin who proposed an admission cannot be
// its second signer; and an admission cannot be co-signed without typing
// the fingerprint (team-cosign refuses it).
func TestAdmitSameAdminTwice(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	_, fp := w.inviteJoin("carol", "ops")
	j := w.joinOf("alice", "carol")
	w.do("alice", "team-admit", map[string]string{"join": j.ID, "fingerprint": fp}, nil, nil)
	w.sync("alice")
	if _, err := w.cl["alice"].Team("team-admit", map[string]string{"join": j.ID, "fingerprint": fp}, nil, nil); !errors.Is(err, ErrSameAdmin) {
		t.Fatalf("same admin twice: %v", err)
	}
	ps := w.pending("bob")
	if len(ps) != 1 {
		t.Fatalf("pending %+v", ps)
	}
	if _, err := w.cl["bob"].Team("team-cosign", map[string]string{"id": ps[0].ID}, nil, nil); err == nil || !strings.Contains(err.Error(), "team-admit") {
		t.Fatalf("co-sign of an admission without the fingerprint: %v", err)
	}
	w.f.CoSign()
	if o := w.joinWait("carol"); o.Admitted {
		t.Fatal("admitted by one admin")
	}
}

// TestInviteTokenSingleUse: a second newcomer with the same code is
// refused by the server (unknown or used invite) and keeps no identity.
func TestInviteTokenSingleUse(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	code, _ := w.inviteJoin("carol", "ops")
	w.do("alice", "team-invite", nil, nil, nil) // another invite stays open: strangers reach the server
	w.agent("dave", nil)
	_, err := w.cl["dave"].Team("team-join", map[string]string{"name": "dave"}, code, nil)
	if err == nil || !strings.Contains(err.Error(), "used invite") {
		t.Fatalf("second use of a token: %v", err)
	}
	if n := len(w.internal("dave", vault.TypeTeamIdentity)); n != 0 {
		t.Fatalf("%d identities after a refused join", n)
	}
	if j := w.joinOf("alice", "carol"); j.Name != "carol" {
		t.Fatal("first join lost")
	}
}

// TestInviteExpired: an invite works for 7 days and no longer: the
// server refuses the token as expired (a code whose own expiry is forged
// later, knocking with another open invite's key, reaches it); the refused
// newcomer keeps no identity.
func TestInviteExpired(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	code1 := w.do("alice", "team-invite", nil, nil, nil)
	code2 := w.do("alice", "team-invite", nil, nil, nil)
	w.agent("carol", nil)
	w.agent("dave", nil)
	w.f.Advance(7*24*time.Hour - time.Hour)
	w.sync("alice", "bob")
	var j joinOut
	w.do("carol", "team-join", map[string]string{"name": "carol"}, code1, &j)
	w.f.Advance(2 * time.Hour)
	open := w.do("alice", "team-invite", nil, nil, nil) // keeps the server open to strangers
	var openKey []byte
	reInvite(t, open, func(ic *inviteCode) { openKey = bytes.Clone(ic.Knock) })
	forged := reInvite(t, code2, func(ic *inviteCode) {
		ic.Expires = w.f.Clock.Now().Add(time.Hour).Unix()
		ic.Knock = openKey
	})
	_, err := w.cl["dave"].Team("team-join", map[string]string{"name": "dave"}, forged, nil)
	if !errors.Is(err, ErrExpired) || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired invite: %v", err)
	}
	if n := len(w.internal("dave", vault.TypeTeamIdentity)); n != 0 {
		t.Fatalf("%d identities after an expired invite", n)
	}
	// The code as issued is refused by the agent itself.
	if _, err := w.cl["dave"].Team("team-join", map[string]string{"name": "dave"}, code2, nil); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired code: %v", err)
	}
}

// TestJoinPinsGenesis: an invite whose genesis is not the server's log's
// is refused at the newcomer's first sync (it never learns another log);
// so is one whose co-signed head the server's log does not extend.
func TestJoinPinsGenesis(t *testing.T) {
	TestTeamInvitePinsGenesis(t) // genesis: zero refused at join, wrong refused at the first sync

	w := newTeamWorld(t)
	w.found()
	code := w.do("alice", "team-invite", map[string]string{"scope": "ops"}, nil, nil)
	w.agent("carol", nil)
	forked := reInvite(t, code, func(ic *inviteCode) { ic.Head = forkHead(t, ic.Head) })
	var j joinOut
	w.do("carol", "team-join", map[string]string{"name": "carol"}, forked, &j)
	w.admitJoin(w.joinOf("alice", "carol"), "ops")
	w.f.CoSign()
	_, err := w.cl["carol"].Team("team-join-wait", map[string]string{"timeout": "1"}, nil, nil)
	if !errors.Is(err, ErrTeam) || !strings.Contains(err.Error(), "fork") {
		t.Fatalf("log not extending the invite's head: %v", err)
	}
}

// TestKnockClockWindow (Review Focus 1, spec §10.2): a member whose clock
// is more than 90 s off cannot knock, and the error names the clock; 60 s
// off still works.
func TestKnockClockWindow(t *testing.T) {
	w := newTeamWorld(t)
	var skew atomic.Int64
	w.dials["carol"] = client.DialAt(func() time.Time { return time.Now().Add(time.Duration(skew.Load())) })
	w.found()
	w.admit("carol", nil)
	skew.Store(int64(100 * time.Second))
	_, err := w.cl["carol"].Team("team-sync", nil, nil, nil)
	if !errors.Is(err, ErrTeam) || !strings.Contains(err.Error(), "clock") || !strings.Contains(err.Error(), "90 seconds") {
		t.Fatalf("knock 100 s ahead: %v", err)
	}
	skew.Store(int64(-100 * time.Second))
	if _, err := w.cl["carol"].Team("team-sync", nil, nil, nil); err == nil || !strings.Contains(err.Error(), "clock") {
		t.Fatalf("knock 100 s behind: %v", err)
	}
	skew.Store(int64(60 * time.Second))
	w.sync("carol")
}

var clockRE = regexp.MustCompile(`clock off by (\d+) s`)

// TestTeamStatusClockOff: team-status compares the local clock with the
// newest head's time and says "clock off by N s" when it can tell: a head
// from the future (this clock behind), or one older than a server serves
// (this clock ahead); not for a normal head.
func TestTeamStatusClockOff(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	var st TeamStatus
	w.do("carol", "team-status", nil, nil, &st)
	if st.Clock != "" {
		t.Fatalf("clock reported with no skew: %q", st.Clock)
	}
	for _, c := range []struct {
		skew     time.Duration
		min, max int
		word     string
	}{
		{-100 * time.Second, 99, 160, "behind"},
		{10 * time.Minute, 300, 360, "ahead"},
	} {
		w.skewAgent("carol", c.skew)
		w.sync("carol")
		w.do("carol", "team-status", nil, nil, &st)
		m := clockRE.FindStringSubmatch(st.Clock)
		if m == nil || !strings.Contains(st.Clock, c.word) {
			t.Fatalf("skew %v: clock %q", c.skew, st.Clock)
		}
		if n, _ := strconv.Atoi(m[1]); n < c.min || n > c.max {
			t.Fatalf("skew %v: %q", c.skew, st.Clock)
		}
	}
}

// skewAgent relocks name's agent with its team clock off by d.
func (w *teamWorld) skewAgent(name string, d time.Duration) {
	w.t.Helper()
	if err := w.cl[name].Lock(); err != nil {
		w.t.Fatal(err)
	}
	e := w.env[name]
	e.srv.mu.Lock()
	e.srv.teamNow = func() time.Time { return w.f.Clock.Now().Add(d) }
	e.srv.mu.Unlock()
	if _, err := w.cl[name].Unlock(pass); err != nil {
		w.t.Fatal(err)
	}
}

// TestJoinKnockAfterRotation (N13): the invite code carries the invite's
// own knock key, not the team's. A newcomer admitted more than 24 h after
// a knock rotation (its old team key long gone) still reaches the server
// with it, takes the team's current key over its first member session,
// and keeps working after the invite's key has lapsed.
func TestJoinKnockAfterRotation(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("erin", nil)
	code, _ := w.inviteJoin("carol", "ops")
	raw, err := inviteFromText(code)
	if err != nil {
		t.Fatal(err)
	}
	ic, err := unmarshalInviteCode(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range w.f.Server.TeamKnockKeys() {
		if bytes.Equal(k, ic.Knock) {
			t.Fatal("the invite code carries the team's knock key")
		}
	}
	// erin leaves: the team key rotates; the members take the new one.
	w.govern("alice", "bob", map[string]string{"change": "member-remove", "member": "erin", "scope": "ops"})
	w.f.Advance(2 * time.Hour)
	w.sync("alice", "bob")
	old := w.f.Server.TeamKnockKeys()
	w.f.Advance(25 * time.Hour)
	w.sync("alice", "bob")
	if now := w.f.Server.TeamKnockKeys(); len(now) != 1 || len(old) < 2 || !bytes.Equal(now[0], old[0]) {
		t.Fatalf("rotation: %d keys before, %d after", len(old), len(now))
	}
	w.admitJoin(w.joinOf("alice", "carol"), "ops")
	w.f.CoSign()
	if o := w.joinWait("carol"); !o.Admitted {
		t.Fatalf("not admitted: %+v", o)
	}
	held := func() []byte {
		for _, it := range w.internal("carol", vault.TypeTeamIdentity) {
			e := w.env["carol"]
			e.srv.mu.Lock()
			k := unb64(reveal(e.srv.v, it, "knock-key"))
			e.srv.mu.Unlock()
			return k
		}
		return nil
	}
	if k := held(); !bytes.Equal(k, w.f.Server.TeamKnockKeys()[0]) {
		t.Fatal("the admitted member did not take the team's current knock key")
	}
	// The invite's key lapses; the member still syncs.
	w.f.Advance(9 * 24 * time.Hour)
	w.sync("alice", "bob", "carol")
}

// TestJoinWaitLock: a lock while team-join-wait polls ends it at once with
// "locked".
func TestJoinWaitLock(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.inviteJoin("carol", "ops")
	done := make(chan error, 1)
	go func() {
		_, err := w.env["carol"].client(t).Team("team-join-wait", map[string]string{"timeout": "60"}, nil, nil)
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	if err := w.cl["carol"].Lock(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrLocked) {
			t.Fatalf("join-wait after lock: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("join-wait did not end at the lock")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("lock took %v", d)
	}
}

// inviteKey returns the knock key an invite code carries.
func inviteKey(t *testing.T, code []byte) []byte {
	var k []byte
	reInvite(t, code, func(ic *inviteCode) { k = bytes.Clone(ic.Knock) })
	return k
}

func listed(keys [][]byte, k []byte) bool {
	for _, x := range keys {
		if bytes.Equal(x, k) {
			return true
		}
	}
	return false
}

// TestJoinSlowSecondAdmin (fix round 1 I-1): the second admin signs 12
// days after the join request (the proposal, made on day 6, is still
// good): the newcomer is admitted, reaches the server with its invite key,
// takes the team's; its next session (with the team's key) retires the
// invite key from the listener.
func TestJoinSlowSecondAdmin(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	code, fp := w.inviteJoin("carol", "ops")
	k := inviteKey(t, code)
	w.f.Advance(6 * 24 * time.Hour)
	w.sync("alice", "bob")
	j := w.joinOf("alice", "carol")
	w.do("alice", "team-admit", map[string]string{"join": j.ID, "fingerprint": fp}, nil, nil)
	w.f.Advance(6 * 24 * time.Hour)
	w.sync("alice", "bob")
	if !listed(w.f.Server.KnockKeys(), k) {
		t.Fatal("the newcomer's invite key left before the admission")
	}
	w.do("bob", "team-admit", map[string]string{"join": w.joinOf("bob", "carol").ID, "fingerprint": fp}, nil, nil)
	w.f.CoSign()
	if o := w.joinWait("carol"); !o.Admitted {
		t.Fatalf("not admitted: %+v", o)
	}
	if !listed(w.f.Server.KnockKeys(), k) {
		t.Fatal("the invite key left before the member came with the team's")
	}
	w.sync("carol") // with the team's key now
	if listed(w.f.Server.KnockKeys(), k) {
		t.Fatal("the invite key outlived the member's first team-key session")
	}
	w.sync("carol")
}

// TestJoinTooLateToPropose: an admission is not proposed for a join request
// more than 7 days old (it could not complete while the newcomer can reach
// the server).
func TestJoinTooLateToPropose(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	_, fp := w.inviteJoin("carol", "ops")
	w.f.Advance(7*24*time.Hour + time.Hour)
	w.sync("alice")
	_, err := w.cl["alice"].Team("team-admit", map[string]string{"join": w.joinOf("alice", "carol").ID, "fingerprint": fp}, nil, nil)
	if !errors.Is(err, ErrExpired) || !strings.Contains(err.Error(), "new invite") {
		t.Fatalf("late admission: %v", err)
	}
	if ps := w.pending("bob"); len(ps) != 0 {
		t.Fatalf("pending: %+v", ps)
	}
}

// TestJoinWaitClock (fix round 1 I-2): while the invite's key is live, a
// knock the server ignores is this clock: team-join-wait says so (90 s)
// instead of "not admitted yet".
func TestJoinWaitClock(t *testing.T) {
	w := newTeamWorld(t)
	var skew atomic.Int64
	w.dials["carol"] = client.DialAt(func() time.Time { return time.Now().Add(time.Duration(skew.Load())) })
	w.found()
	w.inviteJoin("carol", "ops")
	if o := w.joinWait("carol"); o.Admitted {
		t.Fatal("admitted")
	}
	skew.Store(int64(100 * time.Second))
	_, err := w.cl["carol"].Team("team-join-wait", map[string]string{"timeout": "5"}, nil, nil)
	if !errors.Is(err, ErrTeam) || !strings.Contains(err.Error(), "clock") || !strings.Contains(err.Error(), "90 seconds") {
		t.Fatalf("join-wait with a clock 100 s ahead: %v", err)
	}
}

// TestInviteCancelOp (R37): team-invite-cancel by id or by code; a join
// with a cancelled code is refused; a plain member cannot cancel; a
// cancelled used invite stops its newcomer reaching the server.
func TestInviteCancelOp(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("erin", nil) // a plain member
	var inv struct {
		ID string `json:"id"`
	}
	code := w.do("alice", "team-invite", map[string]string{"scope": "ops"}, nil, &inv)
	if len(inv.ID) != 64 {
		t.Fatalf("invite id %q", inv.ID)
	}
	if _, err := w.cl["erin"].Team("team-invite-cancel", map[string]string{"id": inv.ID}, nil, nil); !errors.Is(err, ErrTeam) || !strings.Contains(err.Error(), "admin") {
		t.Fatalf("plain member's cancel: %v", err)
	}
	w.do("bob", "team-invite-cancel", nil, code, nil) // a team admin, by code
	if listed(w.f.Server.KnockKeys(), inviteKey(t, code)) {
		t.Fatal("cancelled invite's key still on the listener")
	}
	w.do("alice", "team-invite", nil, nil, nil) // another stays open: strangers reach the server
	w.agent("carol", nil)
	if _, err := w.cl["carol"].Team("team-join", map[string]string{"name": "carol"}, code, nil); err == nil {
		t.Fatal("join with a cancelled code")
	}
	if n := len(w.internal("carol", vault.TypeTeamIdentity)); n != 0 {
		t.Fatalf("%d identities after a cancelled code", n)
	}

	// Used, not admitted: cancelled, the newcomer can no longer knock.
	code2, _ := w.inviteJoin("dave", "ops")
	w.do("alice", "team-invite-cancel", nil, code2, nil)
	if listed(w.f.Server.KnockKeys(), inviteKey(t, code2)) {
		t.Fatal("cancelled used invite's key still on the listener")
	}
	if _, err := w.cl["dave"].Team("team-join-wait", map[string]string{"timeout": "5"}, nil, nil); !errors.Is(err, ErrTeam) {
		t.Fatalf("join-wait after cancel: %v", err)
	}
}

// TestAdmitConcurrentProposals (m-2): two admins proposed the same
// admission at once; the next team-admit co-signs the other admin's
// proposal instead of refusing as "already signed".
func TestAdmitConcurrentProposals(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	_, fp := w.inviteJoin("carol", "ops")
	j := w.joinOf("alice", "carol")
	w.do("alice", "team-admit", map[string]string{"join": j.ID, "fingerprint": fp}, nil, nil)
	// bob proposes the same admission himself (racing alice).
	ji := w.joinOf("bob", "carol")
	e := w.env["bob"]
	e.srv.mu.Lock()
	c := e.srv.team.c
	e.srv.mu.Unlock()
	var pub []byte
	for _, b := range c.Inbox().Joins {
		if joinID(b) == ji.ID {
			pub = b
		}
	}
	info, err := c.DescribeJoin(pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Propose(t.Context(), teamlog.KindMemberAdd, func(h teamlog.Header) []byte {
		return teamlog.MemberAdd{Header: h, Member: info.Public, Name: info.Name, Scope: "ops"}.Marshal()
	}); err != nil {
		t.Fatal(err)
	}
	if ps := w.pending("alice"); len(ps) != 2 {
		t.Fatalf("pending: %+v", ps)
	}
	var out struct {
		Step string `json:"step"`
	}
	w.do("alice", "team-admit", map[string]string{"join": j.ID, "fingerprint": fp}, nil, &out)
	if out.Step != "admitted" {
		t.Fatalf("alice's second admit: %+v", out)
	}
	w.f.CoSign()
	if o := w.joinWait("carol"); !o.Admitted {
		t.Fatalf("not admitted: %+v", o)
	}
}
