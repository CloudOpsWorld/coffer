package agent

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/team/chain"
	"coffer/internal/team/client"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/server"
	"coffer/internal/team/server/servertest"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
	"coffer/internal/team/witness"
	"coffer/internal/vault"
)

// teamWorld is a team server with one witness on loopback and the agents
// of its members, all on one fake clock (the agents' team clocks; the
// knock and TLS use the real one).
type teamWorld struct {
	t     *testing.T
	f     *servertest.Fixture
	env   map[string]*env
	cl    map[string]*Client
	dials map[string]client.DialFunc // per agent, set before it starts
	gates map[string]*teamGate
	// stopBeforeFinish makes found stop before team-found-finish, leaving
	// the second founder's answer in answer.
	stopBeforeFinish bool
	answer           []byte
}

func newTeamWorld(t *testing.T) *teamWorld {
	return &teamWorld{t: t, f: servertest.New(t, servertest.NewClock(), 1), env: map[string]*env{}, cl: map[string]*Client{},
		dials: map[string]client.DialFunc{}, gates: map[string]*teamGate{}}
}

// teamGate is a presence the tests switch: allow (default), deny, or block
// until released (then allow).
type teamGate struct {
	mu      sync.Mutex
	mode    int // 0 allow, 1 deny, 2 block
	entered chan struct{}
	release chan struct{}
	reasons []string // every prompt's reason, in order
	items   []string // every prompt's item text, in order
}

// promptedItems returns the item texts of the prompts so far.
func (g *teamGate) promptedItems() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.items)
}

// prompted returns the reasons of the prompts so far.
func (g *teamGate) prompted() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.reasons)
}

func (g *teamGate) set(mode int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.mode = mode
	if mode == 2 {
		g.entered, g.release = make(chan struct{}, 1), make(chan struct{})
	}
}

func (g *teamGate) Confirm(ctx context.Context, p hw.Prompt) error {
	g.mu.Lock()
	g.reasons = append(g.reasons, p.Reason)
	g.items = append(g.items, p.Item)
	mode, entered, release := g.mode, g.entered, g.release
	g.mu.Unlock()
	switch mode {
	case 1:
		return hw.ErrDenied
	case 2:
		entered <- struct{}{}
		<-release // approves even if the vault locked meanwhile
	}
	return nil
}

// agent starts and unlocks name's agent; dial (optional, else
// w.dials[name]) wraps its team connections.
func (w *teamWorld) agent(name string, dial client.DialFunc) *Client {
	w.t.Helper()
	if dial == nil {
		dial = w.dials[name]
	}
	g := &teamGate{}
	e := newEnv(w.t, g, 0, func(s *Server) {
		s.TeamSyncInterval = -1
		s.teamNow = w.f.Clock.Now
		s.teamDial = dial
	})
	c := e.client(w.t)
	if _, err := c.Unlock(pass); err != nil {
		w.t.Fatal(err)
	}
	w.env[name], w.cl[name], w.gates[name] = e, c, g
	return c
}

func (w *teamWorld) do(name, op string, args map[string]string, secret []byte, out any) []byte {
	w.t.Helper()
	b, err := w.cl[name].Team(op, args, secret, out)
	if err != nil {
		w.t.Fatalf("%s %s: %v", name, op, err)
	}
	return b
}

func (w *teamWorld) sync(names ...string) {
	w.t.Helper()
	for _, n := range names {
		w.do(n, "team-sync", nil, nil, nil)
	}
}

// found: alice and bob found the team, then create scope ops.
func (w *teamWorld) found() {
	w.t.Helper()
	w.agent("alice", nil)
	w.agent("bob", nil)
	sec := encodeParts([]Part{{Name: "token", Value: w.f.Token[:]}, {Name: "knock", Value: w.f.BootKnock}})
	code := w.do("alice", "team-found-start", map[string]string{"name": "alice", "team": "acme", "server": w.f.Addr,
		"node": client.B64.EncodeToString(w.f.Node), "witnesses": client.B64.EncodeToString(w.f.WitnessKeys()[0]), "quorum": "1"}, sec, nil)
	answer := w.do("bob", "team-found-join", map[string]string{"name": "bob"}, code, nil)
	if w.stopBeforeFinish {
		w.answer = answer
		return
	}
	w.do("alice", "team-found-finish", nil, answer, nil)
	w.f.CoSign()
	w.sync("alice", "bob")
	w.govern("alice", "bob", map[string]string{"change": "scope-create", "scope": "ops"})
}

// govern has a propose a change and b co-sign it.
func (w *teamWorld) govern(a, b string, args map[string]string) {
	w.t.Helper()
	var p PendingInfo
	w.do(a, "team-propose", args, nil, &p)
	w.do(b, "team-cosign", map[string]string{"id": p.ID}, nil, nil)
	w.f.CoSign()
	for n := range w.cl {
		_, _ = w.cl[n].Team("team-sync", nil, nil, nil) // a removed member's fails
	}
}

// admit invites name (dial: its agent's team dialer) and admits it to
// scope ops.
func (w *teamWorld) admit(name string, dial client.DialFunc) {
	w.t.Helper()
	code := w.do("alice", "team-invite", nil, nil, nil)
	w.agent(name, dial)
	w.do(name, "team-join", map[string]string{"name": name}, code, nil)
	w.sync("alice")
	var joins []JoinInfo
	w.do("alice", "team-admit-list", nil, nil, &joins)
	if len(joins) != 1 || joins[0].Name != name {
		w.t.Fatalf("joins %+v", joins)
	}
	w.admitJoin(joins[0], "ops")
	w.f.CoSign()
	w.sync("alice", "bob", name)
}

// admitJoin has alice, then bob, admit the join request j to scope, each
// typing the fingerprint (the one alice's list shows: the newcomer reads
// it out to both).
func (w *teamWorld) admitJoin(j JoinInfo, scope string) {
	w.t.Helper()
	args := map[string]string{"join": j.ID, "fingerprint": j.Fingerprint, "scope": scope}
	w.do("alice", "team-admit", args, nil, nil)
	w.sync("bob")
	w.do("bob", "team-admit", args, nil, nil)
}

func (w *teamWorld) put(name, content string) string {
	w.t.Helper()
	var out map[string]string
	w.do("alice", "team-put", map[string]string{"scope": "ops", "name": name}, tcontent(content), &out)
	return out["item"]
}

// grant: requester asks for item, alice approves.
func (w *teamWorld) grant(requester, item, dur, uses string) string {
	w.t.Helper()
	var rq map[string]string
	w.do(requester, "team-request", map[string]string{"item": item, "duration": dur, "reason": "deploy"}, nil, &rq)
	w.sync("alice")
	var g map[string]any
	w.do("alice", "team-approve", map[string]string{"request": rq["request"], "duration": dur, "uses": uses}, nil, &g)
	w.sync(requester)
	id, _ := g["grant"].(string)
	return id
}

// internal returns name's internal items of type typ.
func (w *teamWorld) internal(name string, typ vault.ItemType) []vault.Item {
	e := w.env[name]
	e.srv.mu.Lock()
	defer e.srv.mu.Unlock()
	var out []vault.Item
	if e.srv.v == nil {
		return nil
	}
	for _, it := range e.srv.v.Items() {
		if it.Type == typ {
			out = append(out, it)
		}
	}
	return out
}

func kinds(evs []audit.Event, prefix string) []string {
	var out []string
	for _, e := range evs {
		if strings.HasPrefix(e.Kind, prefix) {
			out = append(out, e.Kind)
		}
	}
	return out
}

// TestTeamUseFlow: found, admit a member, put, request, approve, use.
func TestTeamUseFlow(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("db password", "hunter2")
	var list []TeamItemInfo
	w.do("carol", "team-list", nil, nil, &list)
	if len(list) != 1 || list[0].ID != item || list[0].Scope != "ops" {
		t.Fatalf("list %+v", list)
	}
	w.grant("carol", item, "1h", "")
	sec := w.do("carol", "team-get", map[string]string{"item": item}, nil, nil)
	if string(sec) != string(tcontent("hunter2")) {
		t.Fatalf("team-get: %q", sec)
	}
	if gs := w.internal("carol", vault.TypeTeamGrant); len(gs) != 1 {
		t.Fatalf("carol's grant items: %d", len(gs))
	}
	got := strings.Join(kinds(w.env["alice"].events(t), "team-"), ",")
	if want := "team-found,team-found,team-log,team-admit,team-admit,team-version,team-approve"; got != want {
		t.Errorf("alice's audit kinds %s, want %s", got, want)
	}
	got = strings.Join(kinds(w.env["carol"].events(t), "team-"), ",")
	if want := "team-join,team-log,team-request,team-use"; got != want { // team-log: "added to scope ops" applied
		t.Errorf("carol's audit kinds %s, want %s", got, want)
	}
	got = strings.Join(kinds(w.env["bob"].events(t), "team-"), ",")
	if want := "team-found,team-log,team-admit"; got != want {
		t.Errorf("bob's audit kinds %s, want %s", got, want)
	}
	var st TeamStatus
	w.do("alice", "team-status", nil, nil, &st)
	if st.Team != "acme" || !st.TeamAdmin || st.Members != 3 || st.LogSize != 3 {
		t.Fatalf("status %+v", st)
	}
	// The public ops do not see the team's items (N3).
	if _, err := w.cl["carol"].Get(teamIdentityName); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get identity: %v", err)
	}
}

// TestTeamSelfApproveRefused: an admin's own request cannot be approved by
// itself (the client refuses before any prompt; the server refuses too,
// in package server).
func TestTeamSelfApproveRefused(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	item := w.put("k", "x")
	var rq map[string]string
	w.do("alice", "team-request", map[string]string{"item": item, "duration": "1h"}, nil, &rq)
	w.sync("alice")
	_, err := w.cl["alice"].Team("team-approve", map[string]string{"request": rq["request"], "duration": "1h"}, nil, nil)
	if !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("self approval: %v", err)
	}
}

// TestTeamExpiryWallClock: a grant valid for 2 s works, is refused after a
// 3 s jump of the wall clock, and its cache item is gone.
func TestTeamExpiryWallClock(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	w.grant("carol", item, "2s", "")
	if s := w.do("carol", "team-get", map[string]string{"item": item}, nil, nil); string(s) != string(tcontent("x")) {
		t.Fatalf("get %q", s)
	}
	if len(w.internal("carol", vault.TypeTeamGrant)) != 1 {
		t.Fatal("no grant item")
	}
	w.f.Clock.Add(3 * time.Second)
	_, err := w.cl["carol"].Team("team-get", map[string]string{"item": item}, nil, nil)
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("expired grant: %v", err)
	}
	if n := len(w.internal("carol", vault.TypeTeamGrant)); n != 0 {
		t.Fatalf("%d grant items after expiry", n)
	}
}

// TestTeamRevokeDropsCache: a revoked grant's cache item goes at the next
// sync, and the item no longer opens.
func TestTeamRevokeDropsCache(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	grant := w.grant("carol", item, "1h", "")
	w.do("carol", "team-get", map[string]string{"item": item}, nil, nil)
	w.do("alice", "team-revoke", map[string]string{"grant": grant}, nil, nil)
	w.sync("carol")
	if n := len(w.internal("carol", vault.TypeTeamGrant)); n != 0 {
		t.Fatalf("%d grant items after revocation", n)
	}
	if _, err := w.cl["carol"].Team("team-get", map[string]string{"item": item}, nil, nil); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("revoked: %v", err)
	}
}

// TestTeamGetCachedGrantAfterNewVersion (Fix round 1, minor 4): an
// unlimited grant cached for version 1 does not open the item once version
// 2 exists, even though the grantee has not listed the items since: get
// lists them first (best effort), so the client-side check sees version 2.
// The cached path never asks the server, so the server's R41 check alone
// would not catch it.
func TestTeamGetCachedGrantAfterNewVersion(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "v1")
	w.grant("carol", item, "1h", "0")
	if s := w.do("carol", "team-get", map[string]string{"item": item}, nil, nil); string(s) != string(tcontent("v1")) {
		t.Fatalf("get %q", s)
	}
	w.do("alice", "team-put", map[string]string{"item": item, "base": "1", "name": "k"}, tcontent("v2"), nil)
	s, err := w.cl["carol"].Team("team-get", map[string]string{"item": item}, nil, nil)
	if !errors.Is(err, ErrNoGrant) || !strings.Contains(err.Error(), "re-request") {
		t.Fatalf("cached version-1 grant after version 2: %q %v", s, err)
	}
}

// TestTeamReasonsShown (R40a): the admin's request list shows the
// requester's reason and the member's grant list the approver's, both
// opened with the reader's own envelope; neither is in the clear in the
// vault's stored grant.
func TestTeamReasonsShown(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	var rq map[string]string
	w.do("carol", "team-request", map[string]string{"item": item, "duration": "1h", "reason": "deploy 4711"}, nil, &rq)
	w.sync("alice")
	var reqs []RequestInfo
	w.do("alice", "team-requests", nil, nil, &reqs)
	if len(reqs) != 1 || reqs[0].Reason != "deploy 4711" {
		t.Fatalf("requests: %+v", reqs)
	}
	w.do("alice", "team-approve", map[string]string{"request": rq["request"], "duration": "1h", "uses": "0", "reason": "ok for 4711"}, nil, nil)
	w.sync("carol")
	var gs []GrantInfo
	w.do("carol", "team-grants", nil, nil, &gs)
	if len(gs) != 1 || gs[0].Reason != "ok for 4711" {
		t.Fatalf("grants: %+v", gs)
	}
	for _, it := range w.internal("carol", vault.TypeTeamGrant) {
		for _, name := range []string{"approval", "envelopes"} {
			f, ok := it.Field(name)
			if !ok {
				t.Fatalf("the stored grant has no %s", name)
			}
			if b, _ := client.B64.DecodeString(string(f.Value)); strings.Contains(string(f.Value), "4711") || strings.Contains(string(b), "4711") {
				t.Fatal("the stored grant holds the plaintext reason")
			}
		}
	}
}

// TestTeamOneUseFetchesEachTime: a one-use grant keeps nothing; its second
// use is refused.
func TestTeamOneUseFetchesEachTime(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	w.grant("carol", item, "1h", "1")
	if s := w.do("carol", "team-get", map[string]string{"item": item}, nil, nil); string(s) != string(tcontent("x")) {
		t.Fatalf("get %q", s)
	}
	for _, it := range w.internal("carol", vault.TypeTeamGrant) {
		if _, ok := it.Field("a"); ok {
			t.Fatal("a one-use grant cached its parts")
		}
	}
	if _, err := w.cl["carol"].Team("team-get", map[string]string{"item": item}, nil, nil); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("second use: %v", err)
	}
}

// stalling wraps team connections: once armed, a request of type typ is
// never answered (the read blocks until the connection is closed).
type stalling struct {
	mu      sync.Mutex
	armed   bool
	typ     uint16
	stalled chan struct{}
}

func (s *stalling) dial(ctx context.Context, addr string, sg crypto.Signer, node ed25519.PublicKey, knock []byte) (client.Conn, error) {
	c, err := client.Dial(ctx, addr, sg, node, knock)
	if err != nil {
		return nil, err
	}
	return &stallConn{Conn: c, s: s, closed: make(chan struct{})}, nil
}

type stallConn struct {
	client.Conn
	s      *stalling
	stall  bool
	once   sync.Once
	closed chan struct{}
}

func (c *stallConn) WriteFrame(typ uint16, b []byte) error {
	c.s.mu.Lock()
	c.stall = c.s.armed && (c.s.typ == 0 || typ == c.s.typ)
	c.s.mu.Unlock()
	return c.Conn.WriteFrame(typ, b)
}

func (c *stallConn) ReadFrame() (uint16, []byte, error) {
	if c.stall {
		select {
		case c.s.stalled <- struct{}{}:
		default:
		}
		<-c.closed
		return 0, nil, errors.New("closed")
	}
	return c.Conn.ReadFrame()
}

func (c *stallConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// TestTeamLockDuringNetworkCall: the server stalls on FetchW; a lock
// returns within a second, the identity and cache bytes are zero, and the
// operation returns ErrLocked.
func TestTeamLockDuringNetworkCall(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	st := &stalling{typ: proto.TypeFetchW, stalled: make(chan struct{}, 1)}
	w.admit("carol", st.dial)
	item := w.put("k", "x")
	w.grant("carol", item, "1h", "")
	e := w.env["carol"]
	e.srv.mu.Lock()
	ts := e.srv.team
	e.srv.mu.Unlock()
	st.mu.Lock()
	st.armed = true
	st.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		c := e.client(t)
		_, err := c.Team("team-get", map[string]string{"item": item}, nil, nil)
		done <- err
	}()
	select {
	case <-st.stalled:
	case <-time.After(10 * time.Second):
		t.Fatal("FetchW never sent")
	}
	start := time.Now()
	if err := w.cl["carol"].Lock(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("lock took %v", d)
	}
	if !ts.c.Keys().Zero() || !ts.c.Cache().Zero() {
		t.Fatal("team secrets not zero after the lock")
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrLocked) {
			t.Fatalf("interrupted team-get: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("team-get did not return")
	}
}

// TestTeamNoIOUnderMu: a server that never answers blocks neither status,
// list nor lock.
func TestTeamNoIOUnderMu(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	st := &stalling{stalled: make(chan struct{}, 1)}
	w.admit("carol", st.dial)
	st.mu.Lock()
	st.armed = true
	st.mu.Unlock()
	e := w.env["carol"]
	done := make(chan error, 1)
	go func() {
		_, err := e.client(t).Team("team-sync", nil, nil, nil)
		done <- err
	}()
	<-st.stalled
	quick := func(what string, fn func() error) {
		t.Helper()
		start := time.Now()
		if err := fn(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("%s took %v", what, d)
		}
	}
	c := w.cl["carol"]
	quick("status", func() error { _, err := c.Status(); return err })
	quick("list", func() error { _, err := c.List(ListFilter{}); return err })
	quick("team-status", func() error { _, err := c.Team("team-status", nil, nil, nil); return err })
	quick("lock", c.Lock)
	select {
	case err := <-done:
		if !errors.Is(err, ErrLocked) {
			t.Fatalf("stalled sync: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stalled sync did not return")
	}
}

// TestTeamEditConflict: two concurrent writes of the next version of one
// item: one wins, the other is a conflict.
func TestTeamEditConflict(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	item := w.put("k", "v1")
	errs := make(chan error, 2)
	for i := range 2 {
		go func() {
			c := w.env["alice"].client(t)
			_, err := c.Team("team-put", map[string]string{"item": item, "base": "1", "name": "k"}, tcontent(string(rune('a'+i))), nil)
			errs <- err
		}()
	}
	var ok, conflict int
	for range 2 {
		switch err := <-errs; {
		case err == nil:
			ok++
		case errors.Is(err, ErrConflict):
			conflict++
		default:
			t.Fatalf("put: %v", err)
		}
	}
	if ok != 1 || conflict != 1 {
		t.Fatalf("%d ok, %d conflicts", ok, conflict)
	}
}

// forgingDial strips the witness signatures from every head once armed.
type forgingDial struct {
	mu    sync.Mutex
	armed bool
}

type forgingConn struct {
	client.Conn
	f *forgingDial
}

func (c *forgingConn) ReadFrame() (uint16, []byte, error) {
	typ, b, err := c.Conn.ReadFrame()
	c.f.mu.Lock()
	armed := c.f.armed
	c.f.mu.Unlock()
	if err == nil && armed && typ == proto.Resp(proto.TypeSync) {
		if r, derr := proto.UnmarshalSyncResp(b); derr == nil && r.Head != nil {
			r.Head.Witnesses = nil
			b = r.Marshal()
		}
	}
	return typ, b, err
}

func (f *forgingDial) dial(ctx context.Context, addr string, sg crypto.Signer, node ed25519.PublicKey, knock []byte) (client.Conn, error) {
	c, err := client.Dial(ctx, addr, sg, node, knock)
	if err != nil {
		return nil, err
	}
	return &forgingConn{Conn: c, f: f}, nil
}

// TestClientRejectsForgedHead (agent): a head without witness quorum fails
// the sync and is audited. (Inconsistent heads, rollbacks and forks: the
// client package's test of the same name.)
func TestTeamRejectsForgedHead(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	fd := &forgingDial{}
	w.admit("carol", fd.dial)
	fd.mu.Lock()
	fd.armed = true
	fd.mu.Unlock()
	w.f.Advance(time.Minute)
	if _, err := w.cl["carol"].Team("team-sync", nil, nil, nil); !errors.Is(err, ErrTeam) {
		t.Fatalf("forged head: %v", err)
	}
	var found bool
	for _, e := range w.env["carol"].events(t) {
		if e.Kind == audit.KindTeamSync && e.Decision == "refused" && strings.Contains(e.Method, "quorum") {
			found = true
		}
	}
	if !found {
		t.Fatal("forged head not audited")
	}
}

// TestProposeCosign: a scope needs a second team admin's co-signature; the
// proposer's own co-signature is refused; an expired proposal cannot be
// co-signed.
func TestProposeCosign(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	var p PendingInfo
	w.do("alice", "team-propose", map[string]string{"change": "scope-create", "scope": "eng"}, nil, &p)
	if _, err := w.cl["alice"].Team("team-cosign", map[string]string{"id": p.ID}, nil, nil); !errors.Is(err, ErrSameAdmin) {
		t.Fatalf("same admin: %v", err)
	}
	var ps []PendingInfo
	w.do("bob", "team-pending", nil, nil, &ps)
	if len(ps) != 1 || !strings.Contains(ps[0].Change, `create scope "eng"`) || ps[0].Proposer != "alice" {
		t.Fatalf("pending %+v", ps)
	}
	w.do("bob", "team-cosign", map[string]string{"id": p.ID}, nil, nil)
	w.f.CoSign()
	w.sync("alice")
	var st TeamStatus
	w.do("alice", "team-status", nil, nil, &st)
	if st.LogSize != 3 { // genesis, scope ops, scope eng
		t.Fatalf("status after co-sign %+v", st)
	}
	w.do("alice", "team-propose", map[string]string{"change": "scope-create", "scope": "web"}, nil, &p)
	w.f.Advance(7*24*time.Hour + time.Minute)
	if _, err := w.cl["bob"].Team("team-cosign", map[string]string{"id": p.ID}, nil, nil); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired proposal: %v", err)
	}
}

// TestTeamStatusWaitingForWitnesses (Task 13 e2e finding): an entry
// appended while no witness co-signs is not in the verified state, and
// team-sync and team-status say it waits for the witnesses.
func TestTeamStatusWaitingForWitnesses(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	var p PendingInfo
	w.do("alice", "team-propose", map[string]string{"change": "scope-create", "scope": "eng"}, nil, &p)
	w.do("bob", "team-cosign", map[string]string{"id": p.ID}, nil, nil)
	// No w.f.CoSign(): the witness signs nothing.
	var sr map[string]any
	w.do("alice", "team-sync", nil, nil, &sr)
	var st TeamStatus
	w.do("alice", "team-status", nil, nil, &st)
	if sr["waiting"] != float64(1) || st.Waiting != 1 || st.LogSize != 2 {
		t.Fatalf("with the witness silent: sync %v, status %+v", sr, st)
	}
	w.f.CoSign()
	sr = nil
	w.do("alice", "team-sync", nil, nil, &sr)
	st = TeamStatus{}
	w.do("alice", "team-status", nil, nil, &st)
	if _, ok := sr["waiting"]; ok || st.Waiting != 0 || st.LogSize != 3 {
		t.Fatalf("after the co-signed head: sync %v, status %+v", sr, st)
	}
}

// TestRemoveMemberEndsAccess: once removed, a member's sync is refused at
// TLS and its cached grant parts are dropped (the item no longer opens);
// the knock key rotates for the others.
func TestRemoveMemberEndsAccess(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	w.grant("carol", item, "1h", "")
	w.do("carol", "team-get", map[string]string{"item": item}, nil, nil)
	knockOf := func(name string) string {
		for _, it := range w.internal(name, vault.TypeTeamIdentity) {
			return it.Plain("knock-created")
		}
		return ""
	}
	before := knockOf("alice")
	w.govern("alice", "bob", map[string]string{"change": "member-remove", "member": "carol", "scope": "ops"})
	if _, err := w.cl["carol"].Team("team-sync", nil, nil, nil); !errors.Is(err, ErrTeam) || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("removed member's sync: %v", err)
	}
	for _, it := range w.internal("carol", vault.TypeTeamGrant) {
		if _, ok := it.Field("a"); ok {
			t.Fatal("cached parts kept after the TLS refusal")
		}
	}
	if _, err := w.cl["carol"].Team("team-get", map[string]string{"item": item}, nil, nil); err == nil {
		t.Fatal("removed member still opens the item")
	}
	w.f.Advance(51 * time.Minute)
	deadline := time.Now().Add(10 * time.Second)
	for knockOf("alice") == before {
		if time.Now().After(deadline) {
			t.Fatal("knock key not rotated")
		}
		w.sync("alice")
		time.Sleep(50 * time.Millisecond)
	}
	w.sync("bob") // the new key works
}

// TestTeamAlarm (N15): a witness alarm reaches the admins verified: it is
// audited at the sync and shown by team-status with its evidence.
func TestTeamAlarm(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	e := w.env["alice"]
	e.srv.mu.Lock()
	h, _ := e.srv.team.c.Head()
	teamID := e.srv.team.c.TeamID()
	e.srv.mu.Unlock()
	wk := w.f.Witnesses[0]
	forged := *h
	forged.Head.Root[0] ^= 1
	forged.Witnesses = []wire.Signed{wire.Sign(wk, teamlog.HeadDomain, forged.Head.Marshal())}
	a := proto.Alarm{TeamID: teamID, Size: h.Head.Size, Time: w.f.Clock.Now().Unix(), Reason: "inconsistent heads",
		Signed: proto.MarshalCoSigned(forged)}
	body := wire.Sign(wk, proto.DomainAlarm, a.Marshal())
	c, err := witness.DialServer(context.Background(), witness.ServerInfo{Addr: w.f.Addr, Node: w.f.Node, Knock: w.f.Server.KnockKeys()[0]}, wk)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.WriteFrame(proto.TypeAlarm, proto.Blob{Data: body.Marshal()}.Marshal()); err != nil {
		t.Fatal(err)
	}
	if typ, b, err := c.ReadFrame(); err != nil || typ != proto.Resp(proto.TypeAlarm) {
		t.Fatalf("post alarm: %d %x %v", typ, b, err)
	}
	c.Close()
	w.sync("alice")
	var found bool
	for _, ev := range e.events(t) {
		if ev.Kind == audit.KindTeamAlarm && ev.Decision == "alarm-conflict" && strings.Contains(ev.Method, "inconsistent heads") {
			found = true
		}
	}
	if !found {
		t.Fatal("alarm not audited")
	}
	var st TeamStatus
	w.do("alice", "team-status", nil, nil, &st)
	if len(st.Alarms) != 1 || !strings.Contains(st.Alarms[0], "CONFLICTS") || !strings.Contains(st.Alarms[0], "inconsistent heads") {
		t.Fatalf("status alarms %q", st.Alarms)
	}
}

// TestTeamInviteNeedsPresence: the invite code carries the team's knock
// key, so a refused prompt registers no invite and releases no code.
func TestTeamInviteNeedsPresence(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	e := w.env["alice"]
	invites := func() int {
		ents, _ := os.ReadDir(filepath.Join(w.f.Dir, "invites"))
		return len(ents)
	}
	before := invites()
	e.srv.mu.Lock()
	allow := e.srv.Presence
	e.srv.Presence = soft.NewDenyingPresence()
	e.srv.mu.Unlock()
	code, err := w.cl["alice"].Team("team-invite", nil, nil, nil)
	if !errors.Is(err, ErrDenied) || code != nil {
		t.Fatalf("denied invite: %q %v", code, err)
	}
	if n := invites(); n != before {
		t.Fatalf("a denied prompt registered an invite (%d -> %d)", before, n)
	}
	var denied bool
	for _, ev := range e.events(t) {
		if ev.Kind == audit.KindDenied && strings.HasPrefix(ev.Method, "team-invite") {
			denied = true
		}
	}
	if !denied {
		t.Fatal("refused invite not audited")
	}
	e.srv.mu.Lock()
	e.srv.Presence = allow
	e.srv.mu.Unlock()
	if code := w.do("alice", "team-invite", nil, nil, nil); len(code) == 0 || invites() != before+1 {
		t.Fatalf("allowed invite: %d bytes, %d invites", len(code), invites())
	}
}

// reInvite decodes an invite code, lets fn change it, and encodes it.
func reInvite(t *testing.T, code []byte, fn func(*inviteCode)) []byte {
	t.Helper()
	raw, err := inviteFromText(code)
	if err != nil {
		t.Fatal(err)
	}
	ic, err := unmarshalInviteCode(raw)
	if err != nil {
		t.Fatal(err)
	}
	fn(&ic)
	return inviteText(ic.marshal())
}

// TestTeamInvitePinsGenesis: an invite code without a genesis, or whose
// head names another genesis, is refused before anything is stored; a
// code whose genesis is not the server's
// lets the newcomer ask to join, but its first sync refuses the server's
// log (audited), so it never trusts another team's log.
func TestTeamInvitePinsGenesis(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	code := w.do("alice", "team-invite", nil, nil, nil)
	w.agent("carol", nil)
	zero := reInvite(t, code, func(ic *inviteCode) { ic.Genesis = [32]byte{} })
	if _, err := w.cl["carol"].Team("team-join", map[string]string{"name": "carol"}, zero, nil); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("join with an unpinned code: %v", err)
	}
	if len(w.internal("carol", vault.TypeTeamIdentity)) != 0 {
		t.Fatal("an unpinned code stored an identity")
	}
	spoof := reInvite(t, code, func(ic *inviteCode) { ic.Addr = "1.2.3.4:5; as admin" })
	if _, err := w.cl["carol"].Team("team-join", map[string]string{"name": "carol"}, spoof, nil); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("join with a non-literal address: %v", err)
	}
	// A genesis the code's own head does not name is refused at once.
	mixed := reInvite(t, code, func(ic *inviteCode) { ic.Genesis[0] ^= 1 })
	if _, err := w.cl["carol"].Team("team-join", map[string]string{"name": "carol"}, mixed, nil); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("join with a genesis its head does not name: %v", err)
	}
	other := reInvite(t, code, func(ic *inviteCode) {
		ic.Genesis[0] ^= 1
		ic.Head = headWithGenesis(t, ic.Head, ic.Genesis)
	})
	w.do("carol", "team-join", map[string]string{"name": "carol"}, other, nil)
	w.sync("alice")
	var joins []JoinInfo
	w.do("alice", "team-admit-list", nil, nil, &joins)
	w.admitJoin(joins[0], "ops")
	w.f.CoSign()
	if _, err := w.cl["carol"].Team("team-sync", nil, nil, nil); !errors.Is(err, ErrTeam) || !strings.Contains(err.Error(), "genesis") {
		t.Fatalf("sync against another genesis: %v", err)
	}
	var audited bool
	for _, ev := range w.env["carol"].events(t) {
		if ev.Kind == audit.KindTeamSync && ev.Decision == "refused" && strings.Contains(ev.Method, "genesis") {
			audited = true
		}
	}
	if !audited {
		t.Fatal("genesis mismatch not audited")
	}
}

// TestTeamJoinFailureUndone: a join the server refuses leaves no identity
// behind, so the newcomer can retry with a good code.
func TestTeamJoinFailureUndone(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	code := w.do("alice", "team-invite", nil, nil, nil)
	w.agent("carol", nil)
	bad := reInvite(t, code, func(ic *inviteCode) { ic.Token[0] ^= 1 })
	if _, err := w.cl["carol"].Team("team-join", map[string]string{"name": "carol"}, bad, nil); err == nil {
		t.Fatal("join with a wrong token succeeded")
	}
	if n := len(w.internal("carol", vault.TypeTeamIdentity)); n != 0 {
		t.Fatalf("%d identity items after a refused join", n)
	}
	w.do("carol", "team-join", map[string]string{"name": "carol"}, code, nil)
}

// TestTeamRequestsList: team-requests lists an inbox request with its
// item, requester, wanted duration and reason; it leaves the
// inbox after a deny.
func TestTeamRequestsList(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	var rq map[string]string
	w.do("carol", "team-request", map[string]string{"item": item, "duration": "2h", "reason": "deploy now"}, nil, &rq)
	w.sync("alice")
	var l []RequestInfo
	w.do("alice", "team-requests", nil, nil, &l)
	if len(l) != 1 || l[0].ID != rq["request"] || l[0].Item != item || l[0].Requester != "carol" || l[0].Want != "2h0m0s" ||
		l[0].Reason != "deploy now" {
		t.Fatalf("requests %+v (want id %s item %s)", l, rq["request"], item)
	}
	w.do("alice", "team-deny", map[string]string{"request": rq["request"]}, nil, nil)
	l = nil
	w.do("alice", "team-requests", nil, nil, &l)
	if len(l) != 0 {
		t.Fatalf("after deny: %+v", l)
	}
}

// downDial dials the server until down is set, then fails as offline.
type downDial struct {
	mu     sync.Mutex
	down   bool
	locked bool // dial fails with client.ErrLocked (the session locked meanwhile)
}

func (d *downDial) dial(ctx context.Context, addr string, sg crypto.Signer, node ed25519.PublicKey, knock []byte) (client.Conn, error) {
	d.mu.Lock()
	down, locked := d.down, d.locked
	d.mu.Unlock()
	if locked {
		return nil, fmt.Errorf("dial: %w", client.ErrLocked)
	}
	if down {
		return nil, errors.New("offline")
	}
	return client.Dial(ctx, addr, sg, node, knock)
}

// TestAgentDenyTellsServer (P6-11): with the server up, team-deny drops
// the request and tells the server (Data server "told"); with it down,
// or the client locked before it could tell it, the deny still drops the
// request, is audited, and says "not told" (it succeeded locally).
func TestAgentDenyTellsServer(t *testing.T) {
	w := newTeamWorld(t)
	d := &downDial{}
	w.dials["alice"] = d.dial
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	var r1, r2, r3 map[string]string
	w.do("carol", "team-request", map[string]string{"item": item, "duration": "2h"}, nil, &r1)
	w.do("carol", "team-request", map[string]string{"item": item, "duration": "3h"}, nil, &r2)
	w.do("carol", "team-request", map[string]string{"item": item, "duration": "4h"}, nil, &r3)
	w.sync("alice")
	var info DenyInfo
	w.do("alice", "team-deny", map[string]string{"request": r1["request"]}, nil, &info)
	if info.Server != "told" {
		t.Fatalf("server up: %+v", info)
	}
	d.mu.Lock()
	d.down = true
	d.mu.Unlock()
	info = DenyInfo{}
	w.do("alice", "team-deny", map[string]string{"request": r2["request"]}, nil, &info)
	if info.Server != "not told" {
		t.Fatalf("server down: %+v", info)
	}
	d.mu.Lock()
	d.down, d.locked = false, true
	d.mu.Unlock()
	info = DenyInfo{}
	w.do("alice", "team-deny", map[string]string{"request": r3["request"]}, nil, &info)
	if info.Server != "not told" {
		t.Fatalf("locked before the server was told: %+v", info)
	}
	if l := w.session("alice").c.Inbox().Requests; len(l) != 0 {
		t.Fatalf("%d requests left in the inbox", len(l))
	}
	if evs := eventsOf(w.eventsLocked("alice"), audit.KindTeamDeny, "deny"); len(evs) != 3 {
		t.Fatalf("deny audits %+v", evs)
	}
}

// tcontent is team item content (items.EncodeContent) with one secret
// field "value".
func tcontent(v string) []byte {
	b, err := items.EncodeContent([]items.Field{{Name: "value", Secret: true, Value: []byte(v)}})
	if err != nil {
		panic(err)
	}
	return b
}

// TestTeamPutRefusesUndecodableContent: content a reader could not open
// (raw bytes, an unknown format version) is refused before the prompt,
// so no grant use is ever spent on it.
func TestTeamPutRefusesUndecodableContent(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	newer := tcontent("x")
	newer[len("coffer-ti")]++
	for name, c := range map[string][]byte{"raw": []byte("hunter2"), "newer version": newer} {
		before := len(w.gates["alice"].prompted())
		_, err := w.cl["alice"].Team("team-put", map[string]string{"scope": "ops", "name": "k"}, c, nil)
		if !errors.Is(err, ErrBadRequest) || len(w.gates["alice"].prompted()) != before {
			t.Errorf("%s: %v (want bad request before the prompt)", name, err)
		}
	}
}

// TestTeamPutNames: a new item's name and scope must print as stored (a
// bidi or zero-width rune is refused); an edit keeps an existing item's
// exact name, even one written before that rule, and refuses a rename;
// team-list shows the cleaned name.
func TestTeamPutNames(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	for _, n := range []string{"a\u202eb", "x\u200dy", "tab\there", strings.Repeat("n", 257)} {
		if _, err := w.cl["alice"].Team("team-put", map[string]string{"scope": "ops", "name": n}, tcontent("v"), nil); !errors.Is(err, ErrBadRequest) {
			t.Errorf("new item %q: %v", n, err)
		}
	}
	// An item named before the rule (written by the client directly).
	const odd = "x\u200dy"
	e := w.env["alice"]
	e.srv.mu.Lock()
	c := e.srv.team.c
	e.srv.mu.Unlock()
	src := func(use func([]byte) error) error { return use(tcontent("v1")) }
	id, _, err := c.PutVersion(context.Background(), "ops", odd, items.TierStandard, src, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	item := hex.EncodeToString(id[:])
	if _, err := w.cl["alice"].Team("team-put", map[string]string{"item": item, "name": "x?y"}, tcontent("v2"), nil); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("rename to the display form: %v", err)
	}
	w.do("alice", "team-put", map[string]string{"item": item, "base": "1"}, tcontent("v2"), nil)
	w.grant("carol", item, "1h", "")
	resp, err := w.cl["carol"].Call(Request{Op: "team-get", Args: map[string]string{"item": item}})
	if err != nil || !resp.OK {
		t.Fatalf("get: %v %+v", err, resp.Err)
	}
	var got map[string]string
	if err := json.Unmarshal(resp.Data, &got); err != nil || got["name"] != odd || got["v"] != "2" || string(resp.Secret) != string(tcontent("v2")) {
		t.Fatalf("after the edit: %v %q", err, got)
	}
	var list []TeamItemInfo
	w.do("carol", "team-list", nil, nil, &list)
	if len(list) != 1 || list[0].Name != hw.CleanText(odd) || list[0].Name == odd {
		t.Fatalf("list %+v", list)
	}
}

// TestTeamEditPromptShowsScope: the edit prompt (the consent text) names
// the item's real scope, from the verified current version (not the
// server's unverified item list, which is not even fetched here, and not
// the empty or wrong scope argument an edit may carry).
func TestTeamEditPromptShowsScope(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	item := w.put("k", "v1")
	w.do("alice", "team-put", map[string]string{"item": item, "base": "1", "scope": "elsewhere"}, tcontent("v2"), nil)
	ps := w.gates["alice"].promptedItems()
	last := ps[len(ps)-1]
	if !strings.Contains(last, "scope ops]") {
		t.Fatalf("edit prompt %q does not name the scope", last)
	}
}

// staleDial, once armed, keeps the log chain of every head its client
// accepts at the chain of the first head it sees after arming (re-signed
// by the server and the witnesses): the records written after it are
// never covered.
//
// proofsFail, when set, answers every ChainProofs request with
// CodeInternal (armed or not).
type staleDial struct {
	f          *servertest.Fixture
	mu         sync.Mutex
	armed      bool
	ref        *chain.Ref
	proofsFail bool
}

type staleConn struct {
	client.Conn
	d *staleDial
}

func (c *staleConn) ReadFrame() (uint16, []byte, error) {
	typ, b, err := c.Conn.ReadFrame()
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if err == nil && typ == proto.Resp(proto.TypeChainProofs) && c.d.proofsFail {
		return proto.TypeError, (&proto.Error{Code: proto.CodeInternal, Msg: "internal"}).Marshal(), nil
	}
	if err != nil || typ != proto.Resp(proto.TypeSync) {
		return typ, b, err
	}
	r, derr := proto.UnmarshalSyncResp(b)
	if !c.d.armed || derr != nil || r.Head == nil || len(r.Head.Head.Chains) == 0 {
		return typ, b, err
	}
	h := r.Head.Head
	h.Chains = slices.Clone(h.Chains)
	if c.d.ref == nil {
		ref := h.Chains[0]
		c.d.ref = &ref
	}
	h.Chains[0] = *c.d.ref
	ch := c.d.f.SignHead(h)
	r.Head = &ch
	return typ, r.Marshal(), nil
}

func (d *staleDial) dial(ctx context.Context, addr string, sg crypto.Signer, node ed25519.PublicKey, knock []byte) (client.Conn, error) {
	c, err := client.Dial(ctx, addr, sg, node, knock)
	if err != nil {
		return nil, err
	}
	return &staleConn{Conn: c, d: d}, nil
}

func (w *teamWorld) status(name string) TeamStatus {
	w.t.Helper()
	var st TeamStatus
	w.do(name, "team-status", nil, nil, &st)
	return st
}

func (w *teamWorld) relock(name string) {
	w.t.Helper()
	if err := w.cl[name].Lock(); err != nil {
		w.t.Fatal(err)
	}
	if _, err := w.cl[name].Unlock(pass); err != nil {
		w.t.Fatal(err)
	}
}

func eventsOf(evs []audit.Event, kind, decision string) []audit.Event {
	var out []audit.Event
	for _, e := range evs {
		if e.Kind == kind && e.Decision == decision {
			out = append(out, e)
		}
	}
	return out
}

// TestAgentReceiptsPersist: alice's receipt of her admission's audit event
// survives a lock and an unlock; once no head covers it 16 minutes on, it
// is audited missing once (not at every sync), counted in the status
// until the next unlock, and gone from the list.
func TestAgentReceiptsPersist(t *testing.T) {
	w := newTeamWorld(t)
	sd := &staleDial{f: w.f}
	w.dials["alice"] = sd.dial
	w.found()
	sd.mu.Lock()
	sd.armed = true
	sd.mu.Unlock()
	w.admit("carol", nil) // alice posts the comparison (PostAudit)
	if st := w.status("alice"); st.ReceiptsPending != 1 || st.ReceiptsMissing != 0 {
		t.Fatalf("after the admission: %d pending, %d missing", st.ReceiptsPending, st.ReceiptsMissing)
	}
	w.relock("alice")
	if st := w.status("alice"); st.ReceiptsPending != 1 {
		t.Fatalf("after an unlock: %d pending", st.ReceiptsPending)
	}
	w.f.Advance(16 * time.Minute)
	w.sync("alice")
	w.sync("alice")
	missing := eventsOf(w.env["alice"].events(t), audit.KindTeamSync, "chain-missing")
	if len(missing) != 1 || !strings.Contains(missing[0].Method, "event") {
		t.Fatalf("chain-missing events %+v", missing)
	}
	if st := w.status("alice"); st.ReceiptsPending != 0 || st.ReceiptsMissing != 1 {
		t.Fatalf("after the report: %d pending, %d missing", st.ReceiptsPending, st.ReceiptsMissing)
	}
	w.relock("alice")
	w.sync("alice")
	if n := len(eventsOf(w.env["alice"].events(t), audit.KindTeamSync, "chain-missing")); n != 1 {
		t.Fatalf("reported %d times after an unlock", n)
	}
	if st := w.status("alice"); st.ReceiptsPending != 0 || st.ReceiptsMissing != 0 {
		t.Fatalf("after an unlock: %d pending, %d missing", st.ReceiptsPending, st.ReceiptsMissing)
	}
}

// TestAgentReceiptFailuresPersist (fix round 1, I1): a server that fails
// every ChainProofs check of alice's covered receipt cannot outlast it by
// her locks: the failures are counted across the unlocks, and once past
// the grace the receipt is audited missing.
func TestAgentReceiptFailuresPersist(t *testing.T) {
	w := newTeamWorld(t)
	sd := &staleDial{f: w.f, proofsFail: true}
	w.dials["alice"] = sd.dial
	w.found()
	w.admit("carol", nil) // alice posts the comparison (PostAudit)
	if st := w.status("alice"); st.ReceiptsPending != 1 {
		t.Fatalf("after the admission: %d pending", st.ReceiptsPending)
	}
	w.f.Advance(server.RepublishAfter) // a head covers the record
	w.f.CoSign()
	e := w.env["alice"]
	fails := func() uint8 {
		e.srv.mu.Lock()
		defer e.srv.mu.Unlock()
		rs := e.srv.team.c.Receipts()
		if len(rs) != 1 {
			t.Fatalf("receipts %+v", rs)
		}
		return rs[0].Fails
	}
	w.sync("alice") // failed checks, within the grace
	n := fails()
	w.relock("alice")
	if n == 0 || fails() != n {
		t.Fatalf("failed checks %d before the lock, %d after the unlock", n, fails())
	}
	w.f.Advance(time.Minute)
	if n := len(eventsOf(w.env["alice"].events(t), audit.KindTeamSync, "chain-missing")); n != 0 {
		t.Fatalf("%d chain-missing events within the grace", n)
	}
	w.f.Advance(client.ReceiptGrace)
	w.sync("alice") // the last failure allowed, past the grace
	if n := len(eventsOf(w.env["alice"].events(t), audit.KindTeamSync, "chain-missing")); n != 1 {
		t.Fatalf("%d chain-missing events after %d failed checks across unlocks", n, maxReceiptFailures)
	}
	if st := w.status("alice"); st.ReceiptsPending != 0 {
		t.Fatalf("%d pending after the report", st.ReceiptsPending)
	}
}

// TestAgentUseReceiptPersisted (fix round 1, I4): the receipt of the
// team-use event carol posts after a team-get (in the background) is
// persisted when it is added: a lock right after keeps it.
func TestAgentUseReceiptPersisted(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("db password", "hunter2")
	w.grant("carol", item, "1h", "")
	w.sync("carol")
	before := w.status("carol").ReceiptsPending
	e := w.env["carol"]
	done := make(chan struct{})
	e.srv.mu.Lock()
	e.srv.teamUseHook = func() { close(done) }
	e.srv.mu.Unlock()
	w.do("carol", "team-get", map[string]string{"item": item}, nil, nil)
	// The team-use event's receipt (posted after the reply; the version's
	// was noted when carol's grant was made).
	want := before + 1
	select { // the background PostAudit and its persist are done
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("team-get's background PostAudit did not finish")
	}
	persisted := func() int {
		e.srv.mu.Lock()
		defer e.srv.mu.Unlock()
		it, ok := teamItem(e.srv.v)
		if !ok {
			return -1
		}
		b := reveal(e.srv.v, it, "receipts")
		rs, err := client.DecodeReceipts(b)
		if err != nil {
			t.Fatal(err)
		}
		return len(rs)
	}
	if n := persisted(); n != want {
		t.Fatalf("%d receipts persisted, want %d", n, want)
	}
	w.relock("carol")
	if n := w.status("carol").ReceiptsPending; n != want {
		t.Fatalf("after an unlock: %d pending, want %d", n, want)
	}
}

// TestAgentReceiptsUnreadableAudited (fix round 1): receipts the load
// cannot decode are not dropped silently: the first persist after the
// unlock audits them ("receipts-dropped") once, and rewrites the field.
func TestAgentReceiptsUnreadableAudited(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	e := w.env["alice"]
	e.srv.mu.Lock()
	cur, ok := teamItem(e.srv.v)
	err := errNoTeam
	if ok {
		err = putInternal(e.srv.v, &cur, teamIdentityName, vault.TypeTeamIdentity, map[string][]byte{"receipts": {9, 9}})
	}
	if err == nil {
		err = saveVault(e.srv.v)
	}
	e.srv.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	w.relock("alice")
	w.sync("alice")
	w.relock("alice") // the field was rewritten: not audited again
	w.sync("alice")
	if n := len(eventsOf(e.events(t), audit.KindTeamSync, "receipts-dropped")); n != 1 {
		t.Fatalf("%d receipts-dropped events", n)
	}
}

// maxReceiptFailures is the client's count of failed checks before a
// covered receipt past the grace is missing (client.maxCheckFailures).
const maxReceiptFailures = 3

// TestAgentRefreshChangeAudited (fix round 1, I2): a change to bob's
// memberships that a governance op's refresh applies (not a sync) is
// audited before the anchor past it is persisted (by a put, which does
// not sync): a lock before the next sync does not lose it, and the sync
// after the unlock does not repeat it.
func TestAgentRefreshChangeAudited(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	applied := func() []string {
		var out []string
		for _, e := range w.env["bob"].events(t) {
			if e.Kind == audit.KindTeamLog && e.Action == "applied" {
				out = append(out, e.Method)
			}
		}
		return out
	}
	before := applied()
	// bob proposes his own role; alice co-signs it: bob does not sync.
	var p PendingInfo
	w.do("bob", "team-propose", map[string]string{"change": "scope-admin-add", "scope": "ops", "member": "bob"}, nil, &p)
	w.do("alice", "team-cosign", map[string]string{"id": p.ID}, nil, nil)
	w.f.CoSign()
	// bob's next proposal finds the log moved: it refreshes, applying
	// his role.
	w.do("bob", "team-propose", map[string]string{"change": "scope-create", "scope": "dev"}, nil, nil)
	// A put (no sync) persists the anchor past that entry.
	w.do("bob", "team-put", map[string]string{"scope": "ops", "name": "n"}, tcontent("v"), nil)
	w.relock("bob")
	w.sync("bob")
	if got := applied()[len(before):]; !slices.Equal(got, []string{"made admin of scope ops"}) {
		t.Fatalf("applied events %q (before: %q)", got, before)
	}
}

// TestAgentMembershipChangeAudited: carol's sync that applies her addition
// to a group writes one team-log "applied" event naming it.
func TestAgentMembershipChangeAudited(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	before := len(eventsOf(w.env["carol"].events(t), audit.KindTeamLog, ""))
	w.makeGroup("carol")
	var applied []audit.Event
	for _, e := range w.env["carol"].events(t) {
		if e.Kind == audit.KindTeamLog && e.Action == "applied" && strings.Contains(e.Method, "group") {
			applied = append(applied, e)
		}
	}
	if len(applied) != 1 || applied[0].Method != "added to group ops/oncall" {
		t.Fatalf("applied events %+v (%d team-log before)", applied, before)
	}
}

// TestAgentAlerts: a stuck-tier alert in the mail (an admin removal that
// leaves ops's sensitive tier short) is audited at receipt and kept in
// the inbox across a lock; team-alerts lists it, and team-alerts clear
// returns it and empties the list, which stays empty after a lock. A
// member who is not an admin of the scope gets none.
func TestAgentAlerts(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	w.govern("alice", "bob", map[string]string{"change": "scope-admin-add", "scope": "ops", "member": "carol"})
	w.govern("alice", "bob", map[string]string{"change": "policy-set", "scope": "ops", "tier": "sensitive", "k": "2"})
	w.govern("alice", "bob", map[string]string{"change": "scope-admin-remove", "scope": "ops", "member": "carol"})
	alerts := func(name string, args map[string]string) []AlertInfo {
		var out struct {
			Alerts []AlertInfo `json:"alerts"`
		}
		w.do(name, "team-alerts", args, nil, &out)
		return out.Alerts
	}
	evs := eventsOf(w.env["alice"].events(t), audit.KindTeamAlert, "alert")
	if len(evs) != 1 || !strings.Contains(evs[0].Method, "rule stuck-tier") || !strings.Contains(evs[0].Method, `scope "ops"`) {
		t.Fatalf("alert events %+v", evs)
	}
	if l := alerts("alice", nil); len(l) != 1 {
		t.Fatalf("before the lock: %+v", l)
	}
	w.relock("alice")
	w.sync("alice")
	l := alerts("alice", nil)
	if len(l) != 1 || l[0].Rule != "stuck-tier" || l[0].Scope != "ops" || l[0].Note != "tier sensitive: 2 admins, needs 3" || l[0].Chain == nil {
		t.Fatalf("alerts %+v", l)
	}
	if l := alerts("carol", nil); len(l) != 0 {
		t.Fatalf("carol, no longer an admin of ops, has alerts %+v", l)
	}
	if l := alerts("alice", map[string]string{"clear": "1"}); len(l) != 1 {
		t.Fatalf("clear returned %+v", l)
	}
	if l := alerts("alice", nil); len(l) != 0 {
		t.Fatalf("after clear: %+v", l)
	}
	w.relock("alice")
	w.sync("alice")
	if l := alerts("alice", nil); len(l) != 0 {
		t.Fatalf("after clear and a lock: %+v", l)
	}
	if n := len(eventsOf(w.env["alice"].events(t), audit.KindTeamAlert, "alert")); n != 1 {
		t.Fatalf("%d alert events, want 1 (not audited again after the lock)", n)
	}
}

// TestAgentDecoySetPrompt (P6-13, P6-14): team-decoy-set raises one
// prompt whose details are the change, the scope, the item and the
// sequence, one per line; the two admins who run the same command sign
// the same bytes and the second applies it. team-decoys then lists it,
// verified and named, team-list marks it for an admin, and a member's
// team-list leaves it out. A member who is not an admin is refused before
// any prompt. Unmarking is the next sequence.
func TestAgentDecoySetPrompt(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("bait", "x")
	w.sync("bob", "carol")
	args := map[string]string{"item": item, "decoy": "true"}
	want := []string{"change: mark as decoy", "scope: ops", "item: " + item, "seq: 1"}
	p := w.preview("alice", "team-decoy-set", args, nil)
	if !slices.Equal(p.Details, want) {
		t.Fatalf("details %q, want %q", p.Details, want)
	}
	before := w.prompts("alice")
	var a, b map[string]any
	w.shown("alice", "team-decoy-set", args, nil, p, &a)
	if n := w.prompts("alice") - before; n != 1 || a["applied"] != false || a["have"] != float64(1) {
		t.Fatalf("%d prompts; alice's answer %+v", n, a)
	}
	if pb := w.preview("bob", "team-decoy-set", args, nil); !slices.Equal(pb.Details, want) {
		t.Fatalf("bob's details %q", pb.Details)
	} else {
		w.shown("bob", "team-decoy-set", args, nil, pb, &b)
	}
	if b["applied"] != true || b["seq"] != float64(1) {
		t.Fatalf("bob's answer %+v", b)
	}
	var ds []DecoyInfo
	w.do("alice", "team-decoys", map[string]string{"scope": "ops"}, nil, &ds)
	if len(ds) != 1 || ds[0].Item != item || ds[0].Name != "bait" || !ds[0].Decoy || ds[0].Pending || ds[0].Unverified != "" || ds[0].Have != 2 {
		t.Fatalf("decoys %+v", ds)
	}
	var l []TeamItemInfo
	w.do("alice", "team-list", nil, nil, &l)
	if len(l) != 1 || !l[0].Decoy {
		t.Fatalf("admin's list %+v", l)
	}
	w.do("carol", "team-list", nil, nil, &l)
	if len(l) != 0 {
		t.Fatalf("member's list %+v", l)
	}
	n := w.prompts("carol")
	for _, op := range []string{"team-decoy-set", "team-preview"} {
		a := map[string]string{"item": item, "decoy": "false"}
		if op == "team-preview" {
			a["op"] = "team-decoy-set"
		}
		if _, err := w.cl["carol"].Team(op, a, nil, nil); err == nil || !strings.Contains(err.Error(), "admin") {
			t.Fatalf("a member's %s: %v", op, err)
		}
	}
	if _, err := w.cl["carol"].Team("team-decoys", nil, nil, &ds); err != nil || len(ds) != 0 {
		t.Fatalf("a member's team-decoys: %+v %v", ds, err)
	}
	if w.prompts("carol") != n {
		t.Fatal("a member was prompted")
	}
	// Unmarking: the next sequence.
	un := map[string]string{"item": item, "decoy": "false"}
	if p := w.preview("bob", "team-decoy-set", un, nil); !slices.Equal(p.Details, []string{"change: unmark decoy", "scope: ops", "item: " + item, "seq: 2"}) {
		t.Fatalf("unmark details %q", p.Details)
	}
	if _, err := w.cl["bob"].Team("team-decoy-set", args, nil, nil); err == nil || !strings.Contains(err.Error(), "changes nothing") {
		t.Fatalf("marking a decoy again: %v", err)
	}
}
