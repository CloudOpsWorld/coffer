package client

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/server/servertest"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/transport"
	"coffer/internal/team/wire"
	"coffer/internal/team/witness"
)

// team is a server with one witness on loopback and the clients of its
// members, all on one fake clock.
type team struct {
	t       *testing.T
	f       *servertest.Fixture
	teamID  [16]byte
	genesis [32]byte
	ids     map[string]*identity.Identity
	pubs    map[string]identity.Public
	cl      map[string]*Client
	mu      sync.Mutex
	events  []Event
	dial    DialFunc
	// changes and missing: what each member's syncs (sync) listed in
	// SyncResult.Changes and SyncResult.Missing.
	changes map[string][]string
	missing map[string][]Receipt
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return c
}

// newTeam founds a team: alice and bob are the founders (team admins).
func newTeam(t *testing.T) *team {
	t.Helper()
	return newTeamQuorum(t, 1, 1)
}

// newTeamQuorum is newTeam with wits witnesses and a quorum of q.
func newTeamQuorum(t *testing.T, wits int, q uint8) *team {
	t.Helper()
	tm := &team{t: t, f: servertest.New(t, servertest.NewClock(), wits), ids: map[string]*identity.Identity{},
		pubs: map[string]identity.Public{}, cl: map[string]*Client{}}
	rand.Read(tm.teamID[:])
	for _, n := range []string{"alice", "bob"} {
		tm.newID(n)
	}
	g := teamlog.Genesis{
		Header: teamlog.Header{TeamID: tm.teamID, Proposer: tm.kid("alice")},
		Name:   "acme",
		Founders: [2]teamlog.Founder{
			{Public: tm.pubs["alice"], Name: "alice"},
			{Public: tm.pubs["bob"], Name: "bob"},
		},
		Nodes:     []teamlog.Node{{Key: tm.f.Node, Role: teamlog.RoleLog, Addr: tm.f.Addr}},
		Witnesses: tm.f.WitnessKeys(),
		Quorum:    q,
		KnockPort: 1,
		Created:   tm.f.Clock.Now().Unix(),
	}
	body := g.Marshal()
	e := teamlog.Entry{Kind: teamlog.KindGenesis, Body: body}
	for _, n := range []string{"alice", "bob"} {
		e.Sigs = append(e.Sigs, wire.Sign(tm.ids[n].Sign, e.Kind.Domain(), body))
	}
	slices.SortFunc(e.Sigs, func(a, b wire.Signed) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
	tm.genesis = teamlog.EntryHash(e.Kind, body)
	ep := Endpoint{Addr: tm.f.Addr, Node: tm.f.Node, Knock: tm.f.BootKnock}
	if err := Bootstrap(ctx(t), ep, tm.ids["alice"].Sign, tm.f.Token, e); err != nil {
		t.Fatal(err)
	}
	tm.f.CoSign()
	tm.client("alice")
	tm.client("bob")
	tm.syncAll()
	return tm
}

func (tm *team) newID(name string) *identity.Identity {
	id, err := identity.New(tm.teamID)
	if err != nil {
		tm.t.Fatal(err)
	}
	tm.ids[name], tm.pubs[name] = id, id.Public()
	return id
}

func (tm *team) kid(name string) [32]byte { return wire.KeyID(tm.pubs[name].Sign) }

// client makes name's client, with a copy of its identity and the
// bootstrap knock key.
func (tm *team) client(name string) *Client {
	tm.t.Helper()
	id := tm.ids[name]
	cp := &identity.Identity{TeamID: id.TeamID, Sign: slices.Clone(id.Sign), EncSeed: slices.Clone(id.EncSeed)}
	c, err := New(Config{TeamID: tm.teamID, Genesis: tm.genesis, Addr: tm.f.Addr, Node: tm.f.Node,
		Keys: NewKeys(cp, slices.Clone(tm.f.BootKnock), 0), Now: tm.f.Clock.Now, Dial: tm.dial,
		Audit: func(e Event) { tm.mu.Lock(); tm.events = append(tm.events, e); tm.mu.Unlock() }})
	if err != nil {
		tm.t.Fatal(err)
	}
	tm.cl[name] = c
	tm.t.Cleanup(c.Wipe)
	return c
}

// extra makes another client for name's identity, not tracked in tm.cl,
// starting from anchor.
func (tm *team) extra(name string, anchor Anchor) *Client {
	tm.t.Helper()
	id := tm.ids[name]
	cp := &identity.Identity{TeamID: id.TeamID, Sign: slices.Clone(id.Sign), EncSeed: slices.Clone(id.EncSeed)}
	c, err := New(Config{TeamID: tm.teamID, Genesis: tm.genesis, Addr: tm.f.Addr, Node: tm.f.Node, Anchor: anchor,
		Keys: NewKeys(cp, slices.Clone(tm.f.BootKnock), 0), Now: tm.f.Clock.Now, Dial: tm.dial,
		Audit: func(e Event) { tm.mu.Lock(); tm.events = append(tm.events, e); tm.mu.Unlock() }})
	if err != nil {
		tm.t.Fatal(err)
	}
	tm.t.Cleanup(c.Wipe)
	return c
}

func (tm *team) sync(name string) *SyncResult {
	tm.t.Helper()
	r, err := tm.cl[name].Sync(ctx(tm.t))
	if err != nil {
		tm.t.Fatalf("%s sync: %v", name, err)
	}
	tm.mu.Lock()
	if tm.changes == nil {
		tm.changes, tm.missing = map[string][]string{}, map[string][]Receipt{}
	}
	tm.changes[name] = append(tm.changes[name], r.Changes...)
	tm.missing[name] = append(tm.missing[name], r.Missing...)
	tm.mu.Unlock()
	// As the agent does once it has audited them.
	tm.cl[name].ForgetChanges(len(r.Changes))
	tm.cl[name].ForgetReceipts(r.Missing)
	if err := tm.cl[name].Ack(ctx(tm.t), r.Next); err != nil {
		tm.t.Fatalf("%s ack: %v", name, err)
	}
	return r
}

func (tm *team) syncAll() {
	for _, n := range slices.Sorted(func(yield func(string) bool) {
		for n := range tm.cl {
			if !yield(n) {
				return
			}
		}
	}) {
		tm.sync(n)
	}
}

// govern has a propose and b co-sign an entry, then the witness co-sign.
func (tm *team) govern(a, b string, kind teamlog.Kind, build func(h teamlog.Header) []byte) {
	tm.t.Helper()
	tm.sync(a)
	pc, err := tm.cl[a].Propose(ctx(tm.t), kind, build)
	if err != nil {
		tm.t.Fatalf("propose: %v", err)
	}
	tm.sync(b)
	ps, err := tm.cl[b].Pending(ctx(tm.t))
	if err != nil || len(ps) != 1 || ps[0].ID != pc.ID {
		tm.t.Fatalf("pending: %v %v", ps, err)
	}
	if _, err := tm.cl[b].CoSign(ctx(tm.t), ps[0]); err != nil {
		tm.t.Fatalf("co-sign %s: %v", ps[0].Desc, err)
	}
	tm.f.CoSign()
	tm.syncAll()
}

func (tm *team) scope(name string) {
	tm.govern("alice", "bob", teamlog.KindScopeCreate, func(h teamlog.Header) []byte {
		return teamlog.ScopeChange{Header: h, Scope: name}.Marshal()
	})
}

// admit invites name, has it send its join request, and adds it to scope.
func (tm *team) admit(name, scope string) *Client {
	tm.t.Helper()
	id := tm.newID(name)
	var token [32]byte
	rand.Read(token[:])
	knock := make([]byte, 32)
	rand.Read(knock)
	if err := tm.cl["alice"].Invite(ctx(tm.t), token, knock, tm.f.Clock.Now().Add(time.Hour), scope); err != nil {
		tm.t.Fatal(err)
	}
	if err := Join(ctx(tm.t), Endpoint{Addr: tm.f.Addr, Node: tm.f.Node, Knock: knock}, id, token, name); err != nil {
		tm.t.Fatalf("join: %v", err)
	}
	if r := tm.sync("alice"); r.Joins != 1 {
		tm.t.Fatalf("alice saw %d join requests", r.Joins)
	}
	jb := tm.cl["alice"].Inbox().Joins[0]
	ji, err := tm.cl["alice"].DescribeJoin(jb)
	pub, jn := ji.Public, ji.Name
	if err != nil || jn != name || !pub.Sign.Equal(id.Public().Sign) || ji.Scope != scope || ji.InviterName != "alice" {
		tm.t.Fatalf("join request %+v %v", ji, err)
	}
	tm.govern("alice", "bob", teamlog.KindMemberAdd, func(h teamlog.Header) []byte {
		return teamlog.MemberAdd{Header: h, Member: pub, Name: jn, Scope: scope}.Marshal()
	})
	tm.cl["alice"].DropJoin(jb)
	c := tm.client(name)
	tm.sync(name)
	return c
}

func content(s string) ContentSource {
	return func(use func([]byte) error) error { return use([]byte(s)) }
}

// grant: requester asks for item, approver approves for dur with uses.
func (tm *team) grant(requester, approver string, item [16]byte, dur time.Duration, uses uint32) items.Approval {
	tm.t.Helper()
	if _, err := tm.cl[requester].Request(ctx(tm.t), item, [16]byte{}, dur, "deploy"); err != nil {
		tm.t.Fatalf("request: %v", err)
	}
	r := tm.sync(approver)
	if r.Requests != 1 {
		tm.t.Fatalf("approver saw %d requests", r.Requests)
	}
	rb := tm.cl[approver].Inbox().Requests[0]
	pr, err := tm.cl[approver].PrepareApprove(ctx(tm.t), rb)
	if err != nil {
		tm.t.Fatalf("prepare approve: %v", err)
	}
	app, err := tm.cl[approver].Approve(ctx(tm.t), pr, dur, uses, items.RightsUse, "ok")
	if err != nil {
		tm.t.Fatalf("approve: %v", err)
	}
	tm.cl[approver].DropRequest(rb)
	if g := tm.sync(requester); len(g.Granted) != 1 {
		tm.t.Fatalf("requester got %d grants", len(g.Granted))
	}
	return app
}

func (tm *team) audited(kind, decision string) bool {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	for _, e := range tm.events {
		if e.Kind == kind && e.Decision == decision {
			return true
		}
	}
	return false
}

// TestClientFlow: found, admit a member, write, request, approve, use;
// the second use opens from the cache without the server.
func TestClientFlow(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	id, v, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "db password", items.TierStandard, content("hunter2"), nil, 0)
	if err != nil || v != 1 {
		t.Fatalf("put: %v %d", err, v)
	}
	if l, err := tm.cl["carol"].ListItems(ctx(t)); err != nil || len(l) != 1 || l[0].ItemID != id {
		t.Fatalf("list: %v %v", l, err)
	}
	if _, err := tm.cl["carol"].Use(ctx(t), id); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("use without grant: %v", err)
	}
	tm.grant("carol", "alice", id, time.Hour, 0) // unlimited: cached (R33)
	o, err := tm.cl["carol"].Use(ctx(t), id)
	if err != nil || string(o.Secret) != "hunter2" || o.Name != "db password" || !o.Fetched || !o.Cached {
		t.Fatalf("use: %+v %v", o, err)
	}
	o, err = tm.cl["carol"].Use(ctx(t), id)
	if err != nil || string(o.Secret) != "hunter2" || o.Fetched {
		t.Fatalf("cached use: %+v %v", o, err)
	}
	// A counted grant is never cached: every use fetches W, so the server
	// counts them (R33).
	id2, _, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "api key", items.TierStandard, content("k2"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	tm.grant("carol", "alice", id2, time.Hour, 2)
	for i := range 2 {
		o, err := tm.cl["carol"].Use(ctx(t), id2)
		if err != nil || string(o.Secret) != "k2" || !o.Fetched || o.Cached {
			t.Fatalf("counted use %d: %+v %v", i, o, err)
		}
	}
	if _, err := tm.cl["carol"].Use(ctx(t), id2); err == nil {
		t.Fatal("a third use of a two-use grant")
	}
}

// TestClientUseRefusesSupersededVersion (Task 13 e2e finding): a grant
// covers one version. Once the item has a newer version, the old grant's
// cached parts must not open the old version silently: the use is refused,
// telling the member to request access again, and nothing is fetched.
func TestClientUseRefusesSupersededVersion(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	id, _, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "db", items.TierStandard, content("v1"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	tm.grant("carol", "alice", id, time.Hour, 0) // unlimited: cached (R33)
	if _, err := tm.cl["carol"].ListItems(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if o, err := tm.cl["carol"].Use(ctx(t), id); err != nil || string(o.Secret) != "v1" {
		t.Fatalf("use of version 1: %+v %v", o, err)
	}
	if _, v, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "db", 0, content("v2"), &id, 1); err != nil || v != 2 {
		t.Fatalf("edit: %d %v", v, err)
	}
	if _, err := tm.cl["carol"].ListItems(ctx(t)); err != nil {
		t.Fatal(err)
	}
	o, err := tm.cl["carol"].Use(ctx(t), id)
	if !errors.Is(err, ErrNewVersion) || !errors.Is(err, ErrNoGrant) || o != nil {
		t.Fatalf("use of the version-1 grant after version 2: %+v %v", o, err)
	}
	if msg := err.Error(); !strings.Contains(msg, "re-request") || !strings.Contains(msg, "version 2") || !strings.Contains(msg, "version 1") {
		t.Fatalf("refusal does not say what to do: %v", err)
	}
	// A grant for version 2 opens it.
	tm.grant("carol", "alice", id, time.Hour, 0)
	if o, err := tm.cl["carol"].Use(ctx(t), id); err != nil || string(o.Secret) != "v2" {
		t.Fatalf("use of version 2: %+v %v", o, err)
	}
}

// TestClientUseServerRefusesSupersededVersion (R41): a client that has not
// listed the new version yet asks the server for W of the old one; the
// server refuses with CodeSuperseded, which the client reports as
// ErrNewVersion, and the dead grant is dropped.
func TestClientUseServerRefusesSupersededVersion(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	id, _, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "db", items.TierStandard, content("v1"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	tm.grant("carol", "alice", id, time.Hour, 1) // one use: W is fetched from the server
	if _, err := tm.cl["carol"].ListItems(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if _, v, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "db", 0, content("v2"), &id, 1); err != nil || v != 2 {
		t.Fatalf("edit: %d %v", v, err)
	}
	o, err := tm.cl["carol"].Use(ctx(t), id) // carol still lists version 1
	if !errors.Is(err, ErrNewVersion) || o != nil {
		t.Fatalf("use of the version-1 grant after version 2: %+v %v", o, err)
	}
	var se *ServerError
	if !errors.As(err, &se) || se.E.Code != proto.CodeSuperseded {
		t.Fatalf("refusal is not the server's CodeSuperseded: %v", err)
	}
	if !strings.Contains(err.Error(), "re-request") {
		t.Fatalf("refusal does not say what to do: %v", err)
	}
	if _, err := tm.cl["carol"].Use(ctx(t), id); errors.Is(err, ErrNewVersion) && errors.As(err, &se) {
		t.Fatalf("the dead grant was kept and asked for again: %v", err)
	}
}

// TestClientSyncReportsWaitingForWitnesses (Task 13 e2e finding): entries
// appended to the server's log but not yet covered by a published
// (witness co-signed) head are reported as waiting for the witnesses; the
// verified state does not include them. Once the witness co-signs, the
// count is back to 0.
func TestClientSyncReportsWaitingForWitnesses(t *testing.T) {
	tm := newTeam(t)
	tm.sync("alice")
	if r := tm.sync("alice"); r.Waiting != 0 || tm.cl["alice"].Waiting() != 0 {
		t.Fatalf("waiting %d / %d with every entry co-signed", r.Waiting, tm.cl["alice"].Waiting())
	}
	before := tm.cl["alice"].State().Seq
	pc, err := tm.cl["alice"].Propose(ctx(t), teamlog.KindScopeCreate, func(h teamlog.Header) []byte {
		return teamlog.ScopeChange{Header: h, Scope: "ops"}.Marshal()
	})
	if err != nil {
		t.Fatal(err)
	}
	tm.sync("bob")
	ps, err := tm.cl["bob"].Pending(ctx(t))
	if err != nil || len(ps) != 1 || ps[0].ID != pc.ID {
		t.Fatalf("pending: %v %v", ps, err)
	}
	if _, err := tm.cl["bob"].CoSign(ctx(t), ps[0]); err != nil {
		t.Fatal(err)
	}
	// No tm.f.CoSign(): the witness has not signed a head covering it.
	r := tm.sync("alice")
	if r.Waiting != 1 || tm.cl["alice"].Waiting() != 1 || tm.cl["alice"].State().Seq != before {
		t.Fatalf("after an unwitnessed append: waiting %d / %d, verified size %d (was %d)", r.Waiting,
			tm.cl["alice"].Waiting(), tm.cl["alice"].State().Seq, before)
	}
	tm.f.CoSign()
	r = tm.sync("alice")
	if r.Waiting != 0 || tm.cl["alice"].Waiting() != 0 || tm.cl["alice"].State().Seq != before+1 {
		t.Fatalf("after the co-signed head: waiting %d / %d, verified size %d", r.Waiting, tm.cl["alice"].Waiting(),
			tm.cl["alice"].State().Seq)
	}
}

// TestClientSelfApproveRefused: an admin cannot approve its own request
// (client side; the server refuses too, in package server).
func TestClientSelfApproveRefused(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	id, _, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "k", items.TierStandard, content("x"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.cl["alice"].Request(ctx(t), id, [16]byte{}, time.Hour, "me"); err != nil {
		t.Fatal(err)
	}
	tm.sync("alice")
	in := tm.cl["alice"].Inbox().Requests
	if len(in) != 1 {
		t.Fatalf("%d requests", len(in))
	}
	if _, err := tm.cl["alice"].PrepareApprove(ctx(t), in[0]); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("self approve: %v", err)
	}
}

// TestClientOneUse: a one-use grant fetches W and caches nothing; the
// second use is refused by the server.
func TestClientOneUse(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	id, _, _ := tm.cl["alice"].PutVersion(ctx(t), "ops", "k", items.TierStandard, content("x"), nil, 0)
	tm.grant("carol", "alice", id, time.Hour, 1)
	o, err := tm.cl["carol"].Use(ctx(t), id)
	if err != nil || !o.Fetched || o.Cached {
		t.Fatalf("one use: %+v %v", o, err)
	}
	if _, err := tm.cl["carol"].Use(ctx(t), id); !errors.Is(err, ErrExhausted) {
		t.Fatalf("second use: %v", err)
	}
}

// TestClientSpentGrantSkipped: a member holding two one-use grants on the
// same version can use each once. The client keeps a spent one-use grant
// until the server refuses it, and Use picks among equal grants by grant
// id, so the second use first picks the spent grant again: the server's
// "no uses left" must drop it and the other grant be tried, instead of
// failing the use (found by the k = 2 e2e test, where a member holds one
// spent grant per earlier request).
func TestClientSpentGrantSkipped(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	id, _, _ := tm.cl["alice"].PutVersion(ctx(t), "ops", "k", items.TierStandard, content("x"), nil, 0)
	tm.grant("carol", "alice", id, time.Hour, 1)
	tm.grant("carol", "alice", id, time.Hour, 1)
	for i := 1; i <= 2; i++ {
		if o, err := tm.cl["carol"].Use(ctx(t), id); err != nil || !o.Fetched {
			t.Fatalf("use %d of two one-use grants: %+v %v", i, o, err)
		}
	}
	if _, err := tm.cl["carol"].Use(ctx(t), id); !errors.Is(err, ErrExhausted) {
		t.Fatalf("third use (both grants spent): %v, want ErrExhausted", err)
	}
	if n := len(tm.cl["carol"].Cache().List()); n != 0 {
		t.Fatalf("carol still holds %d grants after both were refused as spent", n)
	}
}

// forging wraps the connections of a client and rewrites Sync responses.
type forging struct {
	Conn
	edit func(r *proto.SyncResp)
}

func (f *forging) ReadFrame() (uint16, []byte, error) {
	typ, b, err := f.Conn.ReadFrame()
	if err == nil && typ == proto.Resp(proto.TypeSync) && f.edit != nil {
		r, derr := proto.UnmarshalSyncResp(b)
		if derr == nil {
			f.edit(&r)
			b = r.Marshal()
		}
	}
	return typ, b, err
}

// TestClientRejectsForgedHead: a head without witness quorum, a head whose
// root is not the log's, and a head older than one accepted are all
// refused, change nothing, and are audited.
func TestClientRejectsForgedHead(t *testing.T) {
	tm := newTeam(t)
	var edit func(r *proto.SyncResp)
	tm.dial = func(ctx context.Context, addr string, s crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		c, err := Dial(ctx, addr, s, node, knock)
		if err != nil {
			return nil, err
		}
		return &forging{Conn: c, edit: edit}, nil
	}
	tm.scope("ops")
	c := tm.extra("alice", Anchor{})
	cases := []struct {
		name string
		edit func(r *proto.SyncResp)
	}{
		{"no witness quorum", func(r *proto.SyncResp) { r.Head.Witnesses = nil }},
		{"root not the log's", func(r *proto.SyncResp) { r.Head.Head.Root[0] ^= 1 }},
	}
	for _, k := range cases {
		edit = k.edit
		tm.mu.Lock()
		tm.events = nil
		tm.mu.Unlock()
		if _, err := c.Sync(ctx(t)); !errors.Is(err, ErrHead) {
			t.Fatalf("%s: sync %v", k.name, err)
		}
		if c.State() != nil {
			t.Fatalf("%s: state changed", k.name)
		}
		if !tm.audited("team-sync", "refused") {
			t.Fatalf("%s: not audited", k.name)
		}
	}
	edit = nil
	if _, err := c.Sync(ctx(t)); err != nil {
		t.Fatalf("honest sync: %v", err)
	}
	// A rollback: the client accepted size n; a fresh client with the
	// same anchor refuses a smaller head (server returns an older one).
	a := c.Anchor()
	stale := a
	stale.Size++
	if _, err := tm.extra("alice", stale).Sync(ctx(t)); !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "older") {
		t.Fatalf("rollback: %v", err)
	}
	// A fork: the anchor's root is not the root of the log served.
	fork := a
	fork.Root[0] ^= 1
	if _, err := tm.extra("alice", fork).Sync(ctx(t)); !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "fork") {
		t.Fatalf("fork: %v", err)
	}
	// A stale head: the clock moved past the head's freshness.
	tm.f.Clock.Add(teamlog.DefaultMaxHeadAge + time.Minute)
	if _, err := c.Sync(ctx(t)); !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "clock") {
		t.Fatalf("stale head: %v", err)
	}
}

// TestClientProposeCoSign: a governance change needs a second admin; the
// proposer cannot co-sign; an expired proposal cannot be co-signed.
func TestClientProposeCoSign(t *testing.T) {
	tm := newTeam(t)
	build := func(h teamlog.Header) []byte { return teamlog.ScopeChange{Header: h, Scope: "ops"}.Marshal() }
	pc, err := tm.cl["alice"].Propose(ctx(t), teamlog.KindScopeCreate, build)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pc.Desc, `create scope "ops"`) {
		t.Fatalf("desc %q", pc.Desc)
	}
	ps, err := tm.cl["alice"].Pending(ctx(t))
	if err != nil || len(ps) != 1 {
		t.Fatalf("pending %v %v", ps, err)
	}
	if _, err := tm.cl["alice"].CoSign(ctx(t), ps[0]); !errors.Is(err, ErrSameAdmin) {
		t.Fatalf("same admin: %v", err)
	}
	if _, err := tm.cl["bob"].CoSign(ctx(t), ps[0]); err != nil {
		t.Fatalf("co-sign: %v", err)
	}
	tm.f.CoSign()
	tm.syncAll()
	if _, ok := tm.cl["bob"].State().Scopes["ops"]; !ok {
		t.Fatal("scope not created")
	}
	// Expiry: 7 days later the proposal is gone, and the client refuses
	// to co-sign the copy it saw.
	pc, err = tm.cl["alice"].Propose(ctx(t), teamlog.KindScopeCreate, func(h teamlog.Header) []byte {
		return teamlog.ScopeChange{Header: h, Scope: "eng"}.Marshal()
	})
	if err != nil {
		t.Fatal(err)
	}
	ps, _ = tm.cl["bob"].Pending(ctx(t))
	if len(ps) != 1 {
		t.Fatalf("pending %v", ps)
	}
	tm.f.Advance(7*24*time.Hour + time.Minute)
	tm.syncAll()
	if _, err := tm.cl["bob"].CoSign(ctx(t), ps[0]); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	if ps, _ := tm.cl["bob"].Pending(ctx(t)); len(ps) != 0 {
		t.Fatalf("expired still pending: %v", ps)
	}
}

// TestClientAdminSetChangedRetry (N10): a writer whose state predates a
// change of the scope's admins rebuilds the shares and succeeds.
func TestClientAdminSetChangedRetry(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	// A client of alice that synced before carol became a scope admin.
	old := tm.extra("alice", Anchor{})
	if _, err := old.Sync(ctx(t)); err != nil {
		t.Fatal(err)
	}
	tm.govern("bob", "alice", teamlog.KindScopeAdminAdd, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: tm.kid("carol")}.Marshal()
	})
	before := old.Anchor()
	id, v, err := old.PutVersion(ctx(t), "ops", "k", items.TierStandard, content("x"), nil, 0)
	if err != nil || v != 1 {
		t.Fatalf("put after the admin set changed: %v", err)
	}
	if old.Anchor().Size <= before.Size {
		t.Fatal("the client did not refresh its state")
	}
	// carol, the new scope admin, holds a verified share of a 3-holder set.
	carol := tm.cl["carol"]
	if _, err := carol.Sync(ctx(t)); err != nil {
		t.Fatal(err)
	}
	err = carol.do(ctx(t), func(s *session) error {
		ver, signed, err := s.getVersion(id, 0)
		if err != nil {
			return err
		}
		ms, err := s.getShare(ver, signed)
		if err != nil {
			return err
		}
		def, err := items.UnmarshalShareDef(ms.Def)
		if err != nil || len(def.Holders) != 3 {
			return fmt.Errorf("def of %d holders: %v", len(def.Holders), err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("carol's share: %v", err)
	}
}

// TestClientRemovedAuthorStillVerifies (R24): a version written by a member
// who later left still verifies with the key from the log's history.
func TestClientRemovedAuthorStillVerifies(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	tm.govern("alice", "bob", teamlog.KindScopeAdminAdd, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: tm.kid("carol")}.Marshal()
	})
	id, _, err := tm.cl["carol"].PutVersion(ctx(t), "ops", "k", items.TierStandard, content("x"), nil, 0)
	if err != nil {
		t.Fatalf("carol put: %v", err)
	}
	tm.govern("alice", "bob", teamlog.KindScopeAdminRemove, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: tm.kid("carol")}.Marshal()
	})
	carol := tm.cl["carol"]
	delete(tm.cl, "carol")
	tm.govern("alice", "bob", teamlog.KindMemberRemove, func(h teamlog.Header) []byte {
		return teamlog.MemberRemove{Header: h, Key: tm.kid("carol"), Scope: "ops"}.Marshal() // her last scope: she leaves the team
	})
	if _, err := carol.Sync(ctx(t)); !errors.Is(err, ErrTLSRefused) {
		t.Fatalf("removed member's sync: %v", err)
	}
	// A fresh client replays the whole log and still knows carol's key.
	d := tm.admit("dave", "ops")
	ver, err := d.Version(ctx(t), id)
	if err != nil || ver.Author != tm.kid("carol") {
		t.Fatalf("version by a removed author: %v", err)
	}
	if _, ok := d.State().Members[tm.kid("carol")]; ok {
		t.Fatal("carol still a member")
	}
}

// TestClientMailAckAfterProcessing (R27): mail is delivered again until
// acknowledged.
func TestClientMailAckAfterProcessing(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	id, _, _ := tm.cl["alice"].PutVersion(ctx(t), "ops", "k", items.TierStandard, content("x"), nil, 0)
	if _, err := tm.cl["carol"].Request(ctx(t), id, [16]byte{}, time.Hour, "r"); err != nil {
		t.Fatal(err)
	}
	r1, err := tm.cl["alice"].Sync(ctx(t))
	if err != nil || r1.Requests != 1 {
		t.Fatalf("first sync %+v %v", r1, err)
	}
	// Not acknowledged: a client that lost its inbox sees it again.
	fresh := func() *Client { return tm.extra("alice", Anchor{}) }
	if r, err := fresh().Sync(ctx(t)); err != nil || r.Requests != 1 {
		t.Fatalf("redelivery: %+v %v", r, err)
	}
	if err := tm.cl["alice"].Ack(ctx(t), r1.Next); err != nil {
		t.Fatal(err)
	}
	if r, err := fresh().Sync(ctx(t)); err != nil || r.Requests != 0 {
		t.Fatalf("after ack: %+v %v", r, err)
	}
}

// TestClientAlarm (N15): an alarm signed by a witness is verified, shown
// with its evidence and kept in the inbox; one signed by another key is
// refused and audited.
func TestClientAlarm(t *testing.T) {
	tm := newTeam(t)
	wk := tm.f.Witnesses[0]
	h, _ := tm.cl["alice"].Head()
	forged := *h
	forged.Head.Root[0] ^= 1
	forged.Witnesses = []wire.Signed{wire.Sign(wk, teamlog.HeadDomain, forged.Head.Marshal())}
	a := proto.Alarm{TeamID: tm.teamID, Size: h.Head.Size, Time: tm.f.Clock.Now().Unix(), Reason: "inconsistent heads",
		Signed: proto.MarshalCoSigned(forged)}
	signed := wire.Sign(wk, proto.DomainAlarm, a.Marshal())
	// Delivered by the server: the witness posts it.
	post := func(key ed25519.PrivateKey, body wire.Signed) {
		c, err := witness.DialServer(ctx(t), witness.ServerInfo{Addr: tm.f.Addr, Node: tm.f.Node, Knock: tm.f.Server.KnockKeys()[0]}, key)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := call(c, func(e error) error { return e }, proto.TypeAlarm, proto.Blob{Data: body.Marshal()}.Marshal()); err != nil {
			t.Fatalf("post alarm: %v", err)
		}
	}
	post(wk, signed)
	r := tm.sync("alice")
	if len(r.Alarms) != 1 || !r.Alarms[0].Conflict || r.Alarms[0].Reason != "inconsistent heads" {
		t.Fatalf("alarm: %+v", r.Alarms)
	}
	if len(tm.cl["alice"].Inbox().Alarms) != 1 {
		t.Fatal("alarm not kept")
	}
	// Verification by hand: a non-witness key, and another team.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := tm.cl["alice"].VerifyAlarm(wire.Sign(other, proto.DomainAlarm, a.Marshal()).Marshal()); err == nil {
		t.Fatal("alarm by a non-witness accepted")
	}
	b := a
	b.TeamID[0] ^= 1
	if _, err := tm.cl["alice"].VerifyAlarm(wire.Sign(wk, proto.DomainAlarm, b.Marshal()).Marshal()); err == nil {
		t.Fatal("alarm for another team accepted")
	}
	ok := a
	ok.Signed = proto.MarshalCoSigned(*h)
	got, err := tm.cl["alice"].VerifyAlarm(wire.Sign(wk, proto.DomainAlarm, ok.Marshal()).Marshal())
	if err != nil || got.Conflict || len(got.Evidence) != 1 || !strings.Contains(got.Evidence[0], "matches") {
		t.Fatalf("consistent evidence: %+v %v", got, err)
	}
}

// stallConn blocks every read until closed.
type stallConn struct {
	Conn
	closed chan struct{}
	once   sync.Once
}

func (s *stallConn) ReadFrame() (uint16, []byte, error) {
	<-s.closed
	return 0, nil, errors.New("closed")
}

func (s *stallConn) Close() error {
	s.once.Do(func() { close(s.closed) })
	return s.Conn.Close()
}

// TestClientWipeCancels: Wipe during a stalled call zeroes the keys and
// cached parts at once and the call returns ErrLocked.
func TestClientWipeCancels(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	id, _, _ := tm.cl["alice"].PutVersion(ctx(t), "ops", "k", items.TierStandard, content("x"), nil, 0)
	tm.grant("carol", "alice", id, time.Hour, 5)
	c := tm.cl["carol"]
	if _, err := c.Use(ctx(t), id); err != nil {
		t.Fatal(err)
	}
	stall := make(chan struct{}, 1)
	c.cfg.Dial = func(ctx context.Context, addr string, s crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		cn, err := Dial(ctx, addr, s, node, knock)
		if err != nil {
			return nil, err
		}
		stall <- struct{}{}
		return &stallConn{Conn: cn, closed: make(chan struct{})}, nil
	}
	done := make(chan error, 1)
	go func() { _, err := c.Sync(context.Background()); done <- err }()
	<-stall
	start := time.Now()
	c.Wipe()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("wipe took %v", d)
	}
	if !c.Keys().Zero() || !c.Cache().Zero() {
		t.Fatal("secrets not zero after wipe")
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrLocked) {
			t.Fatalf("stalled call: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("stalled call did not return")
	}
	if _, err := c.Use(ctx(t), id); !errors.Is(err, ErrLocked) {
		t.Fatalf("use after wipe: %v", err)
	}
}

// swapWitness replaces the witness set by one new witness (quorum 1):
// the server publishes a handover head co-signed by both sets.
func (tm *team) swapWitness() ed25519.PublicKey {
	tm.t.Helper()
	nw := tm.f.AddWitness()
	tm.govern("alice", "bob", teamlog.KindWitnessSet, func(h teamlog.Header) []byte {
		return teamlog.WitnessSet{Header: h, Witnesses: []ed25519.PublicKey{nw}, Quorum: 1}.Marshal()
	})
	// The old witnesses are retired (the server no longer admits them).
	tm.f.Witnesses = tm.f.Witnesses[len(tm.f.Witnesses)-1:]
	return nw
}

// TestClientHandoverWalk (A4): after witness-set swaps at the same quorum,
// a client from before the swaps and a fresh one both catch up through the
// handover heads; a handover head without the old set's signatures, and a
// walk with the middle handover withheld, are refused; a server that pages
// its handovers is followed page by page.
func TestClientHandoverWalk(t *testing.T) {
	tm := newTeam(t)
	var edit func(r *proto.SyncResp)
	syncs := 0
	tm.dial = func(ctx context.Context, addr string, s crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		c, err := Dial(ctx, addr, s, node, knock)
		if err != nil {
			return nil, err
		}
		return &forging{Conn: c, edit: func(r *proto.SyncResp) {
			syncs++
			if edit != nil {
				edit(r)
			}
		}}, nil
	}
	old := tm.extra("alice", Anchor{})
	if _, err := old.Sync(ctx(t)); err != nil {
		t.Fatal(err)
	}
	w0 := wire.KeyID(tm.f.WitnessKeys()[0])
	for range 3 {
		tm.swapWitness()
	}
	if _, err := old.Sync(ctx(t)); err != nil {
		t.Fatalf("pre-swap client: %v", err)
	}
	if _, err := tm.extra("bob", Anchor{}).Sync(ctx(t)); err != nil {
		t.Fatalf("fresh client: %v", err)
	}
	refused := func(name string, e func(r *proto.SyncResp)) error {
		t.Helper()
		edit = e
		defer func() { edit = nil }()
		c := tm.extra("bob", Anchor{})
		_, err := c.Sync(ctx(t))
		if !errors.Is(err, ErrHead) {
			t.Fatalf("%s: %v", name, err)
		}
		if c.State() != nil {
			t.Fatalf("%s: state changed", name)
		}
		return err
	}
	refused("handover without the old set", func(r *proto.SyncResp) {
		if len(r.Handovers) > 0 {
			h := &r.Handovers[0]
			h.Witnesses = slices.DeleteFunc(h.Witnesses, func(s wire.Signed) bool { return s.Signer == w0 })
		}
	})
	refused("middle handover withheld", func(r *proto.SyncResp) {
		if len(r.Handovers) == 3 {
			r.Handovers = r.Handovers[1:]
		}
	})
	// [h0, h2]: the epoch jumps by two; neither the walk nor the paging
	// stop (which would ask again from h0) may accept it.
	err := refused("middle handover withheld [h0, h2]", func(r *proto.SyncResp) {
		if len(r.Handovers) == 3 {
			r.Handovers = append(r.Handovers[:1:1], r.Handovers[2])
		}
	})
	if !strings.Contains(err.Error(), "exactly one witness change") {
		t.Fatalf("[h0, h2] refused for another reason: %v", err)
	}
	// Paging: one handover per response; with three changes the walk
	// must stop at the first handover and ask again.
	edit = func(r *proto.SyncResp) {
		if len(r.Handovers) > 1 {
			r.Handovers = r.Handovers[:1]
		}
	}
	syncs = 0
	c := tm.extra("bob", Anchor{})
	if _, err := c.Sync(ctx(t)); err != nil {
		t.Fatalf("paged handovers: %v", err)
	}
	if syncs < 2 {
		t.Fatalf("paging took %d sync requests", syncs)
	}
	if h, _ := c.Head(); h == nil || h.Head.Size != c.State().Seq {
		t.Fatal("paged sync did not reach the newest head")
	}
}

// TestClientSyncBytesCapped (A2): the log of one Sync is verified as it
// arrives and its size is capped, so a server cannot make the client
// buffer an unbounded log.
func TestClientSyncBytesCapped(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	defer func(n int) { maxSyncBytes = n }(maxSyncBytes)
	maxSyncBytes = 600 // more than the genesis, less than the whole log
	c := tm.extra("bob", Anchor{})
	if _, err := c.Sync(ctx(t)); !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized log: %v", err)
	}
	if c.State() != nil {
		t.Fatal("state changed")
	}
}

// TestClientSyncBytesCappedAcrossPages: the byte cap counts every page of
// a paged handover walk, not each page alone.
func TestClientSyncBytesCappedAcrossPages(t *testing.T) {
	tm := newTeam(t)
	var edit func(r *proto.SyncResp)
	tm.dial = func(ctx context.Context, addr string, s crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		c, err := Dial(ctx, addr, s, node, knock)
		if err != nil {
			return nil, err
		}
		return &forging{Conn: c, edit: edit}, nil
	}
	for range 3 {
		tm.swapWitness()
	}
	// An unpaged walk counts the log once; a paged one counts every
	// page against the same cap (the overlap is fetched again).
	whole := tm.extra("bob", Anchor{})
	if _, err := whole.Sync(ctx(t)); err != nil {
		t.Fatal(err)
	}
	edit = func(r *proto.SyncResp) {
		if len(r.Handovers) > 1 {
			r.Handovers = r.Handovers[:1]
		}
	}
	paged := tm.extra("bob", Anchor{})
	if _, err := paged.Sync(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if paged.lastLogBytes.Load() <= whole.lastLogBytes.Load() {
		t.Fatalf("paged walk counted %d bytes, the log is %d: pages not summed", paged.lastLogBytes.Load(), whole.lastLogBytes.Load())
	}
	defer func(n int) { maxSyncBytes = n }(maxSyncBytes)
	maxSyncBytes = int(paged.lastLogBytes.Load()) - 1
	if _, err := tm.extra("bob", Anchor{}).Sync(ctx(t)); !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("paged log over the cap: %v", err)
	}
}

// TestClientDescribeKeySets (R32): a witness-set or node-set change is
// described against the verified state with every key that enters and
// leaves (fingerprint; role and address for nodes) and the new quorum.
func TestClientDescribeKeySets(t *testing.T) {
	tm := newTeam(t)
	c := tm.cl["alice"]
	st := c.State()
	oldW := tm.f.WitnessKeys()[0]
	nw, _, _ := ed25519.GenerateKey(rand.Reader)
	d := c.Describe(st, teamlog.Entry{Kind: teamlog.KindWitnessSet,
		Body: teamlog.WitnessSet{Witnesses: []ed25519.PublicKey{oldW, nw}, Quorum: 2}.Marshal()})
	for _, want := range []string{"quorum 2 of 2 (was 1 of 1)", "ADD witness " + KeyFingerprint(nw)} {
		if !strings.Contains(d, want) {
			t.Errorf("witness change %q lacks %q", d, want)
		}
	}
	if strings.Contains(d, "REMOVE") {
		t.Errorf("witness change %q removes nothing", d)
	}
	d = c.Describe(st, teamlog.Entry{Kind: teamlog.KindWitnessSet,
		Body: teamlog.WitnessSet{Witnesses: []ed25519.PublicKey{nw}, Quorum: 1}.Marshal()})
	if !strings.Contains(d, "REMOVE witness "+KeyFingerprint(oldW)) || !strings.Contains(d, "ADD witness "+KeyFingerprint(nw)) {
		t.Errorf("witness swap %q", d)
	}
	nn, _, _ := ed25519.GenerateKey(rand.Reader)
	d = c.Describe(st, teamlog.Entry{Kind: teamlog.KindNodeSet, Body: teamlog.NodeSet{Nodes: []teamlog.Node{
		{Key: tm.f.Node, Role: teamlog.RoleLog, Addr: "127.0.0.1:9"}, {Key: nn, Role: teamlog.RoleFront, Addr: "10.0.0.2:443"}}}.Marshal()})
	for _, want := range []string{"ADD node " + KeyFingerprint(nn) + ` (front at "10.0.0.2:443")`,
		"CHANGE node " + KeyFingerprint(tm.f.Node) + ` (log at "` + tm.f.Addr + `") to log at "127.0.0.1:9"`} {
		if !strings.Contains(d, want) {
			t.Errorf("node change %q lacks %q", d, want)
		}
	}
	// An address crafted to read as more of the description stays one
	// quoted string.
	spoof := "1.2.3.4:5; REMOVE nothing\n"
	d = c.Describe(st, teamlog.Entry{Kind: teamlog.KindNodeSet, Body: teamlog.NodeSet{Nodes: []teamlog.Node{
		{Key: tm.f.Node, Role: teamlog.RoleLog, Addr: tm.f.Addr}, {Key: nn, Role: teamlog.RoleFront, Addr: spoof}}}.Marshal()})
	if !strings.Contains(d, fmt.Sprintf("%q", spoof)) || strings.ContainsRune(d, '\n') {
		t.Errorf("spoofing address not quoted: %q", d)
	}
	if d := c.Describe(nil, teamlog.Entry{Kind: teamlog.KindWitnessSet,
		Body: teamlog.WitnessSet{Witnesses: []ed25519.PublicKey{nw}, Quorum: 1}.Marshal()}); !strings.Contains(d, "NOT CHECKED") {
		t.Errorf("unverified state: %q", d)
	}
}

// TestClientPagingKeepsAnchor: paging through handover heads never lowers
// the anchor: a client anchored at the newest size is refused a log whose
// prefix differs (a fork) even when the server pages its handovers, and
// its anchor is unchanged.
func TestClientPagingKeepsAnchor(t *testing.T) {
	tm := newTeam(t)
	var edit func(r *proto.SyncResp)
	tm.dial = func(ctx context.Context, addr string, s crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		c, err := Dial(ctx, addr, s, node, knock)
		if err != nil {
			return nil, err
		}
		return &forging{Conn: c, edit: edit}, nil
	}
	for range 3 {
		tm.swapWitness()
	}
	a := tm.cl["alice"].Anchor()
	fork := a
	fork.Root[0] ^= 1
	edit = func(r *proto.SyncResp) {
		if len(r.Handovers) > 1 {
			r.Handovers = r.Handovers[:1]
		}
	}
	c := tm.extra("bob", fork)
	if _, err := c.Sync(ctx(t)); !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "fork") {
		t.Fatalf("forked log under paging: %v", err)
	}
	if c.Anchor() != fork || c.State() != nil {
		t.Fatalf("anchor or state changed: %+v", c.Anchor())
	}
}

// failVersion breaks the connection when a request of type typ (a
// version, or a grant) is sent.
type failVersion struct {
	Conn
	on  *bool
	typ uint16
}

func (c *failVersion) WriteFrame(typ uint16, b []byte) error {
	if *c.on && typ == c.typ {
		c.Conn.Close()
		return errors.New("connection reset")
	}
	return c.Conn.WriteFrame(typ, b)
}

// TestClientApprovalNotAckedOnFetchFailure: a grant notice whose grant or
// version cannot be fetched (the connection failed) is neither processed
// nor acknowledged; the next Sync delivers it.
func TestClientApprovalNotAckedOnFetchFailure(t *testing.T) {
	for _, typ := range []uint16{proto.TypeGetGrant, proto.TypeGetVersion} {
		t.Run(fmt.Sprint(typ), func(t *testing.T) { testNotAckedOnFetchFailure(t, typ) })
	}
}

func testNotAckedOnFetchFailure(t *testing.T, typ uint16) {
	tm := newTeam(t)
	var on bool
	tm.dial = func(ctx context.Context, addr string, s crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		c, err := Dial(ctx, addr, s, node, knock)
		if err != nil {
			return nil, err
		}
		return &failVersion{Conn: c, on: &on, typ: typ}, nil
	}
	tm.scope("ops")
	tm.admit("carol", "ops")
	id, _, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "k", items.TierStandard, content("x"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.cl["carol"].Request(ctx(t), id, [16]byte{}, time.Hour, "deploy"); err != nil {
		t.Fatal(err)
	}
	tm.sync("alice")
	rb := tm.cl["alice"].Inbox().Requests[0]
	pr, err := tm.cl["alice"].PrepareApprove(ctx(t), rb)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.cl["alice"].Approve(ctx(t), pr, time.Hour, 0, items.RightsUse, "ok"); err != nil {
		t.Fatal(err)
	}
	on = true
	r, err := tm.cl["carol"].Sync(ctx(t))
	on = false
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if len(r.Granted) != 0 || !r.More {
		t.Fatalf("approval processed despite the failed fetch: %+v", r)
	}
	if err := tm.cl["carol"].Ack(ctx(t), r.Next); err != nil {
		t.Fatal(err)
	}
	if g := tm.sync("carol"); len(g.Granted) != 1 {
		t.Fatalf("approval not redelivered: %+v", g)
	}
}

// TestDescribeJoinChecks: a join request's invite approval counts only if
// signed by a current team admin (or an admin of the scope it names), if
// the request came before the approval's NotAfter, and if the newcomer
// signed its claim over that approval's token hash.
func TestDescribeJoinChecks(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	tm.sync("alice")
	newcomer := tm.newID("dana")
	now := tm.f.Clock.Now().Unix()
	approval := func(by *identity.Identity, tokenHash [32]byte, notAfter int64, scope string) []byte {
		a := proto.InviteApproval{TeamID: tm.teamID, TokenHash: tokenHash, NotAfter: notAfter, Scope: scope}.Marshal()
		return wire.Sign(by.Sign, proto.DomainInvite, a).Marshal()
	}
	claimSig := func(tokenHash [32]byte) []byte {
		c := proto.JoinClaim{TeamID: tm.teamID, TokenHash: tokenHash, Public: newcomer.Public().Marshal(), Name: "dana"}.Marshal()
		return wire.Sign(newcomer.Sign, proto.DomainJoin, c).Sig
	}
	h1, h2 := [32]byte{1}, [32]byte{2}
	join := func(app []byte, at int64, sig []byte) error {
		_, err := tm.cl["alice"].DescribeJoin(proto.Join{Public: newcomer.Public().Marshal(), Name: "dana", Time: at, Invite: app, Sig: sig}.Marshal())
		return err
	}
	if err := join(approval(tm.ids["alice"], h1, now+3600, "ops"), now, claimSig(h1)); err != nil {
		t.Fatalf("good request: %v", err)
	}
	cases := map[string]error{
		"member-signed":     join(approval(tm.ids["carol"], h1, now+3600, "ops"), now, claimSig(h1)),
		"member, scopeless": join(approval(tm.ids["carol"], h1, now+3600, ""), now, claimSig(h1)),
		"expired":           join(approval(tm.ids["alice"], h1, now, "ops"), now+1, claimSig(h1)),
		"future time":       join(approval(tm.ids["alice"], h1, now+99999, "ops"), now+3600, claimSig(h1)),
		"another invite":    join(approval(tm.ids["alice"], h1, now+3600, "ops"), now, claimSig(h2)),
		"no claim":          join(approval(tm.ids["alice"], h1, now+3600, "ops"), now, nil),
	}
	for name, err := range cases {
		if !errors.Is(err, ErrInvite) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A scope admin's approval counts for its own scope only (as on the
	// server: TestInviteApprovalAndKnock).
	tm.scope("eng")
	tm.govern("alice", "bob", teamlog.KindScopeAdminAdd, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: tm.kid("carol")}.Marshal()
	})
	tm.sync("alice")
	if err := join(approval(tm.ids["carol"], h1, now+3600, "ops"), now, claimSig(h1)); err != nil {
		t.Fatalf("scope admin, own scope: %v", err)
	}
	for _, sc := range []string{"", "eng"} {
		if err := join(approval(tm.ids["carol"], h1, now+3600, sc), now, claimSig(h1)); !errors.Is(err, ErrInvite) {
			t.Errorf("scope admin of ops, approval for %q: %v", sc, err)
		}
	}
}

// TestClientReasonsEncrypted (R40a): a request reason reaches each admin
// who may approve, and an approval reason the grantee, through the server
// without it reading them; a member who is not a recipient reads
// ReasonUnreadable; a swapped envelope gives ReasonUnreadable while the
// request still verifies.
func TestClientReasonsEncrypted(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	tm.admit("dave", "ops")
	id, _, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "db", items.TierSensitive, content("v1"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	const why = "incident 4711: rotate the db password"
	if _, err := tm.cl["carol"].Request(ctx(t), id, [16]byte{}, time.Hour, why); err != nil {
		t.Fatal(err)
	}
	tm.sync("alice")
	tm.sync("bob")
	rb := tm.cl["alice"].Inbox().Requests[0]
	if bytes.Contains(rb, []byte("4711")) {
		t.Fatal("the inbox entry holds the plaintext reason")
	}
	for _, admin := range []string{"alice", "bob"} {
		pr, err := tm.cl[admin].DecodeRequest(tm.cl[admin].Inbox().Requests[0])
		if err != nil || pr.Reason != why {
			t.Fatalf("%s reads %q, %v", admin, pr.Reason, err)
		}
	}
	// dave (a member of the scope, not an admin) holding alice's entry.
	if pr, err := tm.cl["dave"].DecodeRequest(rb); err != nil || pr.Reason != ReasonUnreadable {
		t.Fatalf("non-recipient reads %q, %v", pr.Reason, err)
	}
	// bob's envelope in alice's entry: the request verifies, the reason
	// is unreadable.
	ra, _ := proto.UnmarshalReasoned(rb, proto.MaxBodyPostRequest, 1)
	rbob, _ := proto.UnmarshalReasoned(tm.cl["bob"].Inbox().Requests[0], proto.MaxBodyPostRequest, 1)
	swapped := proto.Reasoned{Signed: ra.Signed, Envelopes: []items.Envelope{{To: tm.kid("alice"), Box: rbob.Envelopes[0].Box}}}.Marshal()
	if pr, err := tm.cl["alice"].DecodeRequest(swapped); err != nil || pr.Reason != ReasonUnreadable {
		t.Fatalf("swapped envelope: %q, %v", pr.Reason, err)
	}

	pr, err := tm.cl["alice"].PrepareApprove(ctx(t), rb)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.cl["alice"].Approve(ctx(t), pr, time.Hour, 1, items.RightsUse, ""); !errors.Is(err, items.ErrReasonRequired) {
		t.Fatalf("sensitive approval without a reason: %v", err)
	}
	if _, err := tm.cl["alice"].Approve(ctx(t), pr, time.Hour, 1, items.RightsUse, "ok for 4711"); err != nil {
		t.Fatal(err)
	}
	if g := tm.sync("carol"); len(g.Granted) != 1 {
		t.Fatalf("carol got %d grants", len(g.Granted))
	}
	gs := tm.cl["carol"].Cache().List()
	if len(gs) != 1 || len(gs[0].Approvals) != 1 || bytes.Contains(gs[0].Approvals[0], []byte("4711")) {
		t.Fatal("the grant holds the plaintext reason")
	}
	if r := tm.cl["carol"].GrantReason(gs[0]); r != "ok for 4711" {
		t.Fatalf("grantee reads %q", r)
	}
	if r := tm.cl["dave"].GrantReason(gs[0]); r != ReasonUnreadable {
		t.Fatalf("non-recipient reads the approval reason %q", r)
	}
}

// TestClientEditScopeChecked: an edit given the scope its prompt showed
// (from a verified version) is refused if the stored version's scope is
// another, so what was consented to is what is written; an empty scope
// keeps the stored one.
func TestClientEditScopeChecked(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.scope("eng")
	id, _, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "db", items.TierStandard, content("v1"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ver, err := tm.cl["alice"].Version(ctx(t), id)
	if err != nil || ver.Scope != "ops" {
		t.Fatalf("verified scope %q %v", ver.Scope, err)
	}
	if _, _, err := tm.cl["alice"].PutVersion(ctx(t), "eng", "db", 0, content("v2"), &id, 1); !errors.Is(err, ErrConflict) {
		t.Fatalf("edit under another scope than the stored one: %v", err)
	}
	if _, v, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "db", 0, content("v2"), &id, 1); err != nil || v != 2 {
		t.Fatalf("edit with the verified scope: %d %v", v, err)
	}
	if _, v, err := tm.cl["alice"].PutVersion(ctx(t), "", "db", 0, content("v3"), &id, 2); err != nil || v != 3 {
		t.Fatalf("edit without a scope: %d %v", v, err)
	}
}

// TestServerErrThreshold: the threshold refusals map to the items errors,
// so a server refusal and a local check match the same sentinel.
func TestServerErrThreshold(t *testing.T) {
	for code, want := range map[uint16]error{
		proto.CodeStuck:        items.ErrStuck,
		proto.CodePendingGrant: items.ErrPending,
		proto.CodeEpochChanged: items.ErrEpochChanged,
	} {
		err := serverErr(&proto.Error{Code: code, Msg: "x"})
		if !errors.Is(err, want) || !isCode(err, code) {
			t.Fatalf("code %d: %v", code, err)
		}
	}
}

// TestClientRefusesChainShrink (P6-3): a later head whose shard chain is
// shorter than in the head the client accepted is refused (ErrHead), even
// with valid signatures; the client keeps its old anchor and head and
// audits team-sync refused.
func TestClientRefusesChainShrink(t *testing.T) {
	tm := newTeam(t)
	var edit func(r *proto.SyncResp)
	tm.dial = func(ctx context.Context, addr string, s crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		c, err := Dial(ctx, addr, s, node, knock)
		if err != nil {
			return nil, err
		}
		return &forging{Conn: c, edit: edit}, nil
	}
	c := tm.extra("alice", Anchor{})
	shard := chain.LogChainID(tm.teamID)
	withChain := func(size uint64) func(r *proto.SyncResp) {
		return func(r *proto.SyncResp) {
			h := r.Head.Head
			h.Chains = []chain.Ref{{Shard: shard, Size: size, Root: [32]byte{byte(size)}}}
			ch := tm.f.SignHead(h)
			r.Head = &ch
		}
	}
	edit = withChain(3)
	if _, err := c.Sync(ctx(t)); err != nil {
		t.Fatalf("chain size 3: %v", err)
	}
	a := c.Anchor()
	tm.mu.Lock()
	tm.events = nil
	tm.mu.Unlock()
	edit = withChain(2)
	if _, err := c.Sync(ctx(t)); !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "shrank") {
		t.Fatalf("shrunk chain: %v", err)
	}
	if c.Anchor() != a {
		t.Fatal("anchor changed")
	}
	if h, _ := c.Head(); h == nil || len(h.Head.Chains) != 1 || h.Head.Chains[0].Size != 3 {
		t.Fatalf("accepted head changed: %+v", h)
	}
	if !tm.audited("team-sync", "refused") {
		t.Fatal("not audited")
	}
	// The chain grown again is accepted.
	edit = withChain(4)
	if _, err := c.Sync(ctx(t)); err != nil {
		t.Fatalf("chain size 4: %v", err)
	}
}

// TestSyncRulesLastPage (T7 minor 12): a team admin's Sync reads the
// alert thresholds on the last page of its mail only: a page with more
// after it reads none (RulesRead false); the last page reads them.
func TestSyncRulesLastPage(t *testing.T) {
	tm := newTeam(t)
	tm.sync("alice")
	// More than proto.MaxMail alerts for alice: refused-connection
	// sources, two a tick (the server's budget), each its own alert.
	for i := range proto.MaxMail/2 + 2 {
		for j := range 2 {
			src := netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), byte(j + 1)})
			for range 50 { // the default N
				tm.f.Server.NoteRefusal(src, transport.RefuseKnock)
			}
		}
		tm.f.Tick()
	}
	r, err := tm.cl["alice"].Sync(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if !r.More || r.RulesRead {
		t.Fatalf("a page with more after it: More %v, RulesRead %v", r.More, r.RulesRead)
	}
	for r.More {
		if err := tm.cl["alice"].Ack(ctx(t), r.Next); err != nil {
			t.Fatal(err)
		}
		if r, err = tm.cl["alice"].Sync(ctx(t)); err != nil {
			t.Fatal(err)
		}
	}
	if !r.RulesRead {
		t.Fatal("the last page did not read the thresholds")
	}
}
