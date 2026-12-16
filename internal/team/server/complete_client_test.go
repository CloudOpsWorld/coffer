package server_test

// Real clients against a server on loopback, for the server's own fault
// points (export_test.go). The fixture is a small copy of the team client
// tests' one: it founds a team, admits members and governs with two team
// admins.

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"testing"
	"time"

	"coffer/internal/team/client"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/server"
	"coffer/internal/team/server/servertest"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

type cteam struct {
	t       *testing.T
	f       *servertest.Fixture
	teamID  [16]byte
	genesis [32]byte
	ids     map[string]*identity.Identity
	cl      map[string]*client.Client
}

func cctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return c
}

func (tm *cteam) kid(name string) [32]byte { return wire.KeyID(tm.ids[name].Public().Sign) }

func (tm *cteam) newID(name string) *identity.Identity {
	id, err := identity.New(tm.teamID)
	if err != nil {
		tm.t.Fatal(err)
	}
	tm.ids[name] = id
	return id
}

func (tm *cteam) client(name string) *client.Client {
	tm.t.Helper()
	id := tm.ids[name]
	cp := &identity.Identity{TeamID: id.TeamID, Sign: slices.Clone(id.Sign), EncSeed: slices.Clone(id.EncSeed)}
	c, err := client.New(client.Config{TeamID: tm.teamID, Genesis: tm.genesis, Addr: tm.f.Addr, Node: tm.f.Node,
		Keys: client.NewKeys(cp, slices.Clone(tm.f.BootKnock), 0), Now: tm.f.Clock.Now})
	if err != nil {
		tm.t.Fatal(err)
	}
	tm.cl[name] = c
	tm.t.Cleanup(c.Wipe)
	return c
}

func (tm *cteam) sync(name string) *client.SyncResult {
	tm.t.Helper()
	r, err := tm.cl[name].Sync(cctx(tm.t))
	if err != nil {
		tm.t.Fatalf("%s sync: %v", name, err)
	}
	if err := tm.cl[name].Ack(cctx(tm.t), r.Next); err != nil {
		tm.t.Fatalf("%s ack: %v", name, err)
	}
	return r
}

func (tm *cteam) syncAll() {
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

// govern: alice proposes, bob co-signs, the witness co-signs the head.
func (tm *cteam) govern(kind teamlog.Kind, build func(h teamlog.Header) []byte) {
	tm.t.Helper()
	tm.sync("alice")
	pc, err := tm.cl["alice"].Propose(cctx(tm.t), kind, build)
	if err != nil {
		tm.t.Fatalf("propose: %v", err)
	}
	tm.sync("bob")
	ps, err := tm.cl["bob"].Pending(cctx(tm.t))
	if err != nil || len(ps) != 1 || ps[0].ID != pc.ID {
		tm.t.Fatalf("pending: %v %v", ps, err)
	}
	if _, err := tm.cl["bob"].CoSign(cctx(tm.t), ps[0]); err != nil {
		tm.t.Fatalf("co-sign: %v", err)
	}
	tm.f.CoSign()
	tm.syncAll()
}

// admit invites name to scope, has it join, and adds it.
func (tm *cteam) admit(name, scope string) {
	tm.t.Helper()
	id := tm.newID(name)
	var token [32]byte
	rand.Read(token[:])
	knock := make([]byte, 32)
	rand.Read(knock)
	if err := tm.cl["alice"].Invite(cctx(tm.t), token, knock, tm.f.Clock.Now().Add(time.Hour), scope); err != nil {
		tm.t.Fatal(err)
	}
	if err := client.Join(cctx(tm.t), client.Endpoint{Addr: tm.f.Addr, Node: tm.f.Node, Knock: knock}, id, token, name); err != nil {
		tm.t.Fatalf("join: %v", err)
	}
	tm.sync("alice")
	jb := tm.cl["alice"].Inbox().Joins[0]
	ji, err := tm.cl["alice"].DescribeJoin(jb)
	if err != nil || ji.Name != name {
		tm.t.Fatalf("join request %+v %v", ji, err)
	}
	tm.govern(teamlog.KindMemberAdd, func(h teamlog.Header) []byte {
		return teamlog.MemberAdd{Header: h, Member: ji.Public, Name: ji.Name, Scope: scope}.Marshal()
	})
	tm.cl["alice"].DropJoin(jb)
	tm.client(name)
	tm.sync(name)
}

// newCTeam founds a team (alice and bob) with scope ops, whose admins are
// alice, bob and dave, and member carol; ops' standard tier needs k = 2.
func newCTeam(t *testing.T) *cteam {
	t.Helper()
	tm := &cteam{t: t, f: servertest.New(t, servertest.NewClock(), 1), ids: map[string]*identity.Identity{}, cl: map[string]*client.Client{}}
	rand.Read(tm.teamID[:])
	tm.newID("alice")
	tm.newID("bob")
	g := teamlog.Genesis{
		Header: teamlog.Header{TeamID: tm.teamID, Proposer: tm.kid("alice")},
		Name:   "acme",
		Founders: [2]teamlog.Founder{
			{Public: tm.ids["alice"].Public(), Name: "alice"},
			{Public: tm.ids["bob"].Public(), Name: "bob"},
		},
		Nodes:     []teamlog.Node{{Key: tm.f.Node, Role: teamlog.RoleLog, Addr: tm.f.Addr}},
		Witnesses: tm.f.WitnessKeys(),
		Quorum:    1,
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
	ep := client.Endpoint{Addr: tm.f.Addr, Node: tm.f.Node, Knock: tm.f.BootKnock}
	if err := client.Bootstrap(cctx(t), ep, tm.ids["alice"].Sign, tm.f.Token, e); err != nil {
		t.Fatal(err)
	}
	tm.f.CoSign()
	tm.client("alice")
	tm.client("bob")
	tm.syncAll()
	tm.govern(teamlog.KindScopeCreate, func(h teamlog.Header) []byte {
		return teamlog.ScopeChange{Header: h, Scope: "ops"}.Marshal()
	})
	tm.admit("carol", "ops")
	tm.admit("dave", "ops")
	dave := tm.kid("dave")
	tm.govern(teamlog.KindScopeAdminAdd, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: dave}.Marshal()
	})
	tm.govern(teamlog.KindPolicySet, func(h teamlog.Header) []byte {
		return teamlog.PolicySet{Header: h, Scope: "ops", Tier: teamlog.TierStandard, K: 2}.Marshal()
	})
	return tm
}

// prepare has admin sync and prepare its approval of request rid.
func (tm *cteam) prepare(admin string, rid [16]byte) (client.PendingRequest, error) {
	tm.t.Helper()
	tm.sync(admin)
	for _, b := range tm.cl[admin].Inbox().Requests {
		if pr, err := tm.cl[admin].DecodeRequest(b); err != nil || pr.Request.RequestID != rid {
			continue
		}
		return tm.cl[admin].PrepareApprove(cctx(tm.t), b)
	}
	tm.t.Fatalf("%s has no request %x", admin, rid)
	return client.PendingRequest{}, nil
}

// TestClientGrantCompletedAfterCrash (final review I-2): with k = 2,
// alice approves carol's request and bob's approval completes it, but the
// server crashes right after storing bob's approval (the
// "approval-stored" fault point), before the grant is marked complete and
// carol told. No real client can finish it: bob's client and alice's
// client both see the request as granted already (2 of 2 approvals), and
// dave's approval would be a third. carol gets nothing until the server's
// tick completes the grant; then she gets exactly one grant and opens the
// item.
func TestClientGrantCompletedAfterCrash(t *testing.T) {
	tm := newCTeam(t)
	item, _, err := tm.cl["alice"].PutVersion(cctx(t), "ops", "db password", items.TierStandard,
		func(use func([]byte) error) error { return use([]byte("s3cret")) }, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	rid, err := tm.cl["carol"].Request(cctx(t), item, [16]byte{}, time.Hour, "deploy")
	if err != nil {
		t.Fatal(err)
	}
	pa, err := tm.prepare("alice", rid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.cl["alice"].Approve(cctx(t), pa, time.Hour, 0, items.RightsUse, "ok"); err != nil {
		t.Fatal(err)
	}
	pb, err := tm.prepare("bob", rid)
	if err != nil {
		t.Fatal(err)
	}
	server.SetStoreFailForTest(t, tm.f.Server, func(op string) bool { return op == "approval-stored" })
	if _, err := tm.cl["bob"].Approve(cctx(t), pb, time.Hour, 0, items.RightsUse, "ok"); err == nil {
		t.Fatal("the injected crash did not fail bob's approval")
	}
	server.SetStoreFailForTest(t, tm.f.Server, nil)
	if r := tm.sync("carol"); len(r.Granted) != 0 {
		t.Fatalf("carol got %d grants before the completion", len(r.Granted))
	}
	// Every admin's client refuses to approve again: the grant holds
	// its 2 approvals.
	for _, a := range []string{"alice", "bob", "dave"} {
		if _, err := tm.prepare(a, rid); !errors.Is(err, client.ErrRefused) {
			t.Fatalf("%s prepares a new approval of the stuck grant: %v", a, err)
		}
	}
	if _, err := tm.cl["carol"].Use(cctx(t), item); err == nil {
		t.Fatal("carol opened the item before the grant was complete")
	}
	tm.f.Advance(time.Second) // tick
	r := tm.sync("carol")
	if len(r.Granted) != 1 {
		t.Fatalf("carol got %d grants after the tick", len(r.Granted))
	}
	o, err := tm.cl["carol"].Use(cctx(t), item)
	if err != nil || string(o.Secret) != "s3cret" {
		t.Fatalf("carol's use: %+v %v", o, err)
	}
	tm.f.Advance(time.Second)
	if r := tm.sync("carol"); len(r.Granted) != 0 {
		t.Fatalf("a second grant notice: %d", len(r.Granted))
	}
}
