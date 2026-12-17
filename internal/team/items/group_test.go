package items

import (
	"bytes"
	"crypto/rand"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

var (
	testGroup = [16]byte{0x6f, 0x6e, 1}
	devGroup  = [16]byte{0xde, 0x76, 1}
)

// gworld is the world plus a group ops/oncall of m1 and m2, a member m3 of
// ops outside the group, and a second scope "dev" with a member dm and a
// group dev/build of dm.
type gworld struct {
	*world
	m3, dm *identity.Identity
}

func newGroupWorld(t testing.TB) *gworld {
	t.Helper()
	w := newWorld(t)
	g := &gworld{world: w, m3: newID(t), dm: newID(t)}
	st := w.st
	st.Members[kid(g.m3)] = teamlog.Member{Public: g.m3.Public(), Name: "m3", Scopes: []string{testScope}}
	st.Members[kid(g.dm)] = teamlog.Member{Public: g.dm.Public(), Name: "dm", Scopes: []string{"dev"}}
	st.Scopes["dev"] = map[[32]byte]bool{}
	st.Groups = map[[16]byte]teamlog.Group{
		testGroup: {ID: testGroup, Scope: testScope, Name: "oncall", Members: map[[32]byte]bool{kid(w.m1): true, kid(w.m2): true}},
		devGroup:  {ID: devGroup, Scope: "dev", Name: "build", Members: map[[32]byte]bool{kid(g.dm): true}},
	}
	return g
}

// changeGroup is a clone of st with group id changed by f, on a copy of its
// member map (P3-17).
func changeGroup(st *teamlog.State, id [16]byte, f func(g *teamlog.Group)) *teamlog.State {
	n := st.Clone()
	g := n.Groups[id]
	g.Members = maps.Clone(g.Members)
	f(&g)
	n.Groups[id] = g
	return n
}

// joinOps is a clone of st in which id is also a member of scope ops.
func joinOps(st *teamlog.State, id *identity.Identity) *teamlog.State {
	n := st.Clone()
	m := n.Members[kid(id)]
	m.Scopes = append(append([]string(nil), m.Scopes...), testScope)
	n.Members[kid(id)] = m
	return n
}

// newGroupKey makes a key of group at st's rekey as gen and verifies it.
func newGroupKey(t testing.TB, st *teamlog.State, group [16]byte, gen *identity.Identity) (groupkey.Key, *groupkey.Private) {
	t.Helper()
	s, p, err := groupkey.New(st, group, gen, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Wipe)
	k, err := groupkey.VerifyKey(st, s)
	if err != nil {
		t.Fatal(err)
	}
	return k, p
}

// wrapFor wraps p (made by gen) to m and opens it as m, as a member's
// client does.
func wrapFor(t testing.TB, st *teamlog.State, k groupkey.Key, p *groupkey.Private, gen, m *identity.Identity) *groupkey.Private {
	t.Helper()
	ws, err := groupkey.NewWrap(p, gen, st.Members[kid(m)].Public)
	if err != nil {
		t.Fatal(err)
	}
	wr, err := groupkey.VerifyWrap(st, k, ws)
	if err != nil {
		t.Fatal(err)
	}
	mp, err := groupkey.OpenWrap(k, wr, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mp.Wipe)
	return mp
}

var groupRID = [16]byte{0x77}

// approveGroup is approver's group approval of b for requester, sealed to k.
func approveGroup(t testing.TB, b Built, approver, requester *identity.Identity, k groupkey.Key) wire.Signed {
	t.Helper()
	nb, na := window(time.Hour)
	s, err := ApproveGroup(b.Version, b.Def, recOf(b, approver), approver, k,
		Approval{RequestID: groupRID, Grantee: kid(requester), NotBefore: nb, NotAfter: na, Uses: 3, Rights: RightsUse})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// resignApp is s with its approval changed by f, signed again as signer.
func resignApp(t testing.TB, signer *identity.Identity, s wire.Signed, f func(a *Approval)) wire.Signed {
	t.Helper()
	a := decodeApp(t, s)
	f(&a)
	return wire.Sign(signer.Sign, DomainApproval, a.Marshal())
}

// openGroup checks that g opens ver for the holder of p with rewraps and W.
func openGroup(t testing.TB, ver Version, g Grant, p *groupkey.Private, rewraps []Rewrap, want string) {
	t.Helper()
	a, err := GroupGrantKey(ver, g, p, rewraps)
	if err != nil {
		t.Fatalf("group grant key: %v", err)
	}
	defer secmem.Wipe(a)
	got, err := OpenVersion(ver, a, ver.W)
	if err != nil || string(got) != want {
		t.Fatalf("open: %q %v", got, err)
	}
}

func verifyRewraps(t testing.TB, st *teamlog.State, g Grant, to groupkey.Key, ss []wire.Signed) []Rewrap {
	t.Helper()
	out := make([]Rewrap, 0, len(ss))
	for _, s := range ss {
		r, err := VerifyRewrap(st, g, to, s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestGroupKeyClass(t *testing.T) {
	for _, tier := range []Tier{TierStandard, TierSensitive} {
		if c, err := GroupKeyClass(tier); err != nil || c != groupkey.ClassMember {
			t.Fatalf("tier %d: class %d %v", tier, c, err)
		}
	}
	if _, err := GroupKeyClass(9); !errors.Is(err, ErrTier) {
		t.Fatalf("unknown tier: %v", err)
	}
}

func TestGroupGrantOpens(t *testing.T) {
	for _, k := range []uint8{1, 2} {
		gw := newGroupWorld(t)
		st := gw.st
		b := gw.versionK(t, 1, TierStandard, []byte("on call root"), k)
		gk, p := newGroupKey(t, st, testGroup, gw.m1)
		p1 := wrapFor(t, st, gk, p, gw.m1, gw.m1)
		p2 := wrapFor(t, st, gk, p, gw.m1, gw.m2)
		apps := []wire.Signed{approveGroup(t, b, gw.ta1, gw.m1, gk)}
		if k == 2 {
			apps = append(apps, approveGroup(t, b, gw.ta2, gw.m1, gk))
		}
		g, err := ValidGrant(st, b.Version, apps, now)
		if err != nil {
			t.Fatalf("k %d: %v", k, err)
		}
		if g.Group != testGroup || g.GroupRekey != 0 || g.GroupKeyHash != gk.Hash() || g.Grantee != kid(gw.m1) || g.Rights != RightsUse {
			t.Fatalf("grant %+v", g)
		}
		if a := decodeApp(t, apps[0]); a.GrantID != GrantIDFor(testTeam, groupRID, testItem, kid(gw.m1), 1) {
			t.Fatal("ApproveGroup did not derive the grant id")
		}
		openGroup(t, b.Version, g, p1, nil, "on call root")
		openGroup(t, b.Version, g, p2, nil, "on call root")
		// The requester's identity key does not open a group grant.
		if _, err := GrantKey(b.Version, g, gw.m1); !errors.Is(err, ErrOpen) {
			t.Fatalf("GrantKey of a group grant: %v", err)
		}
		// Fewer approvals than K open nothing.
		if k == 2 {
			short := g
			short.Approvals = g.Approvals[:1]
			if _, err := GroupGrantKey(b.Version, short, p1, nil); !errors.Is(err, ErrOpen) {
				t.Fatalf("one of two approvals: %v", err)
			}
		}
	}
}

func TestGroupGrantNeedsPinnedKey(t *testing.T) {
	gw := newGroupWorld(t)
	b := gw.version(t, 1, TierStandard, []byte("pin"))
	gk, p := newGroupKey(t, gw.st, testGroup, gw.m1)
	g, err := ValidGrant(gw.st, b.Version, []wire.Signed{approveGroup(t, b, gw.ta1, gw.m1, gk)}, now)
	if err != nil {
		t.Fatal(err)
	}
	// A second valid key at the same rekey (another member's) is not the
	// one the grant names.
	_, other := newGroupKey(t, gw.st, testGroup, gw.m2)
	if _, err := GroupGrantKey(b.Version, g, other, nil); !errors.Is(err, ErrOpen) {
		t.Fatalf("another key at the same rekey: %v", err)
	}
	if _, err := GroupGrantKey(b.Version, g, nil, nil); !errors.Is(err, ErrOpen) {
		t.Fatalf("nil key: %v", err)
	}
	// A personal grant does not go through GroupGrantKey.
	personal, err := ValidGrant(gw.st, b.Version, []wire.Signed{approve(t, b, gw.ta1, gw.m1.Public(),
		Approval{NotBefore: now.Unix() - 60, NotAfter: now.Unix() + 3600, Rights: RightsUse})}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GroupGrantKey(b.Version, personal, p, nil); !errors.Is(err, ErrOpen) {
		t.Fatalf("personal grant through GroupGrantKey: %v", err)
	}
}

func TestApproverInGroup(t *testing.T) {
	gw := newGroupWorld(t)
	b := gw.version(t, 1, TierStandard, []byte("x"))
	gk, _ := newGroupKey(t, gw.st, testGroup, gw.m1)
	joined := changeGroup(joinOps(gw.st, gw.ta1), testGroup, func(g *teamlog.Group) { g.Members[kid(gw.ta1)] = true })

	// An admin in the group approves.
	s := approveGroup(t, b, gw.ta1, gw.m1, gk)
	if _, err := ValidPending(joined, b.Version, []wire.Signed{s}, now); !errors.Is(err, ErrApproverInGroup) {
		t.Fatalf("approver in the group: %v", err)
	}
	// A valid grant stops once its approver joins the group.
	if _, err := ValidGrant(gw.st, b.Version, []wire.Signed{s}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidGrant(joined, b.Version, []wire.Signed{s}, now); !errors.Is(err, ErrApproverInGroup) {
		t.Fatalf("after the approver joined: %v", err)
	}
}

func TestGroupGrantOtherScope(t *testing.T) {
	gw := newGroupWorld(t)
	b := gw.version(t, 1, TierStandard, []byte("x"))
	dk, _ := newGroupKey(t, gw.st, devGroup, gw.dm)
	s := approveGroup(t, b, gw.ta1, gw.m1, dk)
	if _, err := ValidPending(gw.st, b.Version, []wire.Signed{s}, now); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("a dev group on an ops item: %v", err)
	}
	// A deleted group, and an unknown one.
	gk, _ := newGroupKey(t, gw.st, testGroup, gw.m1)
	s = approveGroup(t, b, gw.ta1, gw.m1, gk)
	gone := changeGroup(gw.st, testGroup, func(g *teamlog.Group) { g.Deleted = true })
	if _, err := ValidPending(gone, b.Version, []wire.Signed{s}, now); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("deleted group: %v", err)
	}
	unknown := resignApp(t, gw.ta1, s, func(a *Approval) { a.Group = [16]byte{0x99} })
	if _, err := ValidPending(gw.st, b.Version, []wire.Signed{unknown}, now); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("unknown group: %v", err)
	}
}

func TestGroupTop(t *testing.T) {
	if _, err := GroupKeyClass(TierTop); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("top class: %v", err)
	}
	gw := newGroupWorld(t)
	b := gw.version(t, 1, TierStandard, []byte("x"))
	gk, _ := newGroupKey(t, gw.st, testGroup, gw.m1)
	s := approveGroup(t, b, gw.ta1, gw.m1, gk)
	top := b.Version
	top.Tier = TierTop
	nb, na := window(time.Hour)
	if _, err := ApproveGroup(top, b.Def, recOf(b, gw.ta1), gw.ta1, gk,
		Approval{Grantee: kid(gw.m1), NotBefore: nb, NotAfter: na, Rights: RightsUse}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("approve top: %v", err)
	}
	topApp := resignApp(t, gw.ta1, s, func(a *Approval) { a.Tier = TierTop })
	if _, err := ValidPending(gw.st, top, []wire.Signed{topApp}, now); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("pending top: %v", err)
	}
}

func TestGroupEditRefused(t *testing.T) {
	gw := newGroupWorld(t)
	b := gw.version(t, 1, TierStandard, []byte("x"))
	gk, _ := newGroupKey(t, gw.st, testGroup, gw.m1)
	nb, na := window(time.Hour)
	if _, err := ApproveGroup(b.Version, b.Def, recOf(b, gw.ta1), gw.ta1, gk,
		Approval{Grantee: kid(gw.m1), NotBefore: nb, NotAfter: na, Rights: RightsEdit}); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("approve edit: %v", err)
	}
	edit := resignApp(t, gw.ta1, approveGroup(t, b, gw.ta1, gw.m1, gk), func(a *Approval) { a.Rights = RightsEdit })
	if _, err := ValidPending(gw.st, b.Version, []wire.Signed{edit}, now); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("edit group grant: %v", err)
	}
}

func TestApproveGroupRefuses(t *testing.T) {
	gw := newGroupWorld(t)
	b := gw.version(t, 1, TierStandard, []byte("x"))
	gk, _ := newGroupKey(t, gw.st, testGroup, gw.m1)
	nb, na := window(time.Hour)
	app := Approval{Grantee: kid(gw.m1), NotBefore: nb, NotAfter: na, Rights: RightsUse}
	try := func(name string, k groupkey.Key, a Approval) {
		t.Helper()
		if _, err := ApproveGroup(b.Version, b.Def, recOf(b, gw.ta1), gw.ta1, k, a); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	noGrantee := app
	noGrantee.Grantee = [32]byte{}
	try("zero grantee", gk, noGrantee)
	otherTeam := gk
	otherTeam.TeamID = [16]byte{9}
	try("key of another team", otherTeam, app)
	topClass := gk
	topClass.Class = groupkey.ClassTop
	try("top class key", topClass, app)
	short := gk
	short.Public = short.Public[:10]
	try("short public key", short, app)
	noGroup := gk
	noGroup.GroupID = [16]byte{}
	try("zero group", noGroup, app)
	// The share is the approver's own: a non-holder has none.
	if _, err := ApproveGroup(b.Version, b.Def, recOf(b, gw.ta1), gw.m2, gk, app); err == nil {
		t.Error("a non-holder approved")
	}
}

func TestPersonalApprovalGroupFieldsZero(t *testing.T) {
	gw := newGroupWorld(t)
	b := gw.version(t, 1, TierStandard, []byte("x"))
	nb, na := window(time.Hour)
	s := approve(t, b, gw.ta1, gw.m1.Public(), Approval{NotBefore: nb, NotAfter: na, Rights: RightsUse})
	for name, f := range map[string]func(a *Approval){
		"rekey":    func(a *Approval) { a.GroupRekey = 1 },
		"key hash": func(a *Approval) { a.GroupKeyHash = [32]byte{1} },
	} {
		if _, err := ValidPending(gw.st, b.Version, []wire.Signed{resignApp(t, gw.ta1, s, f)}, now); !errors.Is(err, ErrNoGrant) {
			t.Errorf("personal approval with a group %s: %v", name, err)
		}
	}
	// A group approval needs a key hash, and a rekey the group has reached.
	gk, _ := newGroupKey(t, gw.st, testGroup, gw.m1)
	gs := approveGroup(t, b, gw.ta1, gw.m1, gk)
	for name, f := range map[string]func(a *Approval){
		"zero key hash":   func(a *Approval) { a.GroupKeyHash = [32]byte{} },
		"rekey too high":  func(a *Approval) { a.GroupRekey = 1 },
		"another grantee": func(a *Approval) { a.Grantee = kid(gw.m2) },
	} {
		if _, err := ValidPending(gw.st, b.Version, []wire.Signed{resignApp(t, gw.ta1, gs, f)}, now); !errors.Is(err, ErrNoGrant) {
			t.Errorf("group approval with %s: %v", name, err)
		}
	}
	// Two approvals of one grant naming different keys disagree.
	b2 := gw.versionK(t, 1, TierStandard, []byte("x"), 2)
	gk2, _ := newGroupKey(t, gw.st, testGroup, gw.m2)
	mixed := []wire.Signed{approveGroup(t, b2, gw.ta1, gw.m1, gk), approveGroup(t, b2, gw.ta2, gw.m1, gk2)}
	if _, err := ValidPending(gw.st, b2.Version, mixed, now); !errors.Is(err, ErrMismatch) {
		t.Errorf("approvals naming two keys: %v", err)
	}
}

func TestGroupRequest(t *testing.T) {
	gw := newGroupWorld(t)
	req := Request{RequestID: [16]byte{1}, ItemID: testItem, Group: testGroup, Want: time.Hour}
	s, err := NewRequest(gw.m1, req)
	if err != nil {
		t.Fatal(err)
	}
	r, err := VerifyRequest(gw.st, s)
	if err != nil || r.Group != testGroup {
		t.Fatalf("group request: %+v %v", r, err)
	}
	if got, err := UnmarshalRequest(s.Body); err != nil || !bytes.Equal(got.Marshal(), s.Body) {
		t.Fatalf("not canonical: %v", err)
	}
	if n := len(s.Marshal()); n > MaxSignedRequest {
		t.Fatalf("request %d > MaxSignedRequest", n)
	}
	// A requester outside the group, a deleted group, an unknown group.
	if s3, err := NewRequest(gw.m3, req); err != nil {
		t.Fatal(err)
	} else if _, err := VerifyRequest(gw.st, s3); !errors.Is(err, ErrNotInGroup) {
		t.Fatalf("requester outside the group: %v", err)
	}
	gone := changeGroup(gw.st, testGroup, func(g *teamlog.Group) { g.Deleted = true })
	if _, err := VerifyRequest(gone, s); !errors.Is(err, ErrNotInGroup) {
		t.Fatalf("deleted group: %v", err)
	}
	unknown := req
	unknown.Group = [16]byte{0x99}
	if su, err := NewRequest(gw.m1, unknown); err != nil {
		t.Fatal(err)
	} else if _, err := VerifyRequest(gw.st, su); !errors.Is(err, ErrNotInGroup) {
		t.Fatalf("unknown group: %v", err)
	}
	// The zero group is a personal request, by anyone in the team.
	personal := req
	personal.Group = [16]byte{}
	if sp, err := NewRequest(gw.m3, personal); err != nil {
		t.Fatal(err)
	} else if _, err := VerifyRequest(gw.st, sp); err != nil {
		t.Fatalf("personal request: %v", err)
	}
}

// chain is a k = 2 group grant re-keyed 0 → 1 → 2: m3 leaves at 1, m2 at 2.
type chain struct {
	gw            *gworld
	b             Built
	st0, st1, st2 *teamlog.State
	k0, k1, k2    groupkey.Key
	g             Grant
	// pXmY: member Y's opened key of rekey X.
	p0m1, p0m3, p1m1, p1m2, p2m1 *groupkey.Private
	sr1, sr2                     []wire.Signed
	r1, r2                       []Rewrap
}

func newChain(t testing.TB) *chain {
	t.Helper()
	gw := newGroupWorld(t)
	c := &chain{gw: gw}
	c.st0 = changeGroup(gw.st, testGroup, func(g *teamlog.Group) { g.Members[kid(gw.m3)] = true })
	c.st1 = changeGroup(c.st0, testGroup, func(g *teamlog.Group) { delete(g.Members, kid(gw.m3)); g.Rekey = 1 })
	c.st2 = changeGroup(c.st1, testGroup, func(g *teamlog.Group) { delete(g.Members, kid(gw.m2)); g.Rekey = 2 })

	c.b = gw.versionK(t, 1, TierStandard, []byte("chained"), 2)
	var p0, p1, p2 *groupkey.Private
	c.k0, p0 = newGroupKey(t, c.st0, testGroup, gw.m2)
	c.p0m1 = wrapFor(t, c.st0, c.k0, p0, gw.m2, gw.m1)
	c.p0m3 = wrapFor(t, c.st0, c.k0, p0, gw.m2, gw.m3)
	apps := []wire.Signed{approveGroup(t, c.b, gw.ta1, gw.m1, c.k0), approveGroup(t, c.b, gw.ta2, gw.m1, c.k0)}
	if _, err := ValidGrant(c.st0, c.b.Version, apps, now); err != nil {
		t.Fatal(err)
	}
	g, err := ValidGrant(c.st2, c.b.Version, apps, now)
	if err != nil {
		t.Fatal(err)
	}
	c.g = g

	// Rekey 1: m2 makes the key, m1 re-wraps from its rekey-0 key.
	c.k1, p1 = newGroupKey(t, c.st1, testGroup, gw.m2)
	c.p1m1 = wrapFor(t, c.st1, c.k1, p1, gw.m2, gw.m1)
	c.p1m2 = wrapFor(t, c.st1, c.k1, p1, gw.m2, gw.m2)
	if c.sr1, err = NewRewraps(c.b.Version, c.g, c.p0m1, nil, c.k1, gw.m1); err != nil {
		t.Fatal(err)
	}
	c.r1 = verifyRewraps(t, c.st1, c.g, c.k1, c.sr1)

	// Rekey 2: m1 makes the key and re-wraps from its rekey-1 key.
	c.k2, p2 = newGroupKey(t, c.st2, testGroup, gw.m1)
	c.p2m1 = wrapFor(t, c.st2, c.k2, p2, gw.m1, gw.m1)
	if c.sr2, err = NewRewraps(c.b.Version, c.g, c.p1m1, c.r1, c.k2, gw.m1); err != nil {
		t.Fatal(err)
	}
	c.r2 = verifyRewraps(t, c.st2, c.g, c.k2, c.sr2)
	return c
}

func TestRewrapChain(t *testing.T) {
	c := newChain(t)
	ver := c.b.Version
	if len(c.sr1) != 2 || len(c.sr2) != 2 {
		t.Fatalf("%d and %d re-wraps, want one per approval", len(c.sr1), len(c.sr2))
	}
	for _, s := range c.sr2 {
		if s.Domain != DomainRewrap {
			t.Fatalf("domain %q", s.Domain)
		}
		if n := len(s.Marshal()); n != MaxSignedRewrap {
			t.Fatalf("signed re-wrap %d bytes, MaxSignedRewrap %d", n, MaxSignedRewrap)
		}
	}
	// Each rekey opens with its own re-wraps alone.
	openGroup(t, ver, c.g, c.p1m2, c.r1, "chained")
	openGroup(t, ver, c.g, c.p2m1, c.r2, "chained")

	// The removed m3's rekey-0 key opens none of the rekey-2 re-wraps.
	for _, r := range c.r2 {
		for _, info := range []string{
			rewrapInfo(&ver, c.g.ID, r.Approver, 2, c.k2.Hash()),
			rewrapInfo(&ver, c.g.ID, r.Approver, 0, c.k0.Hash()),
		} {
			if s, err := c.p0m3.Open(info, r.Sealed); err == nil {
				secmem.Wipe(s)
				t.Fatal("a rekey-0 key opened a rekey-2 re-wrap")
			}
		}
	}
	// m2, removed at rekey 2, cannot use its rekey-1 key on them.
	if _, err := GroupGrantKey(ver, c.g, c.p1m2, c.r2); !errors.Is(err, ErrOpen) {
		t.Fatalf("rekey-1 key with rekey-2 re-wraps: %v", err)
	}
	// (m3's rekey-0 key still opens the rekey-0 approvals themselves: the
	// residual risk of P3-16, which W gates. TestMaliciousClientGroup
	// covers a grant made after the removal.)
	// A mix of rekeys, a missing re-wrap, a duplicate, an extra.
	for name, rs := range map[string][]Rewrap{
		"mix 1+2":   {c.r1[0], c.r2[1]},
		"mix 2+1":   {c.r2[0], c.r1[1]},
		"missing":   {c.r2[0]},
		"duplicate": {c.r2[0], c.r2[0]},
		"extra":     {c.r2[0], c.r2[1], c.r2[1]},
		"none":      nil,
	} {
		if _, err := GroupGrantKey(ver, c.g, c.p2m1, rs); !errors.Is(err, ErrOpen) {
			t.Errorf("%s with the rekey-2 key: %v", name, err)
		}
		if _, err := GroupGrantKey(ver, c.g, c.p1m1, rs); !errors.Is(err, ErrOpen) {
			t.Errorf("%s with the rekey-1 key: %v", name, err)
		}
	}
	// NewRewraps refuses a step that is not forward, and missing re-wraps.
	if _, err := NewRewraps(ver, c.g, c.p1m1, c.r1, c.k1, c.gw.m1); err == nil {
		t.Error("re-wrap to the same rekey")
	}
	if _, err := NewRewraps(ver, c.g, c.p1m1, nil, c.k2, c.gw.m1); err == nil {
		t.Error("re-wrap from rekey 1 without the rekey-1 re-wraps")
	}
	if _, err := NewRewraps(ver, c.g, c.p1m1, c.r1[:1], c.k2, c.gw.m1); err == nil {
		t.Error("re-wrap from rekey 1 with one re-wrap missing")
	}
	other := c.g
	other.Group = devGroup
	if _, err := NewRewraps(ver, other, c.p0m1, nil, c.k1, c.gw.m1); err == nil {
		t.Error("re-wrap of a grant of another group")
	}
}

func TestRewrapVerify(t *testing.T) {
	c := newChain(t)
	ver := c.b.Version
	// A re-wrapper outside the group (m3, removed at rekey 1).
	out, err := NewRewraps(ver, c.g, c.p0m3, nil, c.k1, c.gw.m3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRewrap(c.st1, c.g, c.k1, out[0]); !errors.Is(err, ErrNotInGroup) {
		t.Errorf("re-wrapper outside the group: %v", err)
	}
	// Another grant id.
	other := c.g
	other.ID[0] ^= 1
	if _, err := VerifyRewrap(c.st1, other, c.k1, c.sr1[0]); !errors.Is(err, ErrNoGrant) {
		t.Errorf("re-wrap of another grant: %v", err)
	}
	r := c.r1[0]
	resign := func(id *identity.Identity, f func(r *Rewrap)) wire.Signed {
		x := r
		f(&x)
		return wire.Sign(id.Sign, DomainRewrap, x.Marshal())
	}
	bad := c.sr1[0]
	bad.Sig = append([]byte(nil), bad.Sig...)
	bad.Sig[0] ^= 1
	for name, tc := range map[string]struct {
		s    wire.Signed
		want error
	}{
		"non-approver":     {resign(c.gw.m1, func(r *Rewrap) { r.Approver = kid(c.gw.sa) }), ErrNoGrant},
		"wrong key hash":   {resign(c.gw.m1, func(r *Rewrap) { r.KeyHash[0] ^= 1 }), ErrNoGrant},
		"wrong rekey":      {resign(c.gw.m1, func(r *Rewrap) { r.Rekey = 2 }), ErrNoGrant},
		"another group":    {resign(c.gw.m1, func(r *Rewrap) { r.Group = devGroup }), ErrNoGrant},
		"another item":     {resign(c.gw.m1, func(r *Rewrap) { r.ItemID[0] ^= 1 }), ErrNoGrant},
		"another version":  {resign(c.gw.m1, func(r *Rewrap) { r.V = 2 }), ErrNoGrant},
		"another team":     {resign(c.gw.m1, func(r *Rewrap) { r.TeamID[0] ^= 1 }), ErrNoGrant},
		"signer not named": {resign(c.gw.m2, func(r *Rewrap) {}), ErrMalformed},
		"bad signature":    {bad, ErrMalformed},
		"wrong domain":     {wire.Sign(c.gw.m1.Sign, DomainApproval, r.Marshal()), ErrMalformed},
		"short body":       {wire.Sign(c.gw.m1.Sign, DomainRewrap, r.Marshal()[:40]), ErrMalformed},
	} {
		if _, err := VerifyRewrap(c.st1, c.g, c.k1, tc.s); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	// Another valid key at the same rekey: the re-wraps name k1's hash.
	k1b, _ := newGroupKey(t, c.st1, testGroup, c.gw.m1)
	if _, err := VerifyRewrap(c.st1, c.g, k1b, c.sr1[0]); !errors.Is(err, ErrNoGrant) {
		t.Errorf("re-wrap against another key of the rekey: %v", err)
	}
	// A rekey the group has not reached, and the approvals' own rekey.
	if _, err := VerifyRewrap(c.st0, c.g, c.k1, c.sr1[0]); !errors.Is(err, ErrNoGrant) {
		t.Errorf("re-wrap to a rekey above the group's: %v", err)
	}
	if _, err := VerifyRewrap(c.st0, c.g, c.k0, resign(c.gw.m1, func(r *Rewrap) { r.Rekey, r.KeyHash = 0, c.k0.Hash() })); !errors.Is(err, ErrNoGrant) {
		t.Errorf("re-wrap at the approvals' rekey: %v", err)
	}
	// A personal grant has no re-wraps; a deleted group has none either.
	personal := c.g
	personal.Group = [16]byte{}
	if _, err := VerifyRewrap(c.st1, personal, c.k1, c.sr1[0]); !errors.Is(err, ErrNoGrant) {
		t.Errorf("re-wrap of a personal grant: %v", err)
	}
	gone := changeGroup(c.st1, testGroup, func(g *teamlog.Group) { g.Deleted = true })
	if _, err := VerifyRewrap(gone, c.g, c.k1, c.sr1[0]); !errors.Is(err, ErrNoGrant) {
		t.Errorf("re-wrap of a deleted group: %v", err)
	}
}

func TestRewrapMarshalStrict(t *testing.T) {
	r := Rewrap{TeamID: testTeam, GrantID: [16]byte{1}, ItemID: testItem, V: 3, Approver: [32]byte{2}, Group: testGroup,
		Rekey: 4, KeyHash: [32]byte{5}, Rewrapper: [32]byte{6}, Sealed: bytes.Repeat([]byte{7}, shareSize)}
	b := r.Marshal()
	got, err := UnmarshalRewrap(b)
	if err != nil || !bytes.Equal(got.Marshal(), b) || got.Rekey != 4 || got.Group != testGroup || got.Rewrapper != r.Rewrapper {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if _, err := UnmarshalRewrap(append(bytes.Clone(b), 0)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("trailing: %v", err)
	}
	short := r
	short.Sealed = short.Sealed[:10]
	if _, err := UnmarshalRewrap(short.Marshal()); !errors.Is(err, ErrMalformed) {
		t.Fatalf("short sealed: %v", err)
	}
}

func TestCorruptRewrap(t *testing.T) {
	c := newChain(t)
	ver := c.b.Version
	// m2, a member at rekey 1, re-wraps a well-formed share with the real
	// x and a random y.
	r := c.r1[0]
	real, err := c.p1m2.Open(rewrapInfo(&ver, c.g.ID, r.Approver, 1, c.k1.Hash()), r.Sealed)
	if err != nil {
		t.Fatal(err)
	}
	bogus := make([]byte, len(real))
	bogus[0] = real[0]
	rand.Read(bogus[1:])
	secmem.Wipe(real)
	r.Rewrapper = kid(c.gw.m2)
	if r.Sealed, err = identity.SealTo(c.k1.Public, rewrapInfo(&ver, c.g.ID, r.Approver, 1, c.k1.Hash()), bogus); err != nil {
		t.Fatal(err)
	}
	bad, err := VerifyRewrap(c.st1, c.g, c.k1, wire.Sign(c.gw.m2.Sign, DomainRewrap, r.Marshal()))
	if err != nil {
		t.Fatal(err)
	}
	if bad.Rewrapper != kid(c.gw.m2) {
		t.Fatal("the re-wrapper is not attributed")
	}
	if _, err := GroupGrantKey(ver, c.g, c.p1m1, []Rewrap{bad, c.r1[1]}); !errors.Is(err, ErrSharesCorrupt) {
		t.Fatalf("corrupt re-wrap: %v", err)
	}
}

func TestCheckGroupApprovable(t *testing.T) {
	gw := newGroupWorld(t)
	// The admins of ops are ta1, ta2 and sa.
	in := func(st *teamlog.State, ids ...*identity.Identity) *teamlog.State {
		for _, id := range ids {
			st = joinOps(st, id)
			st = changeGroup(st, testGroup, func(g *teamlog.Group) { g.Members[kid(id)] = true })
		}
		return st
	}
	two := in(gw.st, gw.ta1, gw.sa)
	if err := CheckGroupApprovable(two, testScope, TierStandard, testGroup, 2); !errors.Is(err, ErrGroupNoApprovers) {
		t.Fatalf("2 of 3 admins in the group, need 2: %v", err)
	}
	one := in(gw.st, gw.ta1)
	if err := CheckGroupApprovable(one, testScope, TierStandard, testGroup, 2); err != nil {
		t.Fatalf("1 of 3 admins in the group, need 2: %v", err)
	}
	k2 := withPolicy(one, TierStandard, teamlog.Policy{K: 2})
	if err := CheckGroupApprovable(k2, testScope, TierStandard, testGroup, 3); !errors.Is(err, ErrGroupNoApprovers) {
		t.Fatalf("policy k 2, epoch K 3, 1 in the group: %v", err)
	}
	// The policy k counts even when the caller passes less.
	if err := CheckGroupApprovable(withPolicy(two, TierStandard, teamlog.Policy{K: 2}), testScope, TierStandard, testGroup, 1); !errors.Is(err, ErrGroupNoApprovers) {
		t.Fatalf("need below the policy k: %v", err)
	}
	if err := CheckGroupApprovable(gw.st, testScope, TierStandard, devGroup, 1); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("group of another scope: %v", err)
	}
	gone := changeGroup(gw.st, testGroup, func(g *teamlog.Group) { g.Deleted = true })
	if err := CheckGroupApprovable(gone, testScope, TierStandard, testGroup, 1); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("deleted group: %v", err)
	}
	if err := CheckGroupApprovable(gw.st, testScope, TierTop, testGroup, 1); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("top: %v", err)
	}
	if err := CheckGroupApprovable(withPolicy(gw.st, TierStandard, teamlog.Policy{K: 3}), testScope, TierStandard, testGroup, 1); !errors.Is(err, ErrStuck) {
		t.Fatalf("stuck tier: %v", err)
	}
}

func TestGroupGrantRequesterLeftScope(t *testing.T) {
	gw := newGroupWorld(t)
	b := gw.version(t, 1, TierStandard, []byte("still here"))
	gk, p := newGroupKey(t, gw.st, testGroup, gw.m2)
	p2 := wrapFor(t, gw.st, gk, p, gw.m2, gw.m2)
	gs := approveGroup(t, b, gw.ta1, gw.m1, gk)
	nb, na := window(time.Hour)
	ps := approve(t, b, gw.ta1, gw.m1.Public(), Approval{NotBefore: nb, NotAfter: na, Rights: RightsUse})
	if _, err := ValidGrant(gw.st, b.Version, []wire.Signed{gs}, now); err != nil {
		t.Fatal(err)
	}
	// m1 leaves ops, and with it the group (which re-keys, P3-5).
	left := changeGroup(gw.st, testGroup, func(g *teamlog.Group) { delete(g.Members, kid(gw.m1)); g.Rekey = 1 })
	m := left.Members[kid(gw.m1)]
	m.Scopes = nil
	left.Members[kid(gw.m1)] = m
	g, err := ValidGrant(left, b.Version, []wire.Signed{gs}, now)
	if err != nil {
		t.Fatalf("group grant after the requester left: %v", err)
	}
	openGroup(t, b.Version, g, p2, nil, "still here")
	if _, err := ValidGrant(left, b.Version, []wire.Signed{ps}, now); !errors.Is(err, ErrNotMember) {
		t.Fatalf("personal grant after the requester left: %v", err)
	}
}

// TestGrantKeyUsesCombine: GrantKey and GroupGrantKey both combine through
// combine, which reports two shares of one x as ErrSharesCorrupt.
func TestGrantKeyUsesCombine(t *testing.T) {
	gw := newGroupWorld(t)
	b := gw.versionK(t, 1, TierStandard, []byte("dup"), 2)
	nb, na := window(time.Hour)
	// ta2 signs ta1's share as its own (the share seal binds no approver).
	ps := approve(t, b, gw.ta1, gw.m1.Public(), Approval{NotBefore: nb, NotAfter: na, Rights: RightsUse})
	pdup := resignApp(t, gw.ta2, ps, func(a *Approval) { a.Approver = kid(gw.ta2) })
	g, err := ValidGrant(gw.st, b.Version, []wire.Signed{ps, pdup}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GrantKey(b.Version, g, gw.m1); !errors.Is(err, ErrSharesCorrupt) {
		t.Fatalf("GrantKey of a duplicate x: %v", err)
	}
	gk, p := newGroupKey(t, gw.st, testGroup, gw.m1)
	gs := approveGroup(t, b, gw.ta1, gw.m1, gk)
	gdup := resignApp(t, gw.ta2, gs, func(a *Approval) { a.Approver = kid(gw.ta2) })
	gg, err := ValidGrant(gw.st, b.Version, []wire.Signed{gs, gdup}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GroupGrantKey(b.Version, gg, p, nil); !errors.Is(err, ErrSharesCorrupt) {
		t.Fatalf("GroupGrantKey of a duplicate x: %v", err)
	}
	if _, err := combine(nil); err == nil {
		t.Fatal("combine of no shares")
	}
}

// TestGroupNeedPolicyAboveEpoch: with the policy k (2) above the epoch's K
// (1), CheckGroupApprovable and ValidPending agree on Need = max of both:
// two admins outside the group are needed, one approval is pending, two
// open.
func TestGroupNeedPolicyAboveEpoch(t *testing.T) {
	gw := newGroupWorld(t)
	b := gw.versionK(t, 1, TierStandard, []byte("k above K"), 1)
	st := withPolicy(gw.st, TierStandard, teamlog.Policy{K: 2})
	need := max(int(st.Policy(testScope, uint8(TierStandard)).K), int(b.Def.K))
	if need != 2 {
		t.Fatalf("need %d", need)
	}
	if err := CheckGroupApprovable(st, testScope, TierStandard, testGroup, need); err != nil {
		t.Fatalf("3 admins outside the group, need 2: %v", err)
	}
	// With two of the three admins in the group, it is refused for the
	// epoch's K alone too, since the policy k counts.
	two := changeGroup(joinOps(joinOps(st, gw.ta1), gw.ta2), testGroup, func(g *teamlog.Group) {
		g.Members[kid(gw.ta1)], g.Members[kid(gw.ta2)] = true, true
	})
	if err := CheckGroupApprovable(two, testScope, TierStandard, testGroup, int(b.Def.K)); !errors.Is(err, ErrGroupNoApprovers) {
		t.Fatalf("1 admin outside the group, policy k 2: %v", err)
	}
	gk, p := newGroupKey(t, st, testGroup, gw.m1)
	one := []wire.Signed{approveGroup(t, b, gw.ta1, gw.m1, gk)}
	g, err := ValidPending(st, b.Version, one, now)
	if err != nil {
		t.Fatal(err)
	}
	if g.Need != need {
		t.Fatalf("ValidPending Need %d, CheckGroupApprovable need %d", g.Need, need)
	}
	if _, err := ValidGrant(st, b.Version, one, now); !errors.Is(err, ErrPending) {
		t.Fatalf("one of two approvals: %v", err)
	}
	g, err = ValidGrant(st, b.Version, append(one, approveGroup(t, b, gw.ta2, gw.m1, gk)), now)
	if err != nil {
		t.Fatal(err)
	}
	openGroup(t, b.Version, g, p, nil, "k above K")
}

// TestVerifyOldRewrap (T8-3): a re-wrap to a key below the group's
// current rekey passes without its re-wrapper in the group, with every
// binding still checked (and its signature while the re-wrapper is in the
// team); at the current rekey it is refused, and SealRewrap seals a share
// as NewRewraps does.
func TestVerifyOldRewrap(t *testing.T) {
	c := newChain(t)
	ver := c.b.Version
	st3 := changeGroup(c.st2, testGroup, func(g *teamlog.Group) { delete(g.Members, kid(c.gw.m1)); g.Rekey = 3 })
	if _, err := VerifyRewrap(st3, c.g, c.k1, c.sr1[0]); !errors.Is(err, ErrNotInGroup) {
		t.Fatalf("VerifyRewrap by a re-wrapper who left: %v", err)
	}
	r, err := VerifyOldRewrap(st3, c.g, c.k1, c.sr1[0])
	if err != nil || r.Rewrapper != kid(c.gw.m1) {
		t.Fatalf("VerifyOldRewrap: %+v %v", r, err)
	}
	// m3, outside the group, re-wraps at rekey 1: refused while rekey 1 is
	// current, accepted by VerifyOldRewrap once the group is past it.
	out, err := NewRewraps(ver, c.g, c.p0m3, nil, c.k1, c.gw.m3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyOldRewrap(c.st1, c.g, c.k1, out[0]); !errors.Is(err, ErrNotInGroup) {
		t.Errorf("an outsider's re-wrap at the current rekey: %v", err)
	}
	if _, err := VerifyOldRewrap(c.st2, c.g, c.k1, out[0]); err != nil {
		t.Errorf("an outsider's re-wrap at an older rekey: %v", err)
	}
	x := c.r1[0]
	x.KeyHash[0] ^= 1
	if _, err := VerifyOldRewrap(st3, c.g, c.k1, wire.Sign(c.gw.m1.Sign, DomainRewrap, x.Marshal())); !errors.Is(err, ErrNoGrant) {
		t.Errorf("a wrong key hash: %v", err)
	}
	bad := c.sr1[0]
	bad.Sig = append([]byte(nil), bad.Sig...)
	bad.Sig[0] ^= 1
	if _, err := VerifyOldRewrap(st3, c.g, c.k1, bad); !errors.Is(err, ErrMalformed) {
		t.Errorf("a bad signature by a member still in the team: %v", err)
	}
	// A garbage share sealed with every binding right verifies, combines,
	// and fails only on the version's commitment: ErrSharesCorrupt.
	var forged []Rewrap
	for _, app := range c.g.Approvals {
		share := append([]byte{1 + byte(len(forged))}, bytes.Repeat([]byte{0x5a + byte(len(forged))}, 32)...)
		s, err := SealRewrap(ver, c.g, app.Approver, c.k1, share, c.gw.m1)
		if err != nil {
			t.Fatal(err)
		}
		fr, err := VerifyOldRewrap(st3, c.g, c.k1, s)
		if err != nil {
			t.Fatal(err)
		}
		forged = append(forged, fr)
	}
	if _, err := GroupGrantKey(ver, c.g, c.p1m2, forged); !errors.Is(err, ErrSharesCorrupt) {
		t.Fatalf("forged shares: %v", err)
	}
}

// TestNewRewrapsRefusesGarbage (P6-15, the T8-3a case): m3, who left the
// group at rekey 1, re-wraps junk at that older count (one re-wrap of
// garbage, the other honest). It verifies (VerifyOldRewrap: nothing
// vouches for a share) but NewRewraps, moving the grant on to rekey 2,
// combines the shares, finds they do not match the version's commitment
// and refuses: *RewrapCorruptError naming the approvers, the version's
// author, then the re-wrappers m3 and m1 (approvers first: they fit
// proto.MaxBadSigners whatever the re-wrappers), no
// re-wrap sealed, a_v wiped. GroupGrantKey refuses them the same way.
func TestNewRewrapsRefusesGarbage(t *testing.T) {
	c := newChain(t)
	ver := c.b.Version
	r := c.r1[0]
	real, err := c.p1m1.Open(rewrapInfo(&ver, c.g.ID, r.Approver, 1, c.k1.Hash()), r.Sealed)
	if err != nil {
		t.Fatal(err)
	}
	junk := make([]byte, len(real))
	junk[0] = real[0]
	rand.Read(junk[1:])
	secmem.Wipe(real)
	s, err := SealRewrap(ver, c.g, r.Approver, c.k1, junk, c.gw.m3)
	if err != nil {
		t.Fatal(err)
	}
	bad, err := VerifyOldRewrap(c.st2, c.g, c.k1, s)
	if err != nil {
		t.Fatal(err)
	}
	wiped := wipes(t)
	out, err := NewRewraps(ver, c.g, c.p1m1, []Rewrap{bad, c.r1[1]}, c.k2, c.gw.m1)
	var rc *RewrapCorruptError
	if !errors.As(err, &rc) || !errors.Is(err, ErrSharesCorrupt) || out != nil {
		t.Fatalf("junk re-wrapped onward: %d re-wraps, %v", len(out), err)
	}
	want := []([32]byte){c.g.Approvals[0].Approver, c.g.Approvals[1].Approver}
	if !slices.Contains(want, ver.Author) {
		want = append(want, ver.Author)
	}
	for _, id := range []([32]byte){kid(c.gw.m3), kid(c.gw.m1)} {
		if !slices.Contains(want, id) {
			want = append(want, id)
		}
	}
	if !slices.Equal(rc.Signers, want) {
		t.Fatalf("signers %x, want the approvers, the author, m3 and m1", rc.Signers)
	}
	if len(*wiped) != 1 || !allZero((*wiped)[0]) {
		t.Fatalf("a_v wiped %d times", len(*wiped))
	}
	if a, err := GroupGrantKey(ver, c.g, c.p1m1, []Rewrap{bad, c.r1[1]}); !errors.Is(err, ErrSharesCorrupt) || a != nil {
		t.Fatalf("GroupGrantKey with junk: %v", err)
	}
	// The honest re-wraps still move on, and a_v is wiped then too.
	*wiped = nil
	if out, err := NewRewraps(ver, c.g, c.p1m1, c.r1, c.k2, c.gw.m1); err != nil || len(out) != 2 {
		t.Fatalf("honest re-wraps: %d, %v", len(out), err)
	}
	if len(*wiped) != 1 || !allZero((*wiped)[0]) {
		t.Fatalf("a_v wiped %d times on success", len(*wiped))
	}
}
