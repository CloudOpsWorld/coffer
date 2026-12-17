package items

import (
	"bytes"
	"errors"
	"math"
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

var now = time.Unix(1_800_000_000, 0)

func window(d time.Duration) (int64, int64) {
	nb := now.Unix() - 60
	return nb, nb + int64(d/time.Second)
}

// rc is filler of a reason ciphertext's shape (ValidGrant checks only that
// one is present; reason_test.go covers sealing and opening).
func rc(s string) []byte { return bytes.Repeat([]byte{0xc1}, commitSize+nonceSize+len(s)+tagSize) }

func approve(t testing.TB, b Built, approver *identity.Identity, grantee identity.Public, app Approval) wire.Signed {
	t.Helper()
	s, err := Approve(b.Version, b.Def, recOf(b, approver), approver, grantee, app)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// forge signs an approval as signer without holding a share (a modified
// client): the share field is filler of the right size. A zero GrantID is
// derived from the RequestID as an honest client would; a zero K is 1.
func forge(signer *identity.Identity, ver Version, grantee *identity.Identity, app Approval) wire.Signed {
	app.ItemID, app.V = ver.ItemID, ver.V
	if app.TeamID == ([16]byte{}) {
		app.TeamID = ver.TeamID
	}
	if app.Tier == 0 {
		app.Tier = ver.Tier
	}
	if app.Scope == "" {
		app.Scope = ver.Scope
	}
	if app.K == 0 {
		app.K = 1
	}
	app.Grantee, app.Approver = kid(grantee), kid(signer)
	if app.GrantID == ([16]byte{}) {
		app.GrantID = GrantIDFor(app.TeamID, app.RequestID, app.ItemID, app.Grantee, app.V)
	}
	app.ShareToGrantee = bytes.Repeat([]byte{0x5a}, shareSize)
	return wire.Sign(signer.Sign, DomainApproval, app.Marshal())
}

// versionK is version v of the world's item with threshold k over the
// three admins of "ops".
func (w *world) versionK(t testing.TB, v uint64, tier Tier, content []byte, k uint8) Built {
	t.Helper()
	b, err := NewVersion(testTeam, testItem, testScope, v, tier, content, k, w.admins(), w.sa)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// withPolicy is a copy of st with p as the policy of ("ops", tier).
func withPolicy(st *teamlog.State, tier Tier, p teamlog.Policy) *teamlog.State {
	n := st.Clone()
	n.Policies[teamlog.PolicyKey{Scope: testScope, Tier: uint8(tier)}] = p
	return n
}

func decodeApp(t testing.TB, s wire.Signed) Approval {
	t.Helper()
	a, err := UnmarshalApproval(s.Body)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// openWith checks that g opens ver for id with W.
func openWith(t testing.TB, ver Version, g Grant, id *identity.Identity, want string) {
	t.Helper()
	a, err := GrantKey(ver, g, id)
	if err != nil {
		t.Fatalf("grant key: %v", err)
	}
	got, err := OpenVersion(ver, a, ver.W)
	if err != nil || string(got) != want {
		t.Fatalf("open: %q %v", got, err)
	}
}

func TestGrantIDFor(t *testing.T) {
	rid, req := [16]byte{7}, [32]byte{8}
	id := GrantIDFor(testTeam, rid, testItem, req, 3)
	if id == ([16]byte{}) || id != GrantIDFor(testTeam, rid, testItem, req, 3) {
		t.Fatal("not deterministic")
	}
	for name, other := range map[string][16]byte{
		"team":      GrantIDFor([16]byte{9}, rid, testItem, req, 3),
		"request":   GrantIDFor(testTeam, [16]byte{9}, testItem, req, 3),
		"item":      GrantIDFor(testTeam, rid, [16]byte{9}, req, 3),
		"requester": GrantIDFor(testTeam, rid, testItem, [32]byte{9}, 3),
		"version":   GrantIDFor(testTeam, rid, testItem, req, 4),
	} {
		if other == id {
			t.Errorf("%s does not change the id", name)
		}
	}
}

func TestValidGrantRules(t *testing.T) {
	w := newWorld(t)
	stdB := w.version(t, 3, TierStandard, []byte("std secret"))
	senB := w.version(t, 3, TierSensitive, []byte("sensitive secret"))
	std, sen := stdB.Version, senB.Version

	nb, na := window(4 * time.Hour)
	base := Approval{RequestID: [16]byte{9}, NotBefore: nb, NotAfter: na, Uses: 5, Rights: RightsUse, ReasonC: rc("incident 42")}
	forever := base
	forever.NotAfter = math.MaxInt64
	forever.ReasonC = nil

	// Valid: standard, until revoked, no reason; the grantee opens with W.
	s := approve(t, stdB, w.sa, w.m1.Public(), forever)
	g, err := ValidGrant(w.st, std, []wire.Signed{s}, now)
	if err != nil {
		t.Fatalf("valid standard: %v", err)
	}
	wantID := GrantIDFor(testTeam, base.RequestID, testItem, kid(w.m1), 3)
	if g.ID != wantID || g.RequestID != base.RequestID || g.Grantee != kid(w.m1) || g.V != 3 || g.ItemID != testItem ||
		g.Need != 1 || g.K != 1 || g.Epoch != 0 || g.DefHash != stdB.Def.Hash() || g.NotAfter != math.MaxInt64 ||
		len(g.Approvals) != 1 || g.Approvals[0].Approver != kid(w.sa) {
		t.Fatalf("grant %+v", g)
	}
	share, err := GranteeShare(std, g.Approvals[0], w.m1)
	if err != nil || len(share) != 33 || share[0] != recOf(stdB, w.sa).X {
		t.Fatalf("grantee share: %d bytes, %v", len(share), err)
	}
	openWith(t, std, g, w.m1, "std secret")
	// Valid: sensitive, with a reason, within 7 days.
	if _, err := ValidGrant(w.st, sen, []wire.Signed{approve(t, senB, w.ta1, w.m1.Public(), base)}, now); err != nil {
		t.Fatalf("valid sensitive: %v", err)
	}
	// Valid: a team admin as grantee, approved by a different admin.
	if _, err := ValidGrant(w.st, std, []wire.Signed{approve(t, stdB, w.ta2, w.ta1.Public(), base)}, now); err != nil {
		t.Fatalf("admin grantee: %v", err)
	}

	expired := base
	expired.NotAfter = now.Unix()
	notYet := base
	notYet.NotBefore = now.Unix() + 1
	noUses := base
	noUses.Uses = 0
	badRights := base
	badRights.Rights = 3
	inverted := base
	inverted.NotBefore, inverted.NotAfter = na, nb
	noReason := base
	noReason.ReasonC = nil
	badReason := base
	badReason.ReasonC = make([]byte, commitSize+nonceSize+tagSize) // no room for a reason
	long := base
	long.NotAfter = long.NotBefore + int64(7*24*3600) + 1
	exact7d := base
	exact7d.NotAfter = exact7d.NotBefore + int64(7*24*3600)
	wrap := base
	wrap.NotBefore, wrap.NotAfter = math.MinInt64+1, math.MaxInt64

	good := approve(t, stdB, w.sa, w.m1.Public(), base)
	otherItem := std
	otherItem.ItemID[0] ^= 0xff
	otherV := std
	otherV.V = 4
	wrongDomain := wire.Sign(w.sa.Sign, DomainRequest, good.Body)
	forged := good
	forged.Signer = kid(w.ta1) // claims another signer
	topVer := std
	topVer.Tier = TierTop
	kZero := base // K 0, with the right grant id
	kZero.GrantID = GrantIDFor(testTeam, base.RequestID, testItem, kid(w.m1), 3)
	kBig := kZero
	kBig.K = MaxShares + 1
	tooMany := make([]wire.Signed, MaxShares+1)
	for i := range tooMany {
		tooMany[i] = good
	}

	// k = 2 and k = 3 versions of the same item.
	k2B := w.versionK(t, 3, TierStandard, []byte("k2 secret"), 2)
	k3B := w.versionK(t, 3, TierStandard, []byte("k3 secret"), 3)
	k2, k3 := k2B.Version, k3B.Version
	k2a, k2b := approve(t, k2B, w.ta1, w.m1.Public(), base), approve(t, k2B, w.sa, w.m1.Public(), base)
	k2Late := base
	k2Late.NotAfter += 60
	k2Uses := base
	k2Uses.Uses++
	k2Rights := base
	k2Rights.Rights = RightsEdit
	k2NB := base
	k2NB.NotBefore--
	k2Req := base
	k2Req.RequestID = [16]byte{10}
	k2Reason := base
	k2Reason.ReasonC = rc("another reason")

	stdReason := withPolicy(w.st, TierStandard, teamlog.Policy{K: 1, ReasonRequired: true})
	stdHour := withPolicy(w.st, TierStandard, teamlog.Policy{K: 1, Ceiling: 3600})
	senZero := withPolicy(w.st, TierSensitive, teamlog.Policy{K: 1, Ceiling: 0, ReasonRequired: true})
	senLong := withPolicy(w.st, TierSensitive, teamlog.Policy{K: 1, Ceiling: 30 * 24 * 3600, ReasonRequired: true})

	cases := []struct {
		name string
		st   *teamlog.State
		ver  Version
		apps []wire.Signed
		want error
	}{
		{"no approvals", w.st, std, nil, ErrNoGrant},
		{"over MaxShares approvals", w.st, std, tooMany, ErrNoGrant},
		{"wrong domain", w.st, std, []wire.Signed{wrongDomain}, ErrNoGrant},
		{"signer mismatch", w.st, std, []wire.Signed{forged}, ErrNoGrant},
		{"other item", w.st, otherItem, []wire.Signed{good}, ErrNoGrant},
		{"other version", w.st, otherV, []wire.Signed{good}, ErrNoGrant},
		{"bad rights", w.st, std, []wire.Signed{approve(t, stdB, w.sa, w.m1.Public(), badRights)}, ErrNoGrant},
		{"K 0", w.st, std, []wire.Signed{forgeRaw(w.sa, std, w.m1, kZero)}, ErrNoGrant},
		{"K over MaxShares", w.st, std, []wire.Signed{forgeRaw(w.sa, std, w.m1, kBig)}, ErrNoGrant},
		{"grant id not derived", w.st, std, []wire.Signed{forge(w.sa, std, w.m1, func() Approval { a := base; a.GrantID = [16]byte{9}; return a }())}, ErrNoGrant},
		{"expired", w.st, std, []wire.Signed{approve(t, stdB, w.sa, w.m1.Public(), expired)}, ErrExpired},
		{"not yet valid", w.st, std, []wire.Signed{approve(t, stdB, w.sa, w.m1.Public(), notYet)}, ErrExpired},
		{"inverted window", w.st, std, []wire.Signed{approve(t, stdB, w.sa, w.m1.Public(), inverted)}, ErrExpired},
		{"zero uses is unlimited (R33)", w.st, std, []wire.Signed{approve(t, stdB, w.sa, w.m1.Public(), noUses)}, nil},
		{"self approval", w.st, std, []wire.Signed{approve(t, stdB, w.ta1, w.ta1.Public(), base)}, ErrSelfApproval},
		{"member approver", w.st, std, []wire.Signed{forge(w.m2, std, w.m1, base)}, ErrNotAdmin},
		{"other-scope approver", w.st, std, []wire.Signed{forge(w.eng, std, w.m1, base)}, ErrNotAdmin},
		{"grantee outside scope", w.st, std, []wire.Signed{approve(t, stdB, w.sa, w.eng.Public(), base)}, ErrNotMember},
		{"sensitive over 7d", w.st, sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), long)}, ErrCeiling},
		{"sensitive until revoked", w.st, sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), func() Approval { a := forever; a.ReasonC = rc("r"); return a }())}, ErrCeiling},
		{"sensitive ceiling 0 is not unlimited", senZero, sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), long)}, ErrCeiling},
		{"sensitive ceiling over 7d clamped", senLong, sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), long)}, ErrCeiling},
		{"standard policy ceiling", stdHour, std, []wire.Signed{approve(t, stdB, w.sa, w.m1.Public(), base)}, ErrCeiling},
		{"overflowing window", w.st, sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), wrap)}, ErrCeiling},
		{"sensitive no reason", w.st, sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), noReason)}, ErrReasonRequired},
		{"standard policy reason required", stdReason, std, []wire.Signed{approve(t, stdB, w.sa, w.m1.Public(), noReason)}, ErrReasonRequired},
		{"standard policy reason given", stdReason, std, []wire.Signed{good}, nil},
		{"malformed reason ciphertext", w.st, sen, []wire.Signed{forge(w.sa, sen, w.m1, badReason)}, ErrNoGrant},
		{"approval names another team", w.st, std, []wire.Signed{forge(w.sa, std, w.m1, func() Approval { a := base; a.TeamID = [16]byte{0xff}; return a }())}, ErrNoGrant},
		{"approval names another tier", w.st, sen, []wire.Signed{forge(w.sa, sen, w.m1, func() Approval { a := base; a.Tier = TierStandard; return a }())}, ErrNoGrant},
		{"approval names another scope", w.st, std, []wire.Signed{forge(w.sa, std, w.m1, func() Approval { a := base; a.Scope = "eng"; return a }())}, ErrNoGrant},
		{"top tier", w.st, topVer, []wire.Signed{good}, ErrNotImplemented},
		// Threshold rules.
		{"k 2 complete", w.st, k2, []wire.Signed{k2a, k2b}, nil},
		{"k 2 one approval", w.st, k2, []wire.Signed{k2a}, ErrPending},
		{"k 2 later NotAfter and other reason agree", w.st, k2, []wire.Signed{k2a, approve(t, k2B, w.sa, w.m1.Public(), k2Late), approve(t, k2B, w.ta2, w.m1.Public(), k2Reason)}, nil},
		{"k 2 duplicate approver", w.st, k2, []wire.Signed{k2a, k2a}, ErrDuplicateApprover},
		{"k 2 duplicate approver, other bytes", w.st, k2, []wire.Signed{k2a, approve(t, k2B, w.ta1, w.m1.Public(), k2Late)}, ErrDuplicateApprover},
		{"k 2 uses differ", w.st, k2, []wire.Signed{k2a, approve(t, k2B, w.sa, w.m1.Public(), k2Uses)}, ErrMismatch},
		{"k 2 rights differ", w.st, k2, []wire.Signed{k2a, approve(t, k2B, w.sa, w.m1.Public(), k2Rights)}, ErrMismatch},
		{"k 2 NotBefore differs", w.st, k2, []wire.Signed{k2a, approve(t, k2B, w.sa, w.m1.Public(), k2NB)}, ErrMismatch},
		{"k 2 other request", w.st, k2, []wire.Signed{k2a, approve(t, k2B, w.sa, w.m1.Public(), k2Req)}, ErrMismatch},
		{"k 2 other grantee", w.st, k2, []wire.Signed{k2a, approve(t, k2B, w.sa, w.m2.Public(), base)}, ErrMismatch},
		{"k 3 complete", w.st, k3, []wire.Signed{approve(t, k3B, w.ta1, w.m1.Public(), base), approve(t, k3B, w.ta2, w.m1.Public(), base), approve(t, k3B, w.sa, w.m1.Public(), base)}, nil},
		{"k 3 two approvals", w.st, k3, []wire.Signed{approve(t, k3B, w.ta1, w.m1.Public(), base), approve(t, k3B, w.ta2, w.m1.Public(), base)}, ErrPending},
	}
	for _, c := range cases {
		if _, err := ValidGrant(c.st, c.ver, c.apps, now); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	// The valid threshold grants open, and their windows end at the
	// earliest NotAfter.
	g, err = ValidGrant(w.st, k2, []wire.Signed{approve(t, k2B, w.sa, w.m1.Public(), k2Late), k2a}, now)
	if err != nil || g.Need != 2 || g.K != 2 || g.NotAfter != base.NotAfter || len(g.Approvals) != 2 {
		t.Fatalf("k 2 grant %+v: %v", g, err)
	}
	openWith(t, k2, g, w.m1, "k2 secret")
	g, err = ValidGrant(w.st, k3, []wire.Signed{approve(t, k3B, w.ta1, w.m1.Public(), base), approve(t, k3B, w.ta2, w.m1.Public(), base), approve(t, k3B, w.sa, w.m1.Public(), base)}, now)
	if err != nil || g.Need != 3 {
		t.Fatalf("k 3 grant %+v: %v", g, err)
	}
	openWith(t, k3, g, w.m1, "k3 secret")

	// Exactly 7 days is within the sensitive ceiling.
	if _, err := ValidGrant(w.st, sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), exact7d)}, now); err != nil {
		t.Errorf("7d sensitive: %v", err)
	}
	// An approver removed from the state since approving is refused: the
	// check uses the state passed in.
	st := w.st.Clone()
	delete(st.Scopes[testScope], kid(w.sa))
	if _, err := ValidGrant(st, std, []wire.Signed{good}, now); !errors.Is(err, ErrNotAdmin) {
		t.Errorf("removed approver: %v", err)
	}
	// An approver unknown to the state.
	st = w.st.Clone()
	delete(st.Members, kid(w.sa))
	delete(st.Scopes[testScope], kid(w.sa))
	if _, err := ValidGrant(st, std, []wire.Signed{good}, now); !errors.Is(err, ErrNotAdmin) {
		t.Errorf("unknown approver: %v", err)
	}
	// A team admin's approval for a scope deleted since, or for a version
	// of another team, is refused (team admins are admins of every scope
	// that exists, not of any name).
	ta := approve(t, stdB, w.ta1, w.m1.Public(), base)
	st = w.st.Clone()
	delete(st.Scopes, testScope)
	if _, err := ValidGrant(st, std, []wire.Signed{ta}, now); !errors.Is(err, ErrNoGrant) {
		t.Errorf("deleted scope: %v", err)
	}
	st = w.st.Clone()
	st.TeamID[0] ^= 1
	if _, err := ValidGrant(st, std, []wire.Signed{ta}, now); !errors.Is(err, ErrNoGrant) {
		t.Errorf("other team: %v", err)
	}
	if _, err := ValidGrant(nil, std, []wire.Signed{ta}, now); !errors.Is(err, ErrNoGrant) {
		t.Errorf("nil state: %v", err)
	}
}

// TestValidGrantWindows (Review Focus 3): approvers with different
// windows. The grant runs to the earliest NotAfter, and each approval's
// own span must be within the ceiling.
func TestValidGrantWindows(t *testing.T) {
	w := newWorld(t)
	b := w.versionK(t, 1, TierStandard, []byte("w"), 2)
	nb := now.Unix() - 60
	short := Approval{RequestID: [16]byte{1}, NotBefore: nb, NotAfter: now.Unix() + 3600, Uses: 0, Rights: RightsUse}
	long := short
	long.NotAfter = now.Unix() + 7200
	apps := []wire.Signed{approve(t, b, w.ta1, w.m1.Public(), long), approve(t, b, w.ta2, w.m1.Public(), short)}

	g, err := ValidGrant(w.st, b.Version, apps, now)
	if err != nil {
		t.Fatal(err)
	}
	if g.NotAfter != now.Unix()+3600 || g.NotBefore != nb {
		t.Fatalf("window [%d, %d), want [%d, %d)", g.NotBefore, g.NotAfter, nb, now.Unix()+3600)
	}
	// At now+90m the first approver's window has passed: the grant has
	// ended, though the second's has not; a pending one cannot complete.
	late := now.Add(90 * time.Minute)
	if _, err := ValidGrant(w.st, b.Version, apps, late); !errors.Is(err, ErrExpired) {
		t.Fatalf("at +90m: %v", err)
	}
	if _, err := ValidPending(w.st, b.Version, apps[1:], late); !errors.Is(err, ErrExpired) {
		t.Fatalf("pending at +90m: %v", err)
	}
	if _, err := ValidPending(w.st, b.Version, apps[:1], late); err != nil {
		t.Fatalf("the longer approval alone is still pending: %v", err)
	}
	// A ceiling of 90 minutes: the short approval's span (61 min) is
	// within it, the long one's (121 min) is not, so the grant is refused
	// whichever comes first, although the effective window would fit.
	st := withPolicy(w.st, TierStandard, teamlog.Policy{K: 1, Ceiling: 90 * 60})
	for _, order := range [][]wire.Signed{apps, {apps[1], apps[0]}} {
		if _, err := ValidGrant(st, b.Version, order, now); !errors.Is(err, ErrCeiling) {
			t.Fatalf("one span over the ceiling: %v", err)
		}
		if _, err := ValidPending(st, b.Version, order, now); !errors.Is(err, ErrCeiling) {
			t.Fatalf("pending, one span over the ceiling: %v", err)
		}
	}
	if _, err := ValidPending(st, b.Version, apps[1:], now); err != nil {
		t.Fatalf("the short approval alone: %v", err)
	}
}

// TestGrantIDBinding: the grant id is GrantIDFor(team, RequestID, item,
// grantee, V); any other id is refused.
func TestGrantIDBinding(t *testing.T) {
	w := newWorld(t)
	b := w.version(t, 2, TierStandard, []byte("x"))
	ver := b.Version
	nb, na := window(time.Hour)
	app := Approval{RequestID: [16]byte{5}, NotBefore: nb, NotAfter: na, Uses: 1, Rights: RightsUse}

	// Approve derives the id, whatever the caller put there.
	set := app
	set.GrantID = [16]byte{0xee}
	got := decodeApp(t, approve(t, b, w.sa, w.m1.Public(), set))
	if got.GrantID != GrantIDFor(testTeam, app.RequestID, testItem, kid(w.m1), 2) {
		t.Fatalf("Approve set grant id %x", got.GrantID)
	}
	if _, err := ValidGrant(w.st, ver, []wire.Signed{approve(t, b, w.sa, w.m1.Public(), set)}, now); err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string][16]byte{
		"random":            {0xee},
		"other request":     GrantIDFor(testTeam, [16]byte{6}, testItem, kid(w.m1), 2),
		"other requester":   GrantIDFor(testTeam, app.RequestID, testItem, kid(w.m2), 2),
		"other version":     GrantIDFor(testTeam, app.RequestID, testItem, kid(w.m1), 1),
		"other item":        GrantIDFor(testTeam, app.RequestID, [16]byte{0xb0}, kid(w.m1), 2),
		"other team":        GrantIDFor([16]byte{0xcc}, app.RequestID, testItem, kid(w.m1), 2),
		"zero (no binding)": {},
	} {
		a := app
		a.GrantID, a.K = id, 1
		s := forgeRaw(w.sa, ver, w.m1, a)
		if _, err := ValidGrant(w.st, ver, []wire.Signed{s}, now); !errors.Is(err, ErrNoGrant) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := ValidPending(w.st, ver, []wire.Signed{s}, now); !errors.Is(err, ErrNoGrant) {
			t.Errorf("pending %s: %v", name, err)
		}
	}
}

// forgeRaw is forge with app.GrantID and app.K kept as given, zero
// included.
func forgeRaw(signer *identity.Identity, ver Version, grantee *identity.Identity, app Approval) wire.Signed {
	app.TeamID, app.ItemID, app.V, app.Tier, app.Scope = ver.TeamID, ver.ItemID, ver.V, ver.Tier, ver.Scope
	app.Grantee, app.Approver = kid(grantee), kid(signer)
	app.ShareToGrantee = bytes.Repeat([]byte{0x5a}, shareSize)
	return wire.Sign(signer.Sign, DomainApproval, app.Marshal())
}

// TestPendingNeed: the required count is max(policy k now, the epoch's K)
// (P2-5, P2-15).
func TestPendingNeed(t *testing.T) {
	w := newWorld(t)
	b := w.versionK(t, 1, TierStandard, []byte("p"), 2)
	nb, na := window(time.Hour)
	app := Approval{RequestID: [16]byte{3}, NotBefore: nb, NotAfter: na, Rights: RightsUse}
	a1, a2 := approve(t, b, w.ta1, w.m1.Public(), app), approve(t, b, w.sa, w.m1.Public(), app)
	st := withPolicy(w.st, TierStandard, teamlog.Policy{K: 2})

	if _, err := ValidGrant(st, b.Version, []wire.Signed{a1}, now); !errors.Is(err, ErrPending) {
		t.Fatalf("one of two: %v", err)
	}
	g, err := ValidPending(st, b.Version, []wire.Signed{a1}, now)
	if err != nil || g.Need != 2 || len(g.Approvals) != 1 {
		t.Fatalf("pending %+v: %v", g, err)
	}
	if _, err := ValidPending(st, b.Version, nil, now); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("pending with no approvals: %v", err)
	}
	if g, err := ValidGrant(st, b.Version, []wire.Signed{a1, a2}, now); err != nil || g.Need != 2 {
		t.Fatalf("two of two: %+v %v", g, err)
	}
	// The epoch's K counts even under a lower policy k.
	if _, err := ValidGrant(w.st, b.Version, []wire.Signed{a1}, now); !errors.Is(err, ErrPending) {
		t.Fatalf("K 2 under policy k 1: %v", err)
	}
	// A policy raise to 3 invalidates the complete grant of 2.
	st3 := withPolicy(w.st, TierStandard, teamlog.Policy{K: 3})
	if _, err := ValidGrant(st3, b.Version, []wire.Signed{a1, a2}, now); !errors.Is(err, ErrPending) {
		t.Fatalf("two after a raise to 3: %v", err)
	}
	g, err = ValidPending(st3, b.Version, []wire.Signed{a1, a2}, now)
	if err != nil || g.Need != 3 {
		t.Fatalf("pending after the raise %+v: %v", g, err)
	}
	a3 := approve(t, b, w.ta2, w.m1.Public(), app)
	if _, err := ValidGrant(st3, b.Version, []wire.Signed{a1, a2, a3}, now); err != nil {
		t.Fatalf("three after a raise to 3: %v", err)
	}
}

// TestMixedEpochs: all approvals of a grant name one epoch and one def.
func TestMixedEpochs(t *testing.T) {
	w := newWorld(t)
	b := w.versionK(t, 1, TierStandard, []byte("e"), 2)
	nb, na := window(time.Hour)
	first := approve(t, b, w.ta1, w.m1.Public(), Approval{RequestID: [16]byte{4}, NotBefore: nb, NotAfter: na, Rights: RightsUse})
	base := decodeApp(t, first)
	for name, edit := range map[string]func(*Approval){
		"epoch":    func(a *Approval) { a.Epoch = 1 },
		"def hash": func(a *Approval) { a.DefHash[0] ^= 1 },
		"K":        func(a *Approval) { a.K = 3 },
	} {
		a := base
		edit(&a)
		second := forge(w.sa, b.Version, w.m1, a)
		if _, err := ValidGrant(w.st, b.Version, []wire.Signed{first, second}, now); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := ValidPending(w.st, b.Version, []wire.Signed{second, first}, now); !errors.Is(err, ErrMismatch) {
			t.Errorf("pending %s: %v", name, err)
		}
	}
}

func TestCheckApprovableStuck(t *testing.T) {
	w := newWorld(t) // "ops" has 3 admins
	if err := CheckApprovable(w.st, testScope, TierStandard); err != nil {
		t.Fatal(err)
	}
	if err := CheckApprovable(withPolicy(w.st, TierSensitive, teamlog.Policy{K: 2, Ceiling: 3600, ReasonRequired: true}), testScope, TierSensitive); err != nil {
		t.Fatalf("k 2 of 3: %v", err)
	}
	// k 3 needs 4 admins: stuck.
	if err := CheckApprovable(withPolicy(w.st, TierSensitive, teamlog.Policy{K: 3, Ceiling: 3600, ReasonRequired: true}), testScope, TierSensitive); !errors.Is(err, ErrStuck) {
		t.Fatalf("k 3 of 3: %v", err)
	}
	// "eng" has only the two team admins; with one left, k 1 is stuck.
	st := w.st.Clone()
	delete(st.TeamAdmins, kid(w.ta2))
	if err := CheckApprovable(st, "eng", TierStandard); !errors.Is(err, ErrStuck) {
		t.Fatalf("one admin: %v", err)
	}
	if err := CheckApprovable(w.st, testScope, TierTop); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("top: %v", err)
	}
	if err := CheckApprovable(w.st, "nope", TierStandard); err == nil || errors.Is(err, ErrStuck) {
		t.Fatalf("unknown scope: %v", err)
	}
}

// TestGrantKeyCombines: a 2-of-3 grant opens with W; a share an approver
// took from another version (same x, other y), sealed and signed for this
// grant, gives ErrSharesCorrupt at open (P2-17, P2-20).
func TestGrantKeyCombines(t *testing.T) {
	w := newWorld(t)
	b := w.versionK(t, 1, TierStandard, []byte("two of three"), 2)
	other := w.versionK(t, 1, TierStandard, []byte("another"), 2) // same item and V, other polynomial
	ver := b.Version
	nb, na := window(time.Hour)
	app := Approval{RequestID: [16]byte{2}, NotBefore: nb, NotAfter: na, Rights: RightsUse}
	a1, a2 := approve(t, b, w.ta1, w.m1.Public(), app), approve(t, b, w.sa, w.m1.Public(), app)
	g, err := ValidGrant(w.st, ver, []wire.Signed{a1, a2}, now)
	if err != nil {
		t.Fatal(err)
	}
	openWith(t, ver, g, w.m1, "two of three")
	// Another member cannot rebuild the key.
	if _, err := GrantKey(ver, g, w.m2); err == nil {
		t.Fatal("non-grantee rebuilt the key")
	}
	// Fewer approvals than K or Need: refused before combining.
	short := g
	short.Approvals = g.Approvals[:1]
	if _, err := GrantKey(ver, short, w.m1); !errors.Is(err, ErrOpen) {
		t.Fatalf("one of two shares: %v", err)
	}
	// An approval of another grant (its share is bound to its own grant
	// id) does not open in this one.
	b2 := approve(t, b, w.sa, w.m1.Public(), Approval{RequestID: [16]byte{3}, NotBefore: nb, NotAfter: na, Rights: RightsUse})
	moved := g
	moved.Approvals = []Approval{g.Approvals[0], decodeApp(t, b2)}
	if _, err := GrantKey(ver, moved, w.m1); err == nil {
		t.Fatal("another grant's approval combined")
	}

	// sa seals its share of the other version under this grant.
	bad := decodeApp(t, a2)
	wrong, err := shareOf(other, w.sa)
	if err != nil {
		t.Fatal(err)
	}
	if bad.ShareToGrantee, err = identity.SealTo(w.m1.Public().Enc, grantShareInfo(&ver, bad.GrantID, bad.Grantee, bad.Epoch), wrong); err != nil {
		t.Fatal(err)
	}
	badS := wire.Sign(w.sa.Sign, DomainApproval, bad.Marshal())
	g, err = ValidGrant(w.st, ver, []wire.Signed{a1, badS}, now)
	if err != nil {
		t.Fatal(err)
	}
	// It combines, but not to the version's a_v: the commitment check
	// refuses it before any W (P6-15).
	if _, err := GrantKey(ver, g, w.m1); !errors.Is(err, ErrSharesCorrupt) {
		t.Fatalf("swapped share: %v", err)
	}
	// Two shares with one x (sa's twice, under two approvers' names): the
	// combine fails as corrupt.
	dup := decodeApp(t, a1)
	right, err := shareOf(b, w.sa)
	if err != nil {
		t.Fatal(err)
	}
	if dup.ShareToGrantee, err = identity.SealTo(w.m1.Public().Enc, grantShareInfo(&ver, dup.GrantID, dup.Grantee, dup.Epoch), right); err != nil {
		t.Fatal(err)
	}
	g, err = ValidGrant(w.st, ver, []wire.Signed{wire.Sign(w.ta1.Sign, DomainApproval, dup.Marshal()), a2}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GrantKey(ver, g, w.m1); !errors.Is(err, ErrSharesCorrupt) {
		t.Fatalf("duplicate x: %v", err)
	}
}

func TestApproveRequiresShare(t *testing.T) {
	w := newWorld(t)
	b := w.version(t, 1, TierStandard, []byte("x"))
	nb, na := window(time.Hour)
	app := Approval{NotBefore: nb, NotAfter: na, Uses: 1, Rights: RightsUse}
	if _, err := Approve(b.Version, b.Def, recOf(b, w.m2), w.m2, w.m1.Public(), app); err == nil {
		t.Fatal("approval without a share")
	}
	// Another admin's record does not open for the approver.
	if _, err := Approve(b.Version, b.Def, recOf(b, w.ta1), w.sa, w.m1.Public(), app); !errors.Is(err, ErrOpen) {
		t.Fatalf("approval with another admin's record: %v", err)
	}
	// Approve copies the def's epoch, K and hash.
	k2 := w.versionK(t, 1, TierStandard, []byte("x"), 2)
	got := decodeApp(t, approve(t, k2, w.sa, w.m1.Public(), app))
	if got.Epoch != k2.Def.Epoch || got.K != 2 || got.DefHash != k2.Def.Hash() {
		t.Fatalf("approval %+v", got)
	}
}

func TestGranteeShareBinding(t *testing.T) {
	w := newWorld(t)
	b := w.version(t, 1, TierStandard, []byte("x"))
	ver := b.Version
	nb, na := window(time.Hour)
	s := approve(t, b, w.sa, w.m1.Public(), Approval{RequestID: [16]byte{1}, NotBefore: nb, NotAfter: na, Uses: 1, Rights: RightsUse})
	g, err := ValidGrant(w.st, ver, []wire.Signed{s}, now)
	if err != nil {
		t.Fatal(err)
	}
	app := g.Approvals[0]
	// Someone else cannot open the grantee's share.
	if _, err := GranteeShare(ver, app, w.m2); err == nil {
		t.Fatal("non-grantee opened the share")
	}
	// The share is bound to the grant id and the epoch.
	moved := app
	moved.GrantID[0] ^= 1
	if _, err := GranteeShare(ver, moved, w.m1); err == nil {
		t.Fatal("share opened under another grant id")
	}
	moved = app
	moved.Epoch = 1
	if _, err := GranteeShare(ver, moved, w.m1); err == nil {
		t.Fatal("share opened under another epoch")
	}
}

func TestRequestSignVerify(t *testing.T) {
	w := newWorld(t)
	req := Request{RequestID: [16]byte{7}, ItemID: testItem, Want: 8 * time.Hour, ReasonC: rc("deploy")}
	s, err := NewRequest(w.m1, req)
	if err != nil {
		t.Fatal(err)
	}
	if s.Domain != DomainRequest {
		t.Fatalf("domain %q", s.Domain)
	}
	got, err := VerifyRequest(w.st, s)
	if err != nil {
		t.Fatal(err)
	}
	if got.Requester != kid(w.m1) || got.Want != 8*time.Hour || !bytes.Equal(got.ReasonC, rc("deploy")) {
		t.Fatalf("%+v", got)
	}
	if _, err := VerifyRequest(w.st, wire.Sign(w.m1.Sign, DomainApproval, s.Body)); err == nil {
		t.Fatal("wrong domain accepted")
	}
	if _, err := VerifyRequest(w.st, wire.Sign(w.m2.Sign, DomainRequest, s.Body)); err == nil {
		t.Fatal("signer != requester accepted")
	}
	for _, want := range []time.Duration{0, -time.Second} {
		r := req
		r.Want = want
		if _, err := NewRequest(w.m1, r); err == nil {
			t.Fatalf("want %v accepted", want)
		}
	}
	r := req
	r.ReasonC = make([]byte, commitSize+nonceSize+tagSize+maxReason+1)
	if _, err := NewRequest(w.m1, r); err == nil {
		t.Fatal("oversized reason ciphertext accepted")
	}
	st := w.st.Clone()
	delete(st.Members, kid(w.m1))
	if _, err := VerifyRequest(st, s); err == nil {
		t.Fatal("non-member request accepted")
	}
}

func TestApprovalMarshalStrict(t *testing.T) {
	app := Approval{GrantID: [16]byte{1}, RequestID: [16]byte{6}, TeamID: testTeam, ItemID: testItem, V: 2, Tier: TierSensitive, Scope: testScope,
		Grantee: [32]byte{3}, Epoch: 7, K: 2, DefHash: [32]byte{8}, NotBefore: -5, NotAfter: 99, Uses: 1, Rights: RightsEdit, ReasonC: rc("r"),
		Approver: [32]byte{4}, ShareToGrantee: bytes.Repeat([]byte{5}, shareSize)}
	b := app.Marshal()
	got, err := UnmarshalApproval(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Marshal(), b) || got.RequestID != app.RequestID || got.Epoch != 7 || got.K != 2 || got.DefHash != app.DefHash {
		t.Fatal("not canonical")
	}
	if _, err := UnmarshalApproval(append(bytes.Clone(b), 0)); err == nil {
		t.Fatal("trailing accepted")
	}
	short := app
	short.ShareToGrantee = short.ShareToGrantee[:10]
	if _, err := UnmarshalApproval(short.Marshal()); err == nil {
		t.Fatal("short share accepted")
	}
}

// TestGrantDefBinding: the K, Epoch and DefHash a grant is counted by come
// from the version's trusted share definition, not the approvals' claim.
// Under a policy k below the epoch's K (a later weakening), approvals
// re-signed to claim K 1 pass ValidGrant on their own, and CheckGrantDef
// refuses them.
func TestGrantDefBinding(t *testing.T) {
	w := newWorld(t)
	b := w.versionK(t, 1, TierStandard, []byte("bound"), 2)
	ver := b.Version
	nb, na := window(time.Hour)
	app := Approval{RequestID: [16]byte{6}, NotBefore: nb, NotAfter: na, Rights: RightsUse}
	a1, a2 := approve(t, b, w.ta1, w.m1.Public(), app), approve(t, b, w.sa, w.m1.Public(), app)

	g, err := ValidGrant(w.st, ver, []wire.Signed{a1, a2}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckGrantDef(ver, b.Def, g); err != nil {
		t.Fatalf("honest 2 of 2: %v", err)
	}
	k1 := w.version(t, 1, TierStandard, []byte("k1"))
	g1, err := ValidGrant(w.st, k1.Version, []wire.Signed{approve(t, k1, w.sa, w.m1.Public(), app)}, now)
	if err != nil || CheckGrantDef(k1.Version, k1.Def, g1) != nil {
		t.Fatalf("honest k 1: %v", err)
	}

	// The approver re-signs its honest approval with another claim.
	resign := func(s wire.Signed, by *identity.Identity, edit func(*Approval)) wire.Signed {
		a := decodeApp(t, s)
		edit(&a)
		return wire.Sign(by.Sign, DomainApproval, a.Marshal())
	}
	for name, edit := range map[string]func(*Approval){
		"K 1":      func(a *Approval) { a.K = 1 },
		"epoch":    func(a *Approval) { a.Epoch = 1 },
		"def hash": func(a *Approval) { a.DefHash = k1.Def.Hash() },
	} {
		claim := resign(a1, w.ta1, edit)
		var apps []wire.Signed
		if name == "K 1" {
			apps = []wire.Signed{claim} // one approval, under policy k 1
		} else {
			apps = []wire.Signed{claim, resign(a2, w.sa, edit)}
		}
		g, err := ValidGrant(w.st, ver, apps, now)
		if err != nil {
			t.Fatalf("%s: ValidGrant alone: %v", name, err)
		}
		if err := CheckGrantDef(ver, b.Def, g); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A definition of another version does not bind this one.
	if err := CheckGrantDef(ver, k1.Def, g); !errors.Is(err, ErrMismatch) {
		t.Errorf("another version's def: %v", err)
	}
}
