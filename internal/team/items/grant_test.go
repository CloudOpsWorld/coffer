package items

import (
	"bytes"
	"errors"
	"math"
	"testing"
	"time"

	"coffer/internal/team/identity"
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
// client): the share field is filler of the right size.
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
	app.Grantee, app.Approver = kid(grantee), kid(signer)
	app.ShareToGrantee = bytes.Repeat([]byte{0x5a}, shareSize)
	return wire.Sign(signer.Sign, DomainApproval, app.Marshal())
}

func TestValidGrantRules(t *testing.T) {
	w := newWorld(t)
	stdB := w.version(t, 3, TierStandard, []byte("std secret"))
	senB := w.version(t, 3, TierSensitive, []byte("sensitive secret"))
	std, sen := stdB.Version, senB.Version

	nb, na := window(4 * time.Hour)
	base := Approval{GrantID: [16]byte{9}, NotBefore: nb, NotAfter: na, Uses: 5, Rights: RightsUse, ReasonC: rc("incident 42")}
	forever := base
	forever.NotAfter = math.MaxInt64
	forever.ReasonC = nil

	// Valid: standard, until revoked, no reason; the grantee opens with W.
	s := approve(t, stdB, w.sa, w.m1.Public(), forever)
	app, err := ValidGrant(w.st, std, []wire.Signed{s}, now, DefaultCeilings)
	if err != nil {
		t.Fatalf("valid standard: %v", err)
	}
	if app.Grantee != kid(w.m1) || app.Approver != kid(w.sa) || app.V != 3 || app.ItemID != testItem {
		t.Fatalf("approval %+v", app)
	}
	share, err := GranteeShare(std, app, w.m1)
	if err != nil || len(share) != 33 || share[0] != recOf(stdB, w.sa).X {
		t.Fatalf("grantee share: %d bytes, %v", len(share), err)
	}
	a, err := GrantKey(std, app, w.m1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenVersion(std, a, std.W)
	if err != nil || string(got) != "std secret" {
		t.Fatalf("grantee open: %q %v", got, err)
	}
	// Valid: sensitive, with a reason, within 7 days; nil ceilings = defaults.
	if _, err := ValidGrant(w.st, sen, []wire.Signed{approve(t, senB, w.ta1, w.m1.Public(), base)}, now, nil); err != nil {
		t.Fatalf("valid sensitive: %v", err)
	}
	// Valid: a team admin as grantee, approved by a different admin.
	if _, err := ValidGrant(w.st, std, []wire.Signed{approve(t, stdB, w.ta2, w.ta1.Public(), base)}, now, DefaultCeilings); err != nil {
		t.Fatalf("admin grantee: %v", err)
	}

	type tc struct {
		name string
		ver  Version
		apps []wire.Signed
		now  time.Time
		ceil map[Tier]time.Duration
		want error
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

	cases := []tc{
		{"no approvals", std, nil, now, DefaultCeilings, ErrNoGrant},
		{"two approvals", std, []wire.Signed{good, approve(t, stdB, w.ta1, w.m1.Public(), base)}, now, DefaultCeilings, ErrNoGrant},
		{"wrong domain", std, []wire.Signed{wrongDomain}, now, DefaultCeilings, ErrNoGrant},
		{"signer mismatch", std, []wire.Signed{forged}, now, DefaultCeilings, ErrNoGrant},
		{"other item", otherItem, []wire.Signed{good}, now, DefaultCeilings, ErrNoGrant},
		{"other version", otherV, []wire.Signed{good}, now, DefaultCeilings, ErrNoGrant},
		{"bad rights", std, []wire.Signed{approve(t, stdB, w.sa, w.m1.Public(), badRights)}, now, DefaultCeilings, ErrNoGrant},
		{"expired", std, []wire.Signed{approve(t, stdB, w.sa, w.m1.Public(), expired)}, now, DefaultCeilings, ErrExpired},
		{"not yet valid", std, []wire.Signed{approve(t, stdB, w.sa, w.m1.Public(), notYet)}, now, DefaultCeilings, ErrExpired},
		{"inverted window", std, []wire.Signed{approve(t, stdB, w.sa, w.m1.Public(), inverted)}, now, DefaultCeilings, ErrExpired},
		{"zero uses is unlimited (R33)", std, []wire.Signed{approve(t, stdB, w.sa, w.m1.Public(), noUses)}, now, DefaultCeilings, nil},
		{"self approval", std, []wire.Signed{approve(t, stdB, w.ta1, w.ta1.Public(), base)}, now, DefaultCeilings, ErrSelfApproval},
		{"member approver", std, []wire.Signed{forge(w.m2, std, w.m1, base)}, now, DefaultCeilings, ErrNotAdmin},
		{"other-scope approver", std, []wire.Signed{forge(w.eng, std, w.m1, base)}, now, DefaultCeilings, ErrNotAdmin},
		{"grantee outside scope", std, []wire.Signed{approve(t, stdB, w.sa, w.eng.Public(), base)}, now, DefaultCeilings, ErrNotMember},
		{"sensitive over 7d", sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), long)}, now, DefaultCeilings, ErrCeiling},
		{"sensitive until revoked", sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), func() Approval { a := forever; a.ReasonC = rc("r"); return a }())}, now, DefaultCeilings, ErrCeiling},
		{"sensitive ceiling 0 is not unlimited", sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), long)}, now, map[Tier]time.Duration{TierSensitive: 0}, ErrCeiling},
		{"sensitive ceiling over default clamped", sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), long)}, now, map[Tier]time.Duration{TierSensitive: 30 * 24 * time.Hour}, ErrCeiling},
		{"standard shortened ceiling", std, []wire.Signed{approve(t, stdB, w.sa, w.m1.Public(), base)}, now, map[Tier]time.Duration{TierStandard: time.Hour}, ErrCeiling},
		{"overflowing window", sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), wrap)}, now, DefaultCeilings, ErrCeiling},
		{"sensitive no reason", sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), noReason)}, now, DefaultCeilings, ErrReasonRequired},
		{"malformed reason ciphertext", sen, []wire.Signed{forge(w.sa, sen, w.m1, badReason)}, now, DefaultCeilings, ErrNoGrant},
		{"approval names another team", std, []wire.Signed{forge(w.sa, std, w.m1, func() Approval { a := base; a.TeamID = [16]byte{0xff}; return a }())}, now, DefaultCeilings, ErrNoGrant},
		{"approval names another tier", sen, []wire.Signed{forge(w.sa, sen, w.m1, func() Approval { a := base; a.Tier = TierStandard; return a }())}, now, DefaultCeilings, ErrNoGrant},
		{"approval names another scope", std, []wire.Signed{forge(w.sa, std, w.m1, func() Approval { a := base; a.Scope = "eng"; return a }())}, now, DefaultCeilings, ErrNoGrant},
		{"top tier", topVer, []wire.Signed{good}, now, DefaultCeilings, ErrNotImplemented},
	}
	for _, c := range cases {
		if _, err := ValidGrant(w.st, c.ver, c.apps, c.now, c.ceil); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	// Exactly 7 days is within the sensitive ceiling.
	if _, err := ValidGrant(w.st, sen, []wire.Signed{approve(t, senB, w.sa, w.m1.Public(), exact7d)}, now, DefaultCeilings); err != nil {
		t.Errorf("7d sensitive: %v", err)
	}
	// An approver removed from the state since approving is refused: the
	// check uses the state passed in.
	st := w.st.Clone()
	delete(st.Scopes[testScope], kid(w.sa))
	if _, err := ValidGrant(st, std, []wire.Signed{good}, now, DefaultCeilings); !errors.Is(err, ErrNotAdmin) {
		t.Errorf("removed approver: %v", err)
	}
	// An approver unknown to the state.
	st = w.st.Clone()
	delete(st.Members, kid(w.sa))
	delete(st.Scopes[testScope], kid(w.sa))
	if _, err := ValidGrant(st, std, []wire.Signed{good}, now, DefaultCeilings); !errors.Is(err, ErrNotAdmin) {
		t.Errorf("unknown approver: %v", err)
	}
	// A team admin's approval for a scope deleted since, or for a version
	// of another team, is refused (team admins are admins of every scope
	// that exists, not of any name).
	ta := approve(t, stdB, w.ta1, w.m1.Public(), base)
	st = w.st.Clone()
	delete(st.Scopes, testScope)
	if _, err := ValidGrant(st, std, []wire.Signed{ta}, now, DefaultCeilings); !errors.Is(err, ErrNoGrant) {
		t.Errorf("deleted scope: %v", err)
	}
	st = w.st.Clone()
	st.TeamID[0] ^= 1
	if _, err := ValidGrant(st, std, []wire.Signed{ta}, now, DefaultCeilings); !errors.Is(err, ErrNoGrant) {
		t.Errorf("other team: %v", err)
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
}

func TestGranteeShareBinding(t *testing.T) {
	w := newWorld(t)
	b := w.version(t, 1, TierStandard, []byte("x"))
	ver := b.Version
	nb, na := window(time.Hour)
	s := approve(t, b, w.sa, w.m1.Public(), Approval{GrantID: [16]byte{1}, NotBefore: nb, NotAfter: na, Uses: 1, Rights: RightsUse})
	app, err := ValidGrant(w.st, ver, []wire.Signed{s}, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Someone else cannot open the grantee's share.
	if _, err := GranteeShare(ver, app, w.m2); err == nil {
		t.Fatal("non-grantee opened the share")
	}
	// The share is bound to the grant id.
	moved := app
	moved.GrantID[0] ^= 1
	if _, err := GranteeShare(ver, moved, w.m1); err == nil {
		t.Fatal("share opened under another grant id")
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
	app := Approval{GrantID: [16]byte{1}, TeamID: testTeam, ItemID: testItem, V: 2, Tier: TierSensitive, Scope: testScope, Grantee: [32]byte{3}, NotBefore: -5, NotAfter: 99, Uses: 1, Rights: RightsEdit, ReasonC: rc("r"), Approver: [32]byte{4}, ShareToGrantee: bytes.Repeat([]byte{5}, shareSize)}
	b := app.Marshal()
	got, err := UnmarshalApproval(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Marshal(), b) {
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
