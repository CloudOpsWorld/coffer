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

// signed makes version v of the test item in scope, by author, shared to
// admins, and signs it.
func signed(t testing.TB, scope string, v uint64, tier Tier, admins []identity.Public, author *identity.Identity) (Version, wire.Signed) {
	t.Helper()
	ver, err := NewVersion(testTeam, testItem, scope, v, tier, []byte("content"), admins, author)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ver.Sign(author)
	if err != nil {
		t.Fatal(err)
	}
	return ver, s
}

func TestAcceptVersionFirst(t *testing.T) {
	w := newWorld(t)
	ver, s := signed(t, testScope, 1, TierStandard, w.admins(), w.sa)
	if s.Domain != DomainVersion || bytes.Contains(s.Body, ver.W) {
		t.Fatal("domain or W in body")
	}
	got, err := AcceptVersion(w.st, s, nil, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.W != nil || got.WSum != ver.WSum || got.V != 1 || len(got.Shares) != 3 {
		t.Fatalf("decoded %+v", got)
	}
	a, _ := ShareOf(got, w.ta2)
	if err := CheckW(got, ver.W); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenVersion(got, a, ver.W); err != nil {
		t.Fatal(err)
	}

	refuse := func(name string, s wire.Signed, want error) {
		t.Helper()
		_, err := AcceptVersion(w.st, s, nil, nil, now, nil)
		if err == nil || (want != nil && !errors.Is(err, want)) {
			t.Errorf("%s: err = %v, want %v", name, err, want)
		}
	}
	refuse("wrong domain", wire.Sign(w.sa.Sign, DomainApproval, s.Body), ErrBadVersion)
	refuse("signer not author", wire.Sign(w.ta1.Sign, DomainVersion, s.Body), ErrBadVersion)
	_, s2 := signed(t, testScope, 1, TierStandard, w.admins(), w.m1)
	refuse("member creates", s2, ErrNotAdmin)
	_, s3 := signed(t, testScope, 2, TierStandard, w.admins(), w.sa)
	refuse("first version not 1", s3, ErrBadVersion)
	_, s4 := signed(t, testScope, 1, TierStandard, []identity.Public{w.ta1.Public(), w.sa.Public()}, w.sa)
	refuse("share missing an admin", s4, ErrBadVersion)
	_, s5 := signed(t, testScope, 1, TierStandard, append(w.admins(), w.m1.Public()), w.sa)
	refuse("share to a non-admin", s5, ErrNotAdmin)
	if _, err := ver.Sign(w.ta1); err == nil {
		t.Fatal("Sign by non-author")
	}
	zero := ver
	zero.WSum = [32]byte{}
	refuse("zero WSum", wire.Sign(w.sa.Sign, DomainVersion, zero.Marshal()), ErrMalformed)

	st := w.st.Clone()
	st.TeamID[0] ^= 1
	if _, err := AcceptVersion(st, s, nil, nil, now, nil); err == nil {
		t.Fatal("other team accepted")
	}
	st = w.st.Clone()
	delete(st.Scopes, testScope)
	if _, err := AcceptVersion(st, s, nil, nil, now, nil); err == nil {
		t.Fatal("unknown scope accepted")
	}
}

func TestAcceptVersionChain(t *testing.T) {
	w := newWorld(t)
	v1, s1 := signed(t, testScope, 1, TierStandard, w.admins(), w.sa)
	prev, err := AcceptVersion(w.st, s1, nil, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	nb, na := window(time.Hour)
	editApp := Approval{GrantID: [16]byte{1}, NotBefore: nb, NotAfter: na, Uses: 1, Rights: RightsEdit}
	edit := []wire.Signed{approve(t, v1, w.sa, w.m1.Public(), editApp)}

	// An editor with a signed use+edit grant for v1 writes v2.
	_, s2 := signed(t, testScope, 2, TierStandard, w.admins(), w.m1)
	if _, err := AcceptVersion(w.st, s2, &prev, edit, now, nil); err != nil {
		t.Fatalf("editor v2: %v", err)
	}
	// An admin writes v2 without a grant; and may raise the tier.
	_, sa2 := signed(t, testScope, 2, TierSensitive, w.admins(), w.sa)
	if _, err := AcceptVersion(w.st, sa2, &prev, nil, now, nil); err != nil {
		t.Fatalf("admin raises tier: %v", err)
	}

	type tc struct {
		name string
		s    wire.Signed
		apps []wire.Signed
		at   time.Time
		want error
	}
	expiredApp := editApp
	expiredApp.NotAfter = now.Unix()
	useApp := editApp
	useApp.Rights = RightsUse
	other := func(scope string, v uint64, tier Tier, author *identity.Identity, admins []identity.Public) wire.Signed {
		_, s := signed(t, scope, v, tier, admins, author)
		return s
	}
	engAdmins := []identity.Public{w.ta1.Public(), w.ta2.Public()}
	otherItem := func() wire.Signed {
		ver, err := NewVersion(testTeam, [16]byte{0xee}, testScope, 2, TierStandard, []byte("c"), w.admins(), w.sa)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := ver.Sign(w.sa)
		return s
	}()
	cases := []tc{
		{"editor changes tier", other(testScope, 2, TierSensitive, w.m1, w.admins()), edit, now, ErrNotAdmin},
		{"editor changes scope", other("eng", 2, TierStandard, w.m1, engAdmins), edit, now, ErrNeedsTwoAdmins},
		{"admin moves scope", other("eng", 2, TierStandard, w.ta1, engAdmins), nil, now, ErrNeedsTwoAdmins},
		{"V skip", other(testScope, 3, TierStandard, w.sa, w.admins()), nil, now, ErrBadVersion},
		{"V repeat", other(testScope, 1, TierStandard, w.sa, w.admins()), nil, now, ErrBadVersion},
		{"other item", otherItem, nil, now, ErrBadVersion},
		{"editor without grant", s2, nil, now, ErrNoGrant},
		{"forged approval", s2, []wire.Signed{forge(w.m2, v1, w.m1, editApp)}, now, ErrNotAdmin},
		{"expired approval", s2, []wire.Signed{approve(t, v1, w.sa, w.m1.Public(), expiredApp)}, now, ErrExpired},
		{"use-only approval", s2, []wire.Signed{approve(t, v1, w.sa, w.m1.Public(), useApp)}, now, ErrNotAdmin},
		{"approval for another grantee", s2, []wire.Signed{approve(t, v1, w.sa, w.m2.Public(), editApp)}, now, ErrNotAdmin},
		{"grant used after its window", s2, edit, now.Add(2 * time.Hour), ErrExpired},
	}
	for _, c := range cases {
		if _, err := AcceptVersion(w.st, c.s, &prev, c.apps, c.at, nil); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}

	// An admin may not lower the tier.
	_, ss1 := signed(t, testScope, 1, TierSensitive, w.admins(), w.sa)
	sprev, err := AcceptVersion(w.st, ss1, nil, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, low := signed(t, testScope, 2, TierStandard, w.admins(), w.sa)
	if _, err := AcceptVersion(w.st, low, &sprev, nil, now, nil); !errors.Is(err, ErrNeedsTwoAdmins) {
		t.Errorf("admin lowers tier: %v", err)
	}
	// An editor with a valid edit grant may not lower it either.
	sv1, err := NewVersion(testTeam, testItem, testScope, 1, TierSensitive, []byte("c"), w.admins(), w.sa)
	if err != nil {
		t.Fatal(err)
	}
	ss1b, _ := sv1.Sign(w.sa)
	sprevB, err := AcceptVersion(w.st, ss1b, nil, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	senEdit := editApp
	senEdit.ReasonC = rc("fix the config")
	senApps := []wire.Signed{approve(t, sv1, w.sa, w.m1.Public(), senEdit)}
	_, keep := signed(t, testScope, 2, TierSensitive, w.admins(), w.m1)
	if _, err := AcceptVersion(w.st, keep, &sprevB, senApps, now, nil); err != nil {
		t.Fatalf("editor keeps sensitive: %v", err)
	}
	_, elow := signed(t, testScope, 2, TierStandard, w.admins(), w.m1)
	if _, err := AcceptVersion(w.st, elow, &sprevB, senApps, now, nil); !errors.Is(err, ErrNeedsTwoAdmins) {
		t.Errorf("editor lowers tier: %v", err)
	}

	// prev.V at the top of the range has no next version.
	maxPrev := prev
	maxPrev.V = math.MaxUint64
	for _, v := range []uint64{1, 2} {
		_, sv := signed(t, testScope, v, TierStandard, w.admins(), w.sa)
		if _, err := AcceptVersion(w.st, sv, &maxPrev, nil, now, nil); !errors.Is(err, ErrBadVersion) {
			t.Errorf("prev.V = MaxUint64, V = %d: %v", v, err)
		}
	}
}

func TestVerifyStored(t *testing.T) {
	w := newWorld(t)
	ver, s := signed(t, testScope, 1, TierStandard, w.admins(), w.sa)
	got, err := VerifyStored(testTeam, s, w.sa.Public().Sign)
	if err != nil {
		t.Fatal(err)
	}
	if got.WSum != ver.WSum || got.W != nil {
		t.Fatal("decoded wrong")
	}
	// After the author and an admin are removed, accepting it again fails
	// (the admin set changed), but reading the stored version still works.
	st := w.st.Clone()
	delete(st.Scopes[testScope], kid(w.sa))
	delete(st.Members, kid(w.sa))
	delete(st.TeamAdmins, kid(w.ta2))
	if _, err := AcceptVersion(st, s, nil, nil, now, nil); err == nil {
		t.Fatal("accept under the changed state")
	}
	if _, err := VerifyStored(testTeam, s, w.sa.Public().Sign); err != nil {
		t.Fatalf("stored after removals: %v", err)
	}
	other := testTeam
	other[0] ^= 1
	if _, err := VerifyStored(other, s, w.sa.Public().Sign); err == nil {
		t.Fatal("other team")
	}
	if _, err := VerifyStored(testTeam, s, w.ta1.Public().Sign); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("key not the author's: %v", err)
	}
	if _, err := VerifyStored(testTeam, s, nil); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("nil key: %v", err)
	}
	if _, err := VerifyStored(testTeam, wire.Sign(w.sa.Sign, DomainRequest, s.Body), w.sa.Public().Sign); err == nil {
		t.Fatal("wrong domain")
	}
	zero := ver
	zero.WSum = [32]byte{}
	if _, err := VerifyStored(testTeam, wire.Sign(w.sa.Sign, DomainVersion, zero.Marshal()), w.sa.Public().Sign); err == nil {
		t.Fatal("zero WSum")
	}
	// OpenVersion refuses a version without a W commitment.
	a, _ := ShareOf(ver, w.sa)
	if _, err := OpenVersion(zero, a, ver.W); !errors.Is(err, ErrOpen) {
		t.Fatalf("open with zero WSum: %v", err)
	}
}
