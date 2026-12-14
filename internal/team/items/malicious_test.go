package items

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/shamir"
	"coffer/internal/team/wire"
)

// TestMaliciousClientCannotOpen plays a modified client that tries every
// combination of the parts it might hold. Opening needs both a_v and W_v of
// the same version.
func TestMaliciousClientCannotOpen(t *testing.T) {
	w := newWorld(t)
	content := []byte("the database root password")
	vb := w.version(t, 1, TierStandard, content)
	nextB := w.version(t, 2, TierStandard, []byte("rotated password"))
	ver, next := vb.Version, nextB.Version

	guess := make([]byte, 32)
	rand.Read(guess)

	// A member with no share and no W.
	if _, err := shareOf(vb, w.m1); err == nil {
		t.Fatal("member has a share")
	}
	// Nor can it open an admin's record.
	if _, err := ShareOf(ver, vb.Def, recOf(vb, w.ta1), w.m1); err == nil {
		t.Fatal("member opened an admin's share")
	}
	if _, err := OpenVersion(ver, nil, nil); err == nil {
		t.Fatal("opened with nothing")
	}
	if _, err := OpenVersion(ver, guess, nil); err == nil {
		t.Fatal("opened with a guessed a and no W")
	}
	// W but no share (a member the server wrongly gave W to).
	if _, err := OpenVersion(ver, nil, ver.W); err == nil {
		t.Fatal("opened with W only")
	}
	if _, err := OpenVersion(ver, guess, ver.W); err == nil {
		t.Fatal("opened with W and a guessed a")
	}
	// A share but no W: the version struct carries W here, but OpenVersion
	// uses only the W it is given.
	nb, na := now.Unix()-60, now.Unix()+3600
	s, err := Approve(ver, vb.Def, recOf(vb, w.sa), w.sa, w.m1.Public(), Approval{NotBefore: nb, NotAfter: na, Uses: 1, Rights: RightsUse})
	if err != nil {
		t.Fatal(err)
	}
	app, err := ValidGrant(w.st, ver, []wire.Signed{s}, now)
	if err != nil {
		t.Fatal(err)
	}
	a, err := GrantKey(ver, app, w.m1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenVersion(ver, a, nil); err == nil {
		t.Fatal("grantee opened with a share and no W")
	}
	// An admin with only its own share, and no W.
	adminA := keyOf(t, vb, w.ta1)
	if _, err := OpenVersion(ver, adminA, nil); err == nil {
		t.Fatal("admin opened with its share alone")
	}
	if _, err := OpenVersion(ver, adminA, make([]byte, len(ver.W))); err == nil {
		t.Fatal("admin opened with a zero W")
	}
	// A share from version v does not open version v+1, even with W_{v+1}.
	if _, err := OpenVersion(next, adminA, next.W); err == nil {
		t.Fatal("v share opened v+1")
	}
	if _, err := OpenVersion(next, a, next.W); err == nil {
		t.Fatal("v grant share opened v+1")
	}
	if _, err := shareOf(nextB, w.m1); err == nil {
		t.Fatal("member has a share of v+1")
	}
	// W of v with the share of v, against v+1's ciphertext.
	mixed := next
	mixed.Ciphertext = ver.Ciphertext
	if _, err := OpenVersion(mixed, adminA, ver.W); err == nil {
		t.Fatal("ciphertext of v opened under v+1's context")
	}
	// The honest path still works.
	got, err := OpenVersion(ver, a, ver.W)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("honest open: %v", err)
	}
	// A grant for v does not validate against v+1.
	if _, err := ValidGrant(w.st, next, []wire.Signed{s}, now); err == nil {
		t.Fatal("grant for v valid for v+1")
	}
	// A replayed grant past its window.
	if _, err := ValidGrant(w.st, ver, []wire.Signed{s}, now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired grant accepted")
	}
}

// TestMaliciousClientCannotOpenK2: with k = 2, neither an admin with its
// own share and W, nor a grantee holding one of two approvals' shares and
// W, can open; both shares and W can.
func TestMaliciousClientCannotOpenK2(t *testing.T) {
	w := newWorld(t)
	content := []byte("two keys turn")
	vb := w.versionK(t, 1, TierStandard, content, 2)
	ver := vb.Version

	// An admin with its own share and W.
	for _, admin := range []*identity.Identity{w.ta1, w.ta2, w.sa} {
		if _, err := OpenVersion(ver, keyOf(t, vb, admin), ver.W); err == nil {
			t.Fatal("admin opened with its share alone and W")
		}
	}
	nb, na := now.Unix()-60, now.Unix()+3600
	app := Approval{RequestID: [16]byte{1}, NotBefore: nb, NotAfter: na, Rights: RightsUse}
	s1 := approve(t, vb, w.ta1, w.m1.Public(), app)
	s2 := approve(t, vb, w.sa, w.m1.Public(), app)

	// One approval is a pending grant: ValidGrant refuses it, GrantKey
	// refuses to combine it, and the grantee combining its one share
	// itself (a modified client) gets a wrong key.
	if _, err := ValidGrant(w.st, ver, []wire.Signed{s1}, now); !errors.Is(err, ErrPending) {
		t.Fatalf("one of two: %v", err)
	}
	g1, err := ValidPending(w.st, ver, []wire.Signed{s1}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GrantKey(ver, g1, w.m1); err == nil {
		t.Fatal("GrantKey combined one of two shares")
	}
	for _, s := range []wire.Signed{s1, s2} {
		g, err := ValidPending(w.st, ver, []wire.Signed{s}, now)
		if err != nil {
			t.Fatal(err)
		}
		share, err := GranteeShare(ver, g.Approvals[0], w.m1)
		if err != nil {
			t.Fatal(err)
		}
		a, err := shamir.Combine([][]byte{share})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenVersion(ver, a, ver.W); err == nil {
			t.Fatal("grantee opened with one of two shares and W")
		}
		// A grant edited to claim K 1 combines, but does not open.
		forced := g
		forced.K, forced.Need = 1, 1
		if a, err = GrantKey(ver, forced, w.m1); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenVersion(ver, a, ver.W); err == nil {
			t.Fatal("grantee opened with a grant claiming K 1")
		}
	}
	// Both shares and W open.
	g, err := ValidGrant(w.st, ver, []wire.Signed{s1, s2}, now)
	if err != nil {
		t.Fatal(err)
	}
	a, err := GrantKey(ver, g, w.m1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenVersion(ver, a, nil); err == nil {
		t.Fatal("opened with both shares and no W")
	}
	got, err := OpenVersion(ver, a, ver.W)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("honest open: %v", err)
	}
}

// TestMaliciousVersionShareSwap: a share moved from one admin's record to
// another's does not open for the second admin.
func TestMaliciousVersionShareSwap(t *testing.T) {
	w := newWorld(t)
	b := w.version(t, 1, TierStandard, []byte("x"))
	swapped := recOf(b, w.ta2)
	swapped.Sealed = recOf(b, w.ta1).Sealed
	if _, err := ShareOf(b.Version, b.Def, swapped, w.ta2); err == nil {
		t.Fatal("swapped share opened")
	}
}
