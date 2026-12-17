package items

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/shamir"
	"coffer/internal/team/teamlog"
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
		// A grant edited to claim K 1 combines, but not to a_v: the
		// commitment check refuses it (P6-15), and that a does not open.
		forced := g
		forced.K, forced.Need = 1, 1
		if _, err = GrantKey(ver, forced, w.m1); !errors.Is(err, ErrSharesCorrupt) {
			t.Fatalf("a grant claiming K 1: %v", err)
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

// k2World is the world's "ops" with five admins (ta1, ta2, sa and the
// scope admins d and e) and policy k for tier standard; ids are the five
// admins in that order.
func k2World(t *testing.T, k uint8) (*world, *teamlog.State, []*identity.Identity) {
	t.Helper()
	w := newWorld(t)
	d, e := newID(t), newID(t)
	st := withPolicy(w.st, TierStandard, teamlog.Policy{K: k})
	for i, id := range []*identity.Identity{d, e} {
		st.Members[kid(id)] = teamlog.Member{Public: id.Public(), Name: string(rune('d' + i)), Scopes: []string{testScope}}
		st.Scopes[testScope][kid(id)] = true
	}
	return w, st, []*identity.Identity{w.ta1, w.ta2, w.sa, d, e}
}

// TestMaliciousClientK2 plays a modified client that skips every app-level
// check and calls the crypto directly with whatever it holds, for k = 2
// and k = 3 (of five admins):
//   - one admin with its own share and W fails;
//   - a grantee with the shares of k−1 approvals and W fails (also when it
//     edits the grant to claim K = k−1);
//   - the shares of version v (k of them: a_v itself) with W of v+1 fail,
//     against either version;
//   - a removed admin's old share with one current admin's new share (and
//     with k−1 of them, enough points to interpolate) fails, at distinct
//     x's.
//
// The honest paths open, so each failure is the rule's, not a broken
// fixture's.
func TestMaliciousClientK2(t *testing.T) {
	for _, k := range []uint8{2, 3} {
		t.Run(string(rune('0'+k)), func(t *testing.T) { maliciousK(t, k) })
	}
}

func maliciousK(t *testing.T, k uint8) {
	w, st, admins := k2World(t, k)
	pubs := make([]identity.Public, len(admins))
	for i, id := range admins {
		pubs[i] = id.Public()
	}
	content := []byte("k keys turn")
	mk := func(v uint64, c []byte) Built {
		b, err := NewVersion(testTeam, testItem, testScope, v, TierStandard, c, k, pubs, w.sa)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := AcceptVersion(st, b.Signed, b.Def, b.Shares, nil, nil, now); v == 1 && err != nil {
			t.Fatal(err)
		}
		return b
	}
	b, nextB := mk(1, content), mk(2, []byte("rotated"))
	ver, next := b.Version, nextB.Version
	shares := map[*identity.Identity][]byte{}
	for _, id := range admins {
		s, err := shareOf(b, id)
		if err != nil {
			t.Fatal(err)
		}
		defer secmem.Wipe(s)
		shares[id] = s
	}
	combine := func(ss ...[]byte) []byte {
		t.Helper()
		a, err := shamir.Combine(ss)
		if err != nil {
			t.Fatalf("combine: %v", err)
		}
		return a
	}

	// 1. One admin with its own share and W.
	for _, id := range admins {
		if _, err := OpenVersion(ver, combine(shares[id]), ver.W); err == nil {
			t.Fatal("an admin opened with its own share and W")
		}
	}

	// 2. A grantee with k−1 approvals' shares and W.
	nb, na := now.Unix()-60, now.Unix()+3600
	app := Approval{RequestID: [16]byte{2, k}, NotBefore: nb, NotAfter: na, Rights: RightsUse}
	var apps []wire.Signed
	for _, id := range admins[:k] {
		apps = append(apps, approve(t, b, id, w.m1.Public(), app))
	}
	short := apps[:k-1]
	if _, err := ValidGrant(st, ver, short, now); !errors.Is(err, ErrPending) {
		t.Fatalf("%d of %d approvals: %v", k-1, k, err)
	}
	pg, err := ValidPending(st, ver, short, now)
	if err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	for _, a := range pg.Approvals {
		s, err := GranteeShare(ver, a, w.m1)
		if err != nil {
			t.Fatal(err)
		}
		defer secmem.Wipe(s)
		got = append(got, s)
	}
	if _, err := OpenVersion(ver, combine(got...), ver.W); err == nil {
		t.Fatalf("a grantee opened with %d approvals' shares and W", k-1)
	}
	forged := pg
	forged.K, forged.Need = k-1, int(k)-1
	if a, err := GrantKey(ver, forged, w.m1); err == nil {
		if _, err := OpenVersion(ver, a, ver.W); err == nil {
			t.Fatalf("a grantee opened with a grant claiming K %d", k-1)
		}
	}
	// The honest grant of k approvals opens.
	g, err := ValidGrant(st, ver, apps, now)
	if err != nil {
		t.Fatal(err)
	}
	openWith(t, ver, g, w.m1, string(content))

	// 3. The shares of v (a_v) with W of v+1, against v+1 and against v.
	var kShares [][]byte
	for _, id := range admins[:k] {
		kShares = append(kShares, shares[id])
	}
	av := combine(kShares...)
	if _, err := OpenVersion(next, av, next.W); err == nil {
		t.Fatal("the shares of v opened v+1 with its W")
	}
	if _, err := OpenVersion(ver, av, next.W); err == nil {
		t.Fatal("the shares of v opened v with W of v+1")
	}
	if _, err := ValidGrant(st, next, apps, now); err == nil {
		t.Fatal("a grant for v is valid for v+1")
	}
	if got, err := OpenVersion(ver, av, ver.W); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("a_v with W of v: %v", err)
	}

	// 4. e is removed and the sharing moves to {ta1, ta2, sa, d} (k kept).
	removed := admins[4]
	st2 := st.Clone()
	delete(st2.Scopes[testScope], kid(removed))
	r := &reshare{w: w, b: b, vh: VersionHash(b.Signed), st2: st2, from: b.Def, old: admins, new: admins[:4],
		byKey: map[[32]byte]*identity.Identity{}}
	for _, id := range admins {
		r.byKey[kid(id)] = id
	}
	if r.to, err = DefFor(st2, ver, r.vh, 1); err != nil {
		t.Fatal(err)
	}
	if err := CheckJob(st2, ver, r.vh, r.from, r.to); err != nil {
		t.Fatal(err)
	}
	senders := admins[:k]
	var sent [][]wire.Signed
	for _, s := range senders {
		sent = append(sent, r.send(t, s, r.to))
	}
	var newShares [][]byte
	for _, id := range r.new {
		_, s := r.derive(t, id, r.subsFor(t, r.to, id, sent...), senders...)
		newShares = append(newShares, s)
	}
	oldShare := shares[removed]
	var distinct [][]byte // new shares at an x the removed admin's share does not have
	for _, s := range newShares {
		if s[0] != oldShare[0] {
			distinct = append(distinct, s)
		}
	}
	if len(distinct) < int(k)-1 {
		t.Fatalf("only %d new shares at an x other than %d", len(distinct), oldShare[0])
	}
	for _, s := range distinct {
		if _, err := OpenVersion(ver, combine(oldShare, s), ver.W); err == nil {
			t.Fatal("a removed admin's old share and one new share opened")
		}
	}
	mix := append([][]byte{oldShare}, distinct[:k-1]...)
	if _, err := OpenVersion(ver, combine(mix...), ver.W); err == nil {
		t.Fatalf("a removed admin's old share and %d new shares opened", k-1)
	}
	if got, err := OpenVersion(ver, combine(newShares[:k]...), ver.W); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("%d new shares: %v", k, err)
	}
}

// TestMaliciousClientGroup (k = 2): a scope admin outside the group holds
// its own share, W and every approval of a group grant (GetGrant shows
// them to admins), and cannot open the version; a member removed before
// the grant holds its old wrap's key and the current re-wraps, and cannot
// open it either.
func TestMaliciousClientGroup(t *testing.T) {
	gw := newGroupWorld(t)
	st0 := changeGroup(gw.st, testGroup, func(g *teamlog.Group) { g.Members[kid(gw.m3)] = true })
	st1 := changeGroup(st0, testGroup, func(g *teamlog.Group) { delete(g.Members, kid(gw.m3)); g.Rekey = 1 })
	st2 := changeGroup(st1, testGroup, func(g *teamlog.Group) { delete(g.Members, kid(gw.m2)); g.Rekey = 2 })
	b := gw.versionK(t, 1, TierStandard, []byte("group secret"), 2)
	ver := b.Version

	k0, p0 := newGroupKey(t, st0, testGroup, gw.m1)
	oldM3 := wrapFor(t, st0, k0, p0, gw.m1, gw.m3)
	// m3 is removed; the grant is made at rekey 1.
	k1, p1 := newGroupKey(t, st1, testGroup, gw.m1)
	apps := []wire.Signed{approveGroup(t, b, gw.ta1, gw.m1, k1), approveGroup(t, b, gw.ta2, gw.m1, k1)}
	g, err := ValidGrant(st1, ver, apps, now)
	if err != nil {
		t.Fatal(err)
	}
	// m2 is removed; m1 re-wraps to rekey 2.
	k2, p2 := newGroupKey(t, st2, testGroup, gw.m1)
	sr, err := NewRewraps(ver, g, p1, nil, k2, gw.m1)
	if err != nil {
		t.Fatal(err)
	}
	rewraps := verifyRewraps(t, st2, g, k2, sr)
	openGroup(t, ver, g, p2, rewraps, "group secret")

	// The scope admin sa, outside the group and not an approver.
	own, err := shareOf(b, gw.sa)
	if err != nil {
		t.Fatal(err)
	}
	defer secmem.Wipe(own)
	if a, err := shamir.Combine([][]byte{own}); err == nil {
		if _, err := OpenVersion(ver, a, ver.W); err == nil {
			t.Fatal("admin opened with its own share and W")
		}
	}
	for _, app := range g.Approvals {
		info := groupShareInfo(&ver, g.ID, g.Group, app.Epoch, g.GroupRekey, g.GroupKeyHash)
		if s, err := gw.sa.Open(info, app.ShareToGrantee); err == nil {
			secmem.Wipe(s)
			t.Fatal("admin opened a share sealed to the group")
		}
		if s, err := GranteeShare(ver, app, gw.sa); err == nil {
			secmem.Wipe(s)
			t.Fatal("admin opened a group approval as grantee")
		}
		if s, err := GranteeShare(ver, app, gw.m1); err == nil {
			secmem.Wipe(s)
			t.Fatal("the requester's identity key opened a group share")
		}
	}
	if _, err := GrantKey(ver, g, gw.sa); err == nil {
		t.Fatal("admin rebuilt a_v of a group grant")
	}
	for _, r := range rewraps {
		if s, err := gw.sa.Open(rewrapInfo(&ver, g.ID, r.Approver, r.Rekey, r.KeyHash), r.Sealed); err == nil {
			secmem.Wipe(s)
			t.Fatal("admin opened a re-wrap")
		}
	}

	// The removed m3, with its rekey-0 key, the approvals and the current
	// re-wraps.
	if _, err := GroupGrantKey(ver, g, oldM3, nil); !errors.Is(err, ErrOpen) {
		t.Fatalf("removed member with the approvals: %v", err)
	}
	if _, err := GroupGrantKey(ver, g, oldM3, rewraps); !errors.Is(err, ErrOpen) {
		t.Fatalf("removed member with the re-wraps: %v", err)
	}
	for _, app := range g.Approvals {
		for _, info := range []string{
			groupShareInfo(&ver, g.ID, g.Group, app.Epoch, g.GroupRekey, g.GroupKeyHash),
			groupShareInfo(&ver, g.ID, g.Group, app.Epoch, 0, k0.Hash()),
		} {
			if s, err := oldM3.Open(info, app.ShareToGrantee); err == nil {
				secmem.Wipe(s)
				t.Fatal("removed member opened a share sealed after its removal")
			}
		}
	}
	for _, r := range rewraps {
		if s, err := oldM3.Open(rewrapInfo(&ver, g.ID, r.Approver, r.Rekey, r.KeyHash), r.Sealed); err == nil {
			secmem.Wipe(s)
			t.Fatal("removed member opened a current re-wrap")
		}
	}
	// Nor can it re-wrap them to itself.
	if _, err := NewRewraps(ver, g, oldM3, rewraps, k2, gw.m3); err == nil {
		t.Fatal("removed member re-wrapped the grant")
	}
}

// wipes records every a_v wiped by a commitment check (wipeA) until the
// test ends.
func wipes(t *testing.T) *[][]byte {
	var got [][]byte
	wipeA = func(b []byte) {
		secmem.Wipe(b)
		got = append(got, b)
	}
	t.Cleanup(func() { wipeA = secmem.Wipe })
	return &got
}

func allZero(b []byte) bool { return len(b) > 0 && bytes.Count(b, []byte{0}) == len(b) }

// TestGrantKeyChecksCommit (P6-15): a grant whose approvals carry the
// shares of another version of the same item (a forked build of version
// 1: same context, another a_v) combines, but does not match the
// version's commitment: GrantKey gives ErrSharesCorrupt, before any W is
// fetched, and wipes the a_v it combined.
func TestGrantKeyChecksCommit(t *testing.T) {
	w := newWorld(t)
	real := w.version(t, 1, TierStandard, []byte("real"))
	fork := w.version(t, 1, TierStandard, []byte("fork"))
	nb, na := window(time.Hour)
	app := approve(t, fork, w.sa, w.m1.Public(), Approval{RequestID: [16]byte{1}, NotBefore: nb, NotAfter: na, Uses: 1, Rights: RightsUse, ReasonC: rc("r")})
	g, err := ValidGrant(w.st, fork.Version, []wire.Signed{app}, now)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := GrantKey(fork.Version, g, w.m1); err != nil {
		t.Fatal(err)
	} else {
		secmem.Wipe(a)
	}
	wiped := wipes(t)
	a, err := GrantKey(real.Version, g, w.m1)
	if !errors.Is(err, ErrSharesCorrupt) || a != nil {
		t.Fatalf("shares of another version: %v", err)
	}
	if len(*wiped) != 1 || !allZero((*wiped)[0]) {
		t.Fatalf("a_v wiped %d times", len(*wiped))
	}
}
