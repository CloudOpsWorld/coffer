package items

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"

	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/shamir"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// pubsOf is the recipients map NewSubShares takes.
func pubsOf(ids ...*identity.Identity) map[[32]byte]identity.Public {
	m := make(map[[32]byte]identity.Public, len(ids))
	for _, id := range ids {
		m[kid(id)] = id.Public()
	}
	return m
}

// reshare is a version of the world's item and a re-share job for it.
type reshare struct {
	w        *world
	b        Built
	vh       [32]byte
	st2      *teamlog.State // the state after the change
	from, to ShareDef
	old, new []*identity.Identity // holders of from and of to
	byKey    map[[32]byte]*identity.Identity
}

// reshareAddD: version 1 with k = 2 over {ta1, ta2, sa}; then D becomes a
// scope admin and k is raised to 3, so epoch 1 has 4 holders.
func reshareAddD(t testing.TB) *reshare {
	t.Helper()
	w := newWorld(t)
	b := w.versionK(t, 1, TierStandard, []byte("re-shared secret"), 2)
	d := newID(t)
	st2 := withPolicy(w.st, TierStandard, teamlog.Policy{K: 3})
	st2.Members[kid(d)] = teamlog.Member{Public: d.Public(), Name: "d", Scopes: []string{testScope}}
	st2.Scopes[testScope][kid(d)] = true
	if w.st.Scopes[testScope][kid(d)] {
		t.Fatal("withPolicy shares the scope map")
	}
	r := &reshare{w: w, b: b, vh: VersionHash(b.Signed), st2: st2, from: b.Def,
		old: []*identity.Identity{w.ta1, w.ta2, w.sa}, new: []*identity.Identity{w.ta1, w.ta2, w.sa, d}}
	r.byKey = map[[32]byte]*identity.Identity{}
	for _, id := range r.new {
		r.byKey[kid(id)] = id
	}
	to, err := DefFor(st2, b.Version, r.vh, 1)
	if err != nil {
		t.Fatal(err)
	}
	if to.K != 3 || len(to.Holders) != 4 {
		t.Fatalf("to def %+v", to)
	}
	r.to = to
	return r
}

// send is sender's sub-shares of the job (from an epoch-0 record).
func (r *reshare) send(t testing.TB, sender *identity.Identity, to ShareDef) []wire.Signed {
	t.Helper()
	subs, err := NewSubShares(r.b.Version, r.from, recOf(r.b, sender), to, sender, pubsOf(r.new...))
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != len(to.Holders) {
		t.Fatalf("%d sub-shares for %d holders", len(subs), len(to.Holders))
	}
	return subs
}

// subsFor verifies every signed sub-share (each against its signer's key)
// and returns those addressed to recipient.
func (r *reshare) subsFor(t testing.TB, to ShareDef, recipient *identity.Identity, signed ...[]wire.Signed) []SubShare {
	t.Helper()
	var out []SubShare
	for _, list := range signed {
		for _, s := range list {
			ss, err := VerifySubShare(testTeam, s, r.from, to, r.byKey[s.Signer].Public().Sign)
			if err != nil {
				t.Fatalf("verify sub-share: %v", err)
			}
			if ss.Recipient == kid(recipient) {
				out = append(out, ss)
			}
		}
	}
	return out
}

// derive runs DeriveShare for id and checks the record: it verifies as a
// holder-signed record of to, names senders, and ShareOf opens it.
func (r *reshare) derive(t testing.TB, id *identity.Identity, subs []SubShare, senders ...*identity.Identity) (ShareRecord, []byte) {
	t.Helper()
	s, err := DeriveShare(r.b.Version, r.from, r.to, subs, id)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	rec, err := VerifyShareRecord(testTeam, s, r.to, id.Public().Sign, r.b.Version.Author)
	if err != nil {
		t.Fatalf("derived record: %v", err)
	}
	var ids [][32]byte
	for _, sd := range senders {
		ids = append(ids, kid(sd))
	}
	if rec.Senders != SendersHash(ids) || rec.Epoch != r.to.Epoch || rec.DefHash != r.to.Hash() || rec.Holder != kid(id) {
		t.Fatalf("derived record fields %+v", rec)
	}
	share, err := ShareOf(r.b.Version, r.to, rec, id)
	if err != nil {
		t.Fatalf("share of the derived record: %v", err)
	}
	t.Cleanup(func() { secmem.Wipe(share) })
	return rec, share
}

func openWithShares(ver Version, shares ...[]byte) error {
	a, err := shamir.Combine(shares)
	if err != nil {
		return err
	}
	defer secmem.Wipe(a)
	_, err = OpenVersion(ver, a, ver.W)
	return err
}

// TestReshareEndToEndItems: A and B (2 of the 3 old holders, k 2) re-share
// to 4 holders with k 3; any 3 new shares open the version, 2 do not, and
// 2 old shares mixed with 1 new one give ErrSharesCorrupt.
func TestReshareEndToEndItems(t *testing.T) {
	r := reshareAddD(t)
	if err := CheckJob(r.st2, r.b.Version, r.vh, r.from, r.to); err != nil {
		t.Fatalf("check job: %v", err)
	}
	a, b := r.old[0], r.old[1]
	fromA, fromB := r.send(t, a, r.to), r.send(t, b, r.to)
	newShares := make([][]byte, len(r.new))
	for i, id := range r.new {
		_, newShares[i] = r.derive(t, id, r.subsFor(t, r.to, id, fromA, fromB), a, b)
	}
	subsets(4, 3, func(set []int) {
		var sh [][]byte
		for _, i := range set {
			sh = append(sh, newShares[i])
		}
		if err := openWithShares(r.b.Version, sh...); err != nil {
			t.Fatalf("new shares %v: %v", set, err)
		}
	})
	subsets(4, 2, func(set []int) {
		if err := openWithShares(r.b.Version, newShares[set[0]], newShares[set[1]]); !errors.Is(err, ErrSharesCorrupt) {
			t.Fatalf("2 new shares %v: %v, want ErrSharesCorrupt", set, err)
		}
	})
	oldShares := make([][]byte, len(r.old))
	for i, id := range r.old {
		s, err := shareOf(r.b, id)
		if err != nil {
			t.Fatal(err)
		}
		defer secmem.Wipe(s)
		oldShares[i] = s
	}
	mixes := 0
	subsets(3, 2, func(pair []int) {
		o1, o2 := oldShares[pair[0]], oldShares[pair[1]]
		for _, n := range newShares {
			if n[0] == o1[0] || n[0] == o2[0] {
				continue // distinct x's only (PF-14)
			}
			mixes++
			if err := openWithShares(r.b.Version, o1, o2, n); !errors.Is(err, ErrSharesCorrupt) {
				t.Fatalf("old %v + new x %d: %v, want ErrSharesCorrupt", pair, n[0], err)
			}
		}
	})
	if mixes == 0 {
		t.Fatal("no mix of distinct x's was tried")
	}
}

// TestReshareK1: k 1 over {A, B}, adding C: A's sub-shares alone make every
// new share, and each new y is a_v.
func TestReshareK1(t *testing.T) {
	w := newWorld(t)
	st := w.st.Clone()
	delete(st.TeamAdmins, kid(w.ta2)) // "ops" has admins {ta1, sa}
	b, err := NewVersion(testTeam, testItem, testScope, 1, TierStandard, []byte("k1"), 1,
		[]identity.Public{w.ta1.Public(), w.sa.Public()}, w.sa)
	if err != nil {
		t.Fatal(err)
	}
	vh := VersionHash(b.Signed)
	if want, err := DefFor(st, b.Version, vh, 0); err != nil || !bytes.Equal(want.Marshal(), b.Def.Marshal()) {
		t.Fatalf("epoch 0 is not the 2-admin def: %v", err)
	}
	to, err := DefFor(w.st, b.Version, vh, 1) // ta2 is back: 3 holders, k 1
	if err != nil || to.K != 1 || len(to.Holders) != 3 {
		t.Fatalf("to def %+v %v", to, err)
	}
	r := &reshare{w: w, b: b, vh: vh, st2: w.st, from: b.Def, to: to,
		old: []*identity.Identity{w.ta1, w.sa}, new: []*identity.Identity{w.ta1, w.ta2, w.sa}}
	r.byKey = map[[32]byte]*identity.Identity{kid(w.ta1): w.ta1, kid(w.ta2): w.ta2, kid(w.sa): w.sa}
	if err := CheckJob(w.st, b.Version, vh, b.Def, to); err != nil {
		t.Fatal(err)
	}
	av, err := shareOf(b, w.ta1)
	if err != nil {
		t.Fatal(err)
	}
	defer secmem.Wipe(av)
	fromA := r.send(t, w.ta1, to)
	for _, id := range r.new {
		_, share := r.derive(t, id, r.subsFor(t, to, id, fromA), w.ta1)
		if !bytes.Equal(share[1:], av[1:]) {
			t.Fatalf("%x: derived y is not a_v", kid(id))
		}
		if err := openWithShares(b.Version, share); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCheckJobRefuses: a to def that is not the state's DefFor for its
// epoch, or that is not after from, or of another version.
func TestCheckJobRefuses(t *testing.T) {
	r := reshareAddD(t)
	ver := r.b.Version

	stE := r.st2.Clone()
	e := newID(t)
	stE.Members[kid(e)] = teamlog.Member{Public: e.Public(), Name: "e", Scopes: []string{testScope}}
	stE.Scopes[testScope][kid(e)] = true
	withE, err := DefFor(stE, ver, r.vh, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckJob(r.st2, ver, r.vh, r.from, withE); !errors.Is(err, ErrNotAdmin) {
		t.Errorf("a holder not in the state: %v", err)
	}

	wrongK := r.to
	wrongK.K = 2
	lower := r.to
	lower.Epoch = 0
	fromLater := r.from
	fromLater.Epoch = 2
	otherHash, err := DefFor(r.st2, ver, [32]byte{9}, 1)
	if err != nil {
		t.Fatal(err)
	}
	fromOther := r.from
	fromOther.VersionHash = [32]byte{9}
	cases := []struct {
		name     string
		vh       [32]byte
		from, to ShareDef
	}{
		{"wrong K", r.vh, r.from, wrongK},
		{"same epoch", r.vh, r.from, lower},
		{"lower epoch", r.vh, fromLater, r.to},
		{"to of another version hash", r.vh, r.from, otherHash},
		{"from of another version hash", r.vh, fromOther, r.to},
		{"hash not of ver", [32]byte{9}, fromOther, otherHash},
	}
	for _, c := range cases {
		if err := CheckJob(r.st2, ver, c.vh, c.from, c.to); !errors.Is(err, ErrBadVersion) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if err := CheckJob(nil, ver, r.vh, r.from, r.to); err == nil {
		t.Error("nil state accepted")
	}
}

// TestDeriveRefuses: DeriveShare takes exactly K_old sub-shares from
// distinct from holders, all to the caller at its x in to, of one job.
func TestDeriveRefuses(t *testing.T) {
	r := reshareAddD(t)
	a, b, c := r.old[0], r.old[1], r.old[2]
	me := c
	fromA, fromB, fromC := r.send(t, a, r.to), r.send(t, b, r.to), r.send(t, c, r.to)
	subA := r.subsFor(t, r.to, me, fromA)[0]
	subB := r.subsFor(t, r.to, me, fromB)[0]
	subC := r.subsFor(t, r.to, me, fromC)[0]
	other := r.subsFor(t, r.to, a, fromB)[0]

	notSender := subB
	notSender.Sender, notSender.SenderX = kid(r.new[3]), 4
	wrongX := subB
	wrongX.SenderX = subA.SenderX
	myWrongX := subB
	myWrongX.RecipientX++

	to2, err := DefFor(r.st2, r.b.Version, r.vh, 2)
	if err != nil {
		t.Fatal(err)
	}
	mixed := r.subsFor(t, to2, me, r.send(t, b, to2))[0]

	cases := map[string][]SubShare{
		"none":                 nil,
		"too few":              {subA},
		"too many":             {subA, subB, subC},
		"duplicate sender":     {subA, subA},
		"sender not in from":   {subA, notSender},
		"sender at another x":  {subA, wrongX},
		"for another holder":   {subA, other},
		"at another x of mine": {subA, myWrongX},
		"mixed ToDef":          {subA, mixed},
	}
	for name, subs := range cases {
		if _, err := DeriveShare(r.b.Version, r.from, r.to, subs, me); !errors.Is(err, ErrBadVersion) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A sub-share whose sealed y is not to me does not open.
	swapped := subB
	swapped.Sealed = other.Sealed
	if _, err := DeriveShare(r.b.Version, r.from, r.to, []SubShare{subA, swapped}, me); !errors.Is(err, ErrOpen) ||
		!strings.Contains(err.Error(), fmt.Sprintf("from sender %x", swapped.Sender[:8])) {
		t.Errorf("sealed to another holder: %v (want ErrOpen naming the sender, final review T6 m-1)", err)
	}
	// A caller that is not a holder of to.
	if _, err := DeriveShare(r.b.Version, r.from, r.to, []SubShare{subA, subB}, r.w.m1); !errors.Is(err, ErrBadVersion) {
		t.Errorf("not a holder: %v", err)
	}
	// The honest pair derives.
	if _, err := DeriveShare(r.b.Version, r.from, r.to, []SubShare{subB, subA}, me); err != nil {
		t.Fatalf("honest derive: %v", err)
	}
}

// TestNewSubSharesRefuses: the sender must hold its record in from, and
// every holder of to needs its own public key.
func TestNewSubSharesRefuses(t *testing.T) {
	r := reshareAddD(t)
	a := r.old[0]
	if _, err := NewSubShares(r.b.Version, r.from, recOf(r.b, r.w.ta2), r.to, a, pubsOf(r.new...)); !errors.Is(err, ErrOpen) {
		t.Errorf("another holder's record: %v", err)
	}
	missing := pubsOf(r.new[:3]...)
	if _, err := NewSubShares(r.b.Version, r.from, recOf(r.b, a), r.to, a, missing); !errors.Is(err, ErrBadVersion) {
		t.Errorf("a missing recipient: %v", err)
	}
	wrong := pubsOf(r.new...)
	wrong[kid(r.new[3])] = r.w.m1.Public()
	if _, err := NewSubShares(r.b.Version, r.from, recOf(r.b, a), r.to, a, wrong); !errors.Is(err, ErrBadVersion) {
		t.Errorf("a recipient under another key: %v", err)
	}
	same := r.to
	same.Epoch = 0
	if _, err := NewSubShares(r.b.Version, r.from, recOf(r.b, a), same, a, pubsOf(r.new...)); !errors.Is(err, ErrBadVersion) {
		t.Errorf("to not after from: %v", err)
	}
}

// TestReshareNeverLowersK (final review I-1 b): a job whose to.K is below
// from.K is refused by CheckJob, NewSubShares, VerifySubShare and
// DeriveShare, even when to is exactly the def a verified state with a
// lower policy k gives. With to.K = 1 every sub-share would be its
// sender's whole share, so every new holder would end up holding a_v.
func TestReshareNeverLowersK(t *testing.T) {
	w := newWorld(t)
	b := w.versionK(t, 1, TierStandard, []byte("k2 secret"), 2)
	vh := VersionHash(b.Signed)
	low := withPolicy(w.st, TierStandard, teamlog.Policy{K: 1})
	to, err := DefFor(low, b.Version, vh, 1)
	if err != nil || to.K != 1 || b.Def.K != 2 {
		t.Fatalf("defs: from K %d, to %+v, %v", b.Def.K, to, err)
	}
	if err := CheckJob(low, b.Version, vh, b.Def, to); !errors.Is(err, teamlog.ErrNeedsKeyCheck) {
		t.Errorf("CheckJob: %v", err)
	}
	recips := pubsOf(w.ta1, w.ta2, w.sa)
	if _, err := NewSubShares(b.Version, b.Def, recOf(b, w.ta1), to, w.ta1, recips); !errors.Is(err, teamlog.ErrNeedsKeyCheck) {
		t.Errorf("NewSubShares: %v", err)
	}
	// A recipient refuses any sub-share offered for the lower job (here
	// one made for the K 2 job), before it looks at the sub-share.
	same := to
	same.K = 2
	subs, err := NewSubShares(b.Version, b.Def, recOf(b, w.ta1), same, w.ta1, recips)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySubShare(testTeam, subs[0], b.Def, to, w.ta1.Public().Sign); !errors.Is(err, teamlog.ErrNeedsKeyCheck) {
		t.Errorf("VerifySubShare: %v", err)
	}
	if _, err := DeriveShare(b.Version, b.Def, to, nil, w.ta1); !errors.Is(err, teamlog.ErrNeedsKeyCheck) {
		t.Errorf("DeriveShare: %v", err)
	}
	// Keeping K, or raising it, is accepted.
	for _, k := range []uint8{2, 3} {
		st := withPolicy(w.st, TierStandard, teamlog.Policy{K: k})
		if err := CheckJob(st, b.Version, vh, b.Def, mustDef(t, st, b.Version, vh, 1)); err != nil {
			t.Errorf("K 2 to %d: %v", k, err)
		}
	}
}

func mustDef(t testing.TB, st *teamlog.State, ver Version, vh [32]byte, epoch uint32) ShareDef {
	t.Helper()
	d, err := DefFor(st, ver, vh, epoch)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestVerifySubShareSigner: a sub-share is accepted only signed by its
// Sender, checked with the Sender's key.
func TestVerifySubShareSigner(t *testing.T) {
	r := reshareAddD(t)
	a, b := r.old[0], r.old[1]
	s := r.send(t, a, r.to)[0]
	if _, err := VerifySubShare(testTeam, s, r.from, r.to, a.Public().Sign); err != nil {
		t.Fatalf("honest: %v", err)
	}
	if _, err := VerifySubShare(testTeam, s, r.from, r.to, b.Public().Sign); !errors.Is(err, ErrBadVersion) {
		t.Errorf("checked with another key: %v", err)
	}
	resigned := wire.Sign(b.Sign, DomainSubShare, s.Body) // B signs A's sub-share
	for _, pub := range []*identity.Identity{a, b} {
		if _, err := VerifySubShare(testTeam, resigned, r.from, r.to, pub.Public().Sign); !errors.Is(err, ErrBadVersion) {
			t.Errorf("signed by B as A, key of %x: %v", kid(pub), err)
		}
	}
	tampered := s
	tampered.Body = bytes.Clone(s.Body)
	tampered.Body[len(tampered.Body)-1] ^= 1
	if _, err := VerifySubShare(testTeam, tampered, r.from, r.to, a.Public().Sign); !errors.Is(err, ErrBadVersion) {
		t.Errorf("tampered: %v", err)
	}
	asShare := wire.Sign(a.Sign, DomainShare, s.Body)
	if _, err := VerifySubShare(testTeam, asShare, r.from, r.to, a.Public().Sign); !errors.Is(err, ErrBadVersion) {
		t.Errorf("another domain: %v", err)
	}
	if _, err := VerifySubShare([16]byte{9}, s, r.from, r.to, a.Public().Sign); !errors.Is(err, ErrBadVersion) {
		t.Errorf("another team: %v", err)
	}
	to2, err := DefFor(r.st2, r.b.Version, r.vh, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySubShare(testTeam, s, r.from, to2, a.Public().Sign); !errors.Is(err, ErrBadVersion) {
		t.Errorf("another to def: %v", err)
	}
}

// badSubShares are A's sub-shares of the job with a random y, correctly
// sealed and signed (a malicious sender, P2-17).
func (r *reshare) badSubShares(t testing.TB, sender *identity.Identity) []wire.Signed {
	t.Helper()
	rec := recOf(r.b, sender)
	ctx := r.b.Version.context()
	var out []wire.Signed
	for _, h := range r.to.Holders {
		y := make([]byte, 32)
		if _, err := rand.Read(y); err != nil {
			t.Fatal(err)
		}
		sealed, err := identity.SealTo(r.byKey[h.Key].Public().Enc, subShareSealInfo(ctx, r.from.Epoch, r.to.Epoch, rec.Holder, h.Key), y)
		if err != nil {
			t.Fatal(err)
		}
		ss := SubShare{TeamID: testTeam, ItemID: testItem, V: r.b.Version.V, FromEpoch: r.from.Epoch, ToEpoch: r.to.Epoch,
			FromDef: r.from.Hash(), ToDef: r.to.Hash(), Sender: rec.Holder, SenderX: rec.X, Recipient: h.Key, RecipientX: h.X, Sealed: sealed}
		out = append(out, wire.Sign(sender.Sign, DomainSubShare, ss.Marshal()))
	}
	return out
}

// TestBadSubShareDetected (P2-17): A's random sub-shares derive without an
// error, every 3 new shares then give ErrSharesCorrupt, each bad sub-share
// verifies to A, and every derived record names {A, B}.
func TestBadSubShareDetected(t *testing.T) {
	r := reshareAddD(t)
	a, b := r.old[0], r.old[1]
	fromA, fromB := r.badSubShares(t, a), r.send(t, b, r.to)
	for _, s := range fromA {
		ss, err := VerifySubShare(testTeam, s, r.from, r.to, a.Public().Sign)
		if err != nil || ss.Sender != kid(a) || s.Signer != kid(a) {
			t.Fatalf("bad sub-share does not verify to A: %v", err)
		}
	}
	want := SendersHash([][32]byte{kid(b), kid(a)})
	if want != SendersHash([][32]byte{kid(a), kid(b)}) {
		t.Fatal("SendersHash depends on the order")
	}
	newShares := make([][]byte, len(r.new))
	for i, id := range r.new {
		var rec ShareRecord
		rec, newShares[i] = r.derive(t, id, r.subsFor(t, r.to, id, fromA, fromB), a, b)
		if rec.Senders != want {
			t.Fatal("the record does not name A and B")
		}
	}
	subsets(4, 3, func(set []int) {
		var sh [][]byte
		for _, i := range set {
			sh = append(sh, newShares[i])
		}
		if err := openWithShares(r.b.Version, sh...); !errors.Is(err, ErrSharesCorrupt) {
			t.Fatalf("new shares %v: %v, want ErrSharesCorrupt", set, err)
		}
	})
}

// TestSendersHash: sorted ids under its own label; another set differs.
func TestSendersHash(t *testing.T) {
	x, y := [32]byte{1}, [32]byte{2}
	in := [][32]byte{y, x}
	h := SendersHash(in)
	if in[0] != y {
		t.Fatal("SendersHash sorted the caller's slice")
	}
	if h != SendersHash([][32]byte{x, y}) || h == SendersHash([][32]byte{x}) || h == ([32]byte{}) {
		t.Fatal("SendersHash")
	}
}

// TestGrantBindsEpoch: a grant approved on epoch 1's records binds to
// epoch 1's def (CheckGrantDef) and opens; it is refused against epoch 0's
// def, and a grant of epoch 0 is refused against epoch 1's.
func TestGrantBindsEpoch(t *testing.T) {
	r := reshareAddD(t)
	a, b := r.old[0], r.old[1]
	fromA, fromB := r.send(t, a, r.to), r.send(t, b, r.to)
	recs := map[[32]byte]ShareRecord{}
	for _, id := range r.new {
		rec, _ := r.derive(t, id, r.subsFor(t, r.to, id, fromA, fromB), a, b)
		recs[kid(id)] = rec
	}
	ver, grantee := r.b.Version, r.w.m1.Public()
	base := Approval{RequestID: [16]byte{4}, NotBefore: now.Unix() - 60, NotAfter: now.Unix() + 3600, Rights: RightsUse}

	var apps1 []wire.Signed
	for _, id := range r.old { // 3 approvals: K 3 and policy k 3
		s, err := Approve(ver, r.to, recs[kid(id)], id, grantee, base)
		if err != nil {
			t.Fatal(err)
		}
		apps1 = append(apps1, s)
	}
	g1, err := ValidGrant(r.st2, ver, apps1, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckGrantDef(ver, r.to, g1); err != nil {
		t.Fatalf("epoch 1 grant on epoch 1 def: %v", err)
	}
	openWith(t, ver, g1, r.w.m1, "re-shared secret")
	if err := CheckGrantDef(ver, r.from, g1); !errors.Is(err, ErrMismatch) {
		t.Fatalf("epoch 1 grant on epoch 0 def: %v", err)
	}

	apps0 := []wire.Signed{approve(t, r.b, a, grantee, base), approve(t, r.b, b, grantee, base)}
	g0, err := ValidGrant(r.w.st, ver, apps0, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckGrantDef(ver, r.from, g0); err != nil {
		t.Fatalf("epoch 0 grant on epoch 0 def: %v", err)
	}
	if err := CheckGrantDef(ver, r.to, g0); !errors.Is(err, ErrMismatch) {
		t.Fatalf("epoch 0 grant on epoch 1 def: %v", err)
	}
}

// TestSubShareCanonical: a sub-share body round-trips, and the decoder
// refuses zero x's, a to epoch not after from, a wrong sealed size and a
// trailing byte.
func TestSubShareCanonical(t *testing.T) {
	r := reshareAddD(t)
	s := r.send(t, r.old[0], r.to)[0]
	if len(s.Marshal()) > MaxSignedSubShare {
		t.Fatalf("signed sub-share of %d bytes over MaxSignedSubShare %d", len(s.Marshal()), MaxSignedSubShare)
	}
	ss, err := UnmarshalSubShare(s.Body)
	if err != nil || !bytes.Equal(ss.Marshal(), s.Body) {
		t.Fatalf("round trip: %v", err)
	}
	bad := map[string]func(*SubShare){
		"version 0":           func(x *SubShare) { x.V = 0 },
		"sender x 0":          func(x *SubShare) { x.SenderX = 0 },
		"recipient x 0":       func(x *SubShare) { x.RecipientX = 0 },
		"to epoch = from":     func(x *SubShare) { x.ToEpoch = x.FromEpoch },
		"to epoch below from": func(x *SubShare) { x.FromEpoch, x.ToEpoch = 3, 2 },
		"short sealed":        func(x *SubShare) { x.Sealed = x.Sealed[1:] },
		"long sealed":         func(x *SubShare) { x.Sealed = append(bytes.Clone(x.Sealed), 0) },
	}
	for name, f := range bad {
		x := ss
		f(&x)
		if _, err := UnmarshalSubShare(x.Marshal()); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := UnmarshalSubShare(append(bytes.Clone(s.Body), 0)); err == nil {
		t.Error("trailing byte accepted")
	}
}
