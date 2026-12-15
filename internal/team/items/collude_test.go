package items

import (
	"bytes"
	"errors"
	"testing"

	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/shamir"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// serverView is everything the server stores for one item version at the
// most it ever holds at once: the signed version and W, the epoch-0 def
// and every epoch-0 record, the approvals of a complete grant and of a
// pending one (with the shares sealed to their grantees), and a re-share
// in progress: the epoch-1 def, every frozen sender's sub-shares and the
// records of the new holders who have posted.
type serverView struct {
	ver      Version
	w        []byte
	def0     ShareDef
	recs0    []wire.Signed
	def1     ShareDef
	subs     []wire.Signed
	recs1    []wire.Signed
	approved []wire.Signed // a complete grant to m1
	pending  []wire.Signed // a pending grant to m2 (k−1 approvals)
}

// colludeSetup: "ops" with admins ta1, ta2, sa and d and policy k; version
// 1; a complete grant of k approvals to m1 and a pending one of k−1 to m2;
// then e becomes an admin (k kept) and the re-share to epoch 1 runs until
// every new holder but the last has posted. It returns the state after
// e's promotion, the server's view and the holders of epoch 1 (the four
// admins of epoch 0, then e).
func colludeSetup(t *testing.T, k uint8) (*world, *teamlog.State, serverView, []*identity.Identity) {
	t.Helper()
	w, st, five := k2World(t, k)
	old, e := five[:4], five[4]
	st0 := st.Clone()
	delete(st0.Scopes[testScope], kid(e)) // e is not an admin yet
	pubs := make([]identity.Public, len(old))
	for i, id := range old {
		pubs[i] = id.Public()
	}
	b, err := NewVersion(testTeam, testItem, testScope, 1, TierStandard, []byte("held by k"), k, pubs, w.sa)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcceptVersion(st0, b.Signed, b.Def, b.Shares, nil, nil, now); err != nil {
		t.Fatal(err)
	}
	sv := serverView{ver: b.Version, w: b.Version.W, def0: b.Def, recs0: b.Shares}
	nb, na := now.Unix()-60, now.Unix()+3600
	for i, id := range old[:k] {
		sv.approved = append(sv.approved, approve(t, b, id, w.m1.Public(), Approval{RequestID: [16]byte{1}, NotBefore: nb, NotAfter: na, Rights: RightsUse}))
		if i < int(k)-1 {
			sv.pending = append(sv.pending, approve(t, b, id, w.m2.Public(), Approval{RequestID: [16]byte{2}, NotBefore: nb, NotAfter: na, Rights: RightsUse}))
		}
	}
	if _, err := ValidGrant(st0, b.Version, sv.approved, now); err != nil {
		t.Fatalf("the complete grant: %v", err)
	}

	r := &reshare{w: w, b: b, vh: VersionHash(b.Signed), st2: st, from: b.Def, old: old, new: five, byKey: map[[32]byte]*identity.Identity{}}
	for _, id := range five {
		r.byKey[kid(id)] = id
	}
	if r.to, err = DefFor(st, b.Version, r.vh, 1); err != nil {
		t.Fatal(err)
	}
	sv.def1 = r.to
	senders := old[:k]
	var lists [][]wire.Signed
	for _, s := range senders {
		l := r.send(t, s, r.to)
		lists = append(lists, l)
		sv.subs = append(sv.subs, l...)
	}
	for _, id := range five[:4] {
		sub := r.subsFor(t, r.to, id, lists...)
		s, err := DeriveShare(b.Version, r.from, r.to, sub, id)
		if err != nil {
			t.Fatal(err)
		}
		sv.recs1 = append(sv.recs1, s)
	}
	return w, st, sv, five
}

// loot is every secret the colluding admin id can open from the server's
// view: its own epoch-0 and epoch-1 shares (the latter from its record,
// or derived from the sub-shares addressed to it, as its agent would),
// and nothing else. It fails the test if anything else opens: another
// holder's record, a sub-share addressed to someone else, or a share
// sealed to a grantee.
func loot(t *testing.T, sv serverView, id *identity.Identity) [][]byte {
	t.Helper()
	me := kid(id)
	var out [][]byte
	keep := func(s []byte) { t.Cleanup(func() { secmem.Wipe(s) }); out = append(out, s) }
	for _, sr := range sv.recs0 {
		rec, err := UnmarshalShareRecord(sr.Body)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ShareOf(sv.ver, sv.def0, rec, id)
		if (err == nil) != (rec.Holder == me) {
			t.Fatalf("epoch-0 record of %x opened by %x: %v", rec.Holder[:4], me[:4], err)
		}
		if err == nil {
			keep(s)
		}
	}
	posted := false
	for _, sr := range sv.recs1 {
		rec, err := UnmarshalShareRecord(sr.Body)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ShareOf(sv.ver, sv.def1, rec, id)
		if (err == nil) != (rec.Holder == me) {
			t.Fatalf("epoch-1 record of %x opened by %x: %v", rec.Holder[:4], me[:4], err)
		}
		if err == nil {
			posted = true
			keep(s)
		}
	}
	ctx := sv.ver.context()
	var mine []SubShare
	for _, sg := range sv.subs {
		ss, err := UnmarshalSubShare(sg.Body)
		if err != nil {
			t.Fatal(err)
		}
		y, err := id.Open(subShareSealInfo(ctx, ss.FromEpoch, ss.ToEpoch, ss.Sender, ss.Recipient), ss.Sealed)
		if (err == nil) != (ss.Recipient == me) {
			t.Fatalf("a sub-share for %x opened by %x: %v", ss.Recipient[:4], me[:4], err)
		}
		if err == nil {
			secmem.Wipe(y)
			mine = append(mine, ss)
		}
	}
	if !posted && len(mine) > 0 {
		// The last new holder derives its share from the sub-shares the
		// server holds for it.
		sr, err := DeriveShare(sv.ver, sv.def0, sv.def1, mine, id)
		if err != nil {
			t.Fatal(err)
		}
		rec, _ := UnmarshalShareRecord(sr.Body)
		s, err := ShareOf(sv.ver, sv.def1, rec, id)
		if err != nil {
			t.Fatal(err)
		}
		keep(s)
	}
	for _, list := range [][]wire.Signed{sv.approved, sv.pending} {
		for _, sa := range list {
			app, err := UnmarshalApproval(sa.Body)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := GranteeShare(sv.ver, app, id); err == nil {
				t.Fatalf("%x opened a share sealed to the grantee", me[:4])
			}
		}
	}
	return out
}

// TestServerPlusOneAdmin: the harness is the server's storage (every W
// and every record, sub-share and approval it holds) plus one admin's
// identity, for each admin in turn, the new holder of the re-share in
// progress included. With k = 1 the colluders open: every share of a
// degree-0 sharing is a_v, so §6.3's protection against the server plus
// one admin does not hold at k = 1 (spec §6.5: k = 1 is the default for
// standard and sensitive). With k ≥ 2 nothing they hold opens, alone or
// combined, with W. The server also cannot steer honest senders to a
// sharing the colluder alone holds: CheckJob refuses every such def.
func TestServerPlusOneAdmin(t *testing.T) {
	for _, k := range []uint8{1, 2, 3} {
		t.Run(string(rune('0'+k)), func(t *testing.T) {
			w, st, sv, five := colludeSetup(t, k)
			for _, id := range five {
				shares := loot(t, sv, id)
				want := 1 // its epoch-1 share
				if kid(id) != kid(five[4]) {
					want = 2 // and its epoch-0 share
				}
				if len(shares) != want {
					t.Fatalf("%d shares looted, want %d", len(shares), want)
				}
				opened := false
				for _, set := range [][][]byte{shares[:1], shares[len(shares)-1:], shares} {
					if len(set) == 2 && set[0][0] == set[1][0] {
						continue // one x in both epochs: Combine refuses the pair
					}
					a, err := shamir.Combine(set)
					if err != nil {
						t.Fatal(err)
					}
					got, err := OpenVersion(sv.ver, a, sv.w)
					secmem.Wipe(a)
					if err == nil {
						if !bytes.Equal(got, []byte("held by k")) {
							t.Fatal("opened to the wrong content")
						}
						opened = true
					}
				}
				if opened != (k == 1) {
					t.Fatalf("k %d: the server and admin %x opened: %v", k, kid(id), opened)
				}
			}
			colludeJobs(t, w, st, sv)
		})
	}
}

// colludeJobs: a re-share job the server lists to steer the senders'
// sub-shares to the colluder sa alone, or with a lower K, or to a holder
// who is not an admin, fails CheckJob on the verified state st (the
// honest sender then sends nothing). A lower K is refused before the def
// is compared (teamlog.ErrNeedsKeyCheck: a re-share never lowers K).
func colludeJobs(t *testing.T, w *world, st *teamlog.State, sv serverView) {
	t.Helper()
	vh := versionHashOf(sv.ver.Marshal())
	honest, err := DefFor(st, sv.ver, vh, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckJob(st, sv.ver, vh, sv.def0, honest); err != nil {
		t.Fatalf("the honest job: %v", err)
	}
	jobs := map[string]ShareDef{}
	alone := honest
	alone.K, alone.Holders = 1, []Holder{{Key: kid(w.sa), X: 1}}
	jobs["the colluder alone"] = alone
	if honest.K > 1 {
		lower := honest
		lower.K--
		jobs["a lower K"] = lower
	}
	foreign := honest
	foreign.Holders = append([]Holder(nil), honest.Holders...)
	foreign.Holders[len(foreign.Holders)-1].Key = [32]byte{0xff, 0xff, 0xff, 0xff} // sorts last; nobody's key
	jobs["a stranger as holder"] = foreign
	for name, to := range jobs {
		err := CheckJob(st, sv.ver, vh, sv.def0, to)
		if !errors.Is(err, ErrBadVersion) && !errors.Is(err, ErrNotAdmin) && !errors.Is(err, teamlog.ErrNeedsKeyCheck) {
			t.Fatalf("a job to %s: %v", name, err)
		}
	}
}
