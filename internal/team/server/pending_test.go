package server

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// propose builds a scope-create entry signed by proposer alone and posts it.
func (f *fx) proposeScope(proposer *identity.Identity, name string) (teamlog.Entry, [32]byte) {
	f.t.Helper()
	h := f.header()
	h.Proposer = kid(proposer)
	e := mkEntry(teamlog.KindScopeCreate, teamlog.ScopeChange{Header: h, Scope: name}.Marshal(), proposer)
	r, err := proto.UnmarshalHash(f.ok(f.sess(proposer), proto.TypePropose, proto.Blob{Data: e.Marshal()}.Marshal()))
	if err != nil {
		f.t.Fatal(err)
	}
	if r.H != teamlog.EntryHash(e.Kind, e.Body) {
		f.t.Fatal("pending id is not the entry hash")
	}
	return e, r.H
}

func (f *fx) pendingList(id *identity.Identity) proto.PendingList {
	f.t.Helper()
	pl, err := proto.UnmarshalPendingList(f.ok(f.sess(id), proto.TypePending, nil))
	if err != nil {
		f.t.Fatal(err)
	}
	return pl
}

func cosignReq(e teamlog.Entry, id [32]byte, by *identity.Identity) []byte {
	sig := wire.Sign(by.Sign, e.Kind.Domain(), e.Body)
	return proto.CoSignEntry{ID: id, Sig: sig.Sig}.Marshal()
}

// TestProposeCoSign: a pending entry is listed to admins, the proposer
// cannot co-sign it, a second team admin can, and the entry is appended
// once Apply accepts it.
func TestProposeCoSign(t *testing.T) {
	f := newFx(t)
	f.team()
	e, id := f.proposeScope(f.f1, "infra")
	pl := f.pendingList(f.f2)
	if len(pl.Entries) != 1 || string(pl.Entries[0].Entry) != string(e.Marshal()) ||
		pl.Entries[0].Expires != pl.Entries[0].Created+int64(PendingLife/time.Second) {
		t.Fatalf("pending list %+v", pl)
	}
	f.refused(f.sess(f.m1), proto.TypePending, nil, proto.CodeNotAdmin)
	f.refused(f.sess(f.f1), proto.TypeCoSignEntry, cosignReq(e, id, f.f1), proto.CodeSameSigner)
	// Another member's signature, sent by f2, does not verify as f2's.
	f.refused(f.sess(f.f2), proto.TypeCoSignEntry, cosignReq(e, id, f.m1), proto.CodeRefused)
	n := f.s.cur.Seq
	idx, err := proto.UnmarshalCoSignResult(f.ok(f.sess(f.f2), proto.TypeCoSignEntry, cosignReq(e, id, f.f2)))
	if err != nil || idx.Index != n || idx.Have != 2 || idx.Need != 2 {
		t.Fatalf("co-sign index %v %v", idx, err)
	}
	if _, ok := f.s.cur.Scopes["infra"]; !ok {
		t.Fatal("scope not created")
	}
	if len(f.pendingList(f.f1).Entries) != 0 {
		t.Fatal("appended entry still pending")
	}
}

// TestPendingRules: only admins propose, with exactly their own signature
// on an entry built on the current log head.
func TestPendingRules(t *testing.T) {
	f := newFx(t)
	f.team()
	h := f.header()
	h.Proposer = kid(f.m1)
	e := mkEntry(teamlog.KindScopeCreate, teamlog.ScopeChange{Header: h, Scope: "x"}.Marshal(), f.m1)
	f.refused(f.sess(f.m1), proto.TypePropose, proto.Blob{Data: e.Marshal()}.Marshal(), proto.CodeNotAdmin)

	h.Proposer = kid(f.f1)
	two := mkEntry(teamlog.KindScopeCreate, teamlog.ScopeChange{Header: h, Scope: "x"}.Marshal(), f.f1, f.f2)
	f.refused(f.sess(f.f1), proto.TypePropose, proto.Blob{Data: two.Marshal()}.Marshal(), proto.CodeRefused)
	other := mkEntry(teamlog.KindScopeCreate, teamlog.ScopeChange{Header: h, Scope: "x"}.Marshal(), f.f1)
	f.refused(f.sess(f.f2), proto.TypePropose, proto.Blob{Data: other.Marshal()}.Marshal(), proto.CodeRefused)
	old := h
	old.Seq--
	stale := mkEntry(teamlog.KindScopeCreate, teamlog.ScopeChange{Header: old, Scope: "x"}.Marshal(), f.f1)
	f.refused(f.sess(f.f1), proto.TypePropose, proto.Blob{Data: stale.Marshal()}.Marshal(), proto.CodeEntryStale)
}

// TestPendingStaleAndExpired: entries built on one log head are dropped
// when the log moves, and a proposal cannot be co-signed after 7 days.
func TestPendingStaleAndExpired(t *testing.T) {
	f := newFx(t)
	f.team()
	a, ida := f.proposeScope(f.f1, "a")
	b, idb := f.proposeScope(f.f1, "b")
	f.ok(f.sess(f.f2), proto.TypeCoSignEntry, cosignReq(a, ida, f.f2))
	f.refused(f.sess(f.f2), proto.TypeCoSignEntry, cosignReq(b, idb, f.f2), proto.CodeNotFound)
	f.st, _ = teamlog.Apply(f.st, mkEntry(a.Kind, a.Body, f.f1, f.f2))

	c, idc := f.proposeScope(f.f1, "c")
	f.clk.Add(PendingLife)
	if n := len(f.pendingList(f.f2).Entries); n != 0 {
		t.Fatalf("%d pending after expiry", n)
	}
	f.refused(f.sess(f.f2), proto.TypeCoSignEntry, cosignReq(c, idc, f.f2), proto.CodeExpired) // a tombstone until the log moves
	// Gathering both signatures elsewhere does not get round the expiry.
	c2, idc2 := f.proposeScope(f.f1, "d")
	f.clk.Add(PendingLife)
	full := mkEntry(c2.Kind, c2.Body, f.f1, f.f2)
	f.refused(f.sess(f.f2), proto.TypeAppendLog, full.Marshal(), proto.CodeExpired)
	_ = idc2
}

// TestPendingSurvivesRestart: pending entries are on disk.
func TestPendingSurvivesRestart(t *testing.T) {
	f := newFx(t)
	f.team()
	e, id := f.proposeScope(f.f1, "infra")
	f.reopen()
	if pl := f.pendingList(f.f2); len(pl.Entries) != 1 {
		t.Fatalf("pending after restart: %+v", pl)
	}
	f.ok(f.sess(f.f2), proto.TypeCoSignEntry, cosignReq(e, id, f.f2))
}

// TestListItems: a member sees the items of its scopes only.
func TestListItems(t *testing.T) {
	f := newFx(t)
	f.team()
	a := f.putItem([16]byte{1}, "ops", items.TierStandard)
	f.putItem([16]byte{2}, "eng", items.TierSensitive)
	l, err := proto.UnmarshalItemList(f.ok(f.sess(f.m1), proto.TypeListItems, proto.ListItems{}.Marshal()))
	if err != nil || len(l.Items) != 1 || l.Items[0].ItemID != a.Version.ItemID || l.Items[0].Scope != "ops" ||
		l.Items[0].V != 1 || l.Items[0].Tier != uint8(items.TierStandard) || l.Items[0].Author != kid(f.f1) {
		t.Fatalf("member list %+v %v", l, err)
	}
	l, err = proto.UnmarshalItemList(f.ok(f.sess(f.f1), proto.TypeListItems, proto.ListItems{}.Marshal()))
	if err != nil || len(l.Items) != 2 {
		t.Fatalf("admin list %+v %v", l, err)
	}
	l, _ = proto.UnmarshalItemList(f.ok(f.sess(f.f1), proto.TypeListItems, proto.ListItems{After: [16]byte{1}}.Marshal()))
	if len(l.Items) != 1 || l.Items[0].ItemID != ([16]byte{2}) {
		t.Fatalf("list after: %+v", l)
	}
}

// TestPendingExpiryAfterPrune: listing the pending entries after their
// expiry (which used to prune them) does not reopen the door: the fully
// signed entry is still refused as expired.
func TestPendingExpiryAfterPrune(t *testing.T) {
	f := newFx(t)
	f.team()
	e, _ := f.proposeScope(f.f1, "late")
	f.clk.Add(PendingLife)
	if n := len(f.pendingList(f.f2).Entries); n != 0 {
		t.Fatalf("%d pending listed after expiry", n)
	}
	full := mkEntry(e.Kind, e.Body, f.f1, f.f2)
	f.refused(f.sess(f.f2), proto.TypeAppendLog, full.Marshal(), proto.CodeExpired)
	// After restart too.
	f.reopen()
	f.refused(f.sess(f.f2), proto.TypeAppendLog, full.Marshal(), proto.CodeExpired)
}

// TestPendingIneligibleCoSigner: a plain member's co-signature, and a
// scope admin's on a team-admin change, do not append the entry.
func TestPendingIneligibleCoSigner(t *testing.T) {
	f := newFx(t)
	f.team()
	e, id := f.proposeScope(f.f1, "infra")
	if _, perr, _ := call(t, f.s, f.sess(f.m1), proto.TypeCoSignEntry, cosignReq(e, id, f.m1)); perr == nil {
		t.Fatal("a plain member's co-signature appended the entry")
	}
	f.apply(mkEntry(teamlog.KindScopeAdminAdd, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(f.m1)}.Marshal(), f.f1, f.f2))
	h := f.header()
	ta := mkEntry(teamlog.KindTeamAdminAdd, teamlog.TeamAdminChange{Header: h, Key: kid(f.m2)}.Marshal(), f.f1)
	r, err := proto.UnmarshalHash(f.ok(f.sess(f.f1), proto.TypePropose, proto.Blob{Data: ta.Marshal()}.Marshal()))
	if err != nil {
		t.Fatal(err)
	}
	if _, perr, _ := call(t, f.s, f.sess(f.m1), proto.TypeCoSignEntry, cosignReq(ta, r.H, f.m1)); perr == nil {
		t.Fatal("a scope admin's co-signature appended a team-admin change")
	}
	if f.s.cur.TeamAdmins[kid(f.m2)] {
		t.Fatal("m2 became a team admin")
	}
}

// coSignResult is the caller's co-signature of the pending entry id.
func (f *fx) coSignResult(by *identity.Identity, e teamlog.Entry, id [32]byte) proto.CoSignResult {
	f.t.Helper()
	r, err := proto.UnmarshalCoSignResult(f.ok(f.sess(by), proto.TypeCoSignEntry, cosignReq(e, id, by)))
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

// groupAddFx (P3-20, PF3-1): ops with 4 admins (f1, f2, and m1, m2 as
// scope admins), sensitive k = 3, m3 a plain member of eng, the group
// "oncall" in ops, and a pending
// add of m2 to the group proposed by f1, which needs 3 signatures.
func groupAddFx(t *testing.T) (f *fx, g [16]byte, e teamlog.Entry, id [32]byte) {
	f = newFx(t)
	f.team()
	for _, m := range []*identity.Identity{f.m1, f.m2} {
		f.apply(mkEntry(teamlog.KindScopeAdminAdd, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(m)}.Marshal(), f.f1, f.f2))
	}
	f.setPolicy("ops", items.TierSensitive, 3)
	f.addMember(f.m3, "m3", "eng")
	g = [16]byte{0xa0, 1}
	f.apply(mkEntry(teamlog.KindGroupCreate, teamlog.GroupCreate{Header: f.header(), GroupID: g, Scope: "ops", Name: "oncall"}.Marshal(), f.f1, f.f2))
	e = mkEntry(teamlog.KindGroupMembers, teamlog.GroupMembers{Header: f.header(), GroupID: g, Add: [][32]byte{kid(f.m2)}}.Marshal(), f.f1)
	r, err := proto.UnmarshalHash(f.ok(f.sess(f.f1), proto.TypePropose, proto.Blob{Data: e.Marshal()}.Marshal()))
	if err != nil {
		t.Fatal(err)
	}
	return f, g, e, r.H
}

// TestCoSignThree (PF3-1): a group add that needs 3 of 4 admins stays
// pending after the first co-signature, with both signatures; an
// ineligible co-signer and the same admin twice are refused and change
// nothing; the third admin's co-signature appends it, and a witness
// replaying the log accepts the head.
func TestCoSignThree(t *testing.T) {
	f, g, e, id := groupAddFx(t)
	n := f.s.cur.Seq
	sigs := func(want int) {
		t.Helper()
		pl := f.pendingList(f.m1)
		if len(pl.Entries) != 1 {
			t.Fatalf("pending %+v", pl)
		}
		pe, err := teamlog.UnmarshalEntry(pl.Entries[0].Entry)
		if err != nil || len(pe.Sigs) != want || teamlog.EntryHash(pe.Kind, pe.Body) != id {
			t.Fatalf("pending entry: %d signatures, want %d (%v)", len(pe.Sigs), want, err)
		}
	}
	// m3, a plain member of eng, is not an admin of ops.
	f.refused(f.sess(f.m3), proto.TypeCoSignEntry, cosignReq(e, id, f.m3), proto.CodeRefused)
	sigs(1)
	if r := f.coSignResult(f.f2, e, id); r != (proto.CoSignResult{Index: 0, Have: 2, Need: 3}) {
		t.Fatalf("first co-sign: %+v", r)
	}
	if f.s.cur.Seq != n || f.s.st.LogLen() != n {
		t.Fatal("the log moved on a partial co-signature")
	}
	sigs(2)
	// The same co-signer again, and the proposer: refused.
	f.refused(f.sess(f.f2), proto.TypeCoSignEntry, cosignReq(e, id, f.f2), proto.CodeSameSigner)
	f.refused(f.sess(f.f1), proto.TypeCoSignEntry, cosignReq(e, id, f.f1), proto.CodeSameSigner)
	f.refused(f.sess(f.m3), proto.TypeCoSignEntry, cosignReq(e, id, f.m3), proto.CodeRefused)
	sigs(2)
	// The pending entry survives a restart with both signatures.
	f.reopen()
	sigs(2)
	r := f.coSignResult(f.m1, e, id)
	if r != (proto.CoSignResult{Index: n, Have: 3, Need: 3}) || f.s.cur.Seq != n+1 {
		t.Fatalf("third co-sign: %+v (log %d, was %d)", r, f.s.cur.Seq, n)
	}
	if !f.s.cur.InGroup(g, kid(f.m2)) {
		t.Fatal("m2 not added")
	}
	if len(f.pendingList(f.f1).Entries) != 0 {
		t.Fatal("appended entry still pending")
	}
	var err error
	if f.st, err = teamlog.Apply(f.st, mkEntry(e.Kind, e.Body, f.f1, f.f2, f.m1)); err != nil {
		t.Fatal(err)
	}
	if !f.cosign(f.wit) {
		t.Fatal("the witness did not accept the head")
	}
}

// TestCoSignMaxSigs: an entry that already holds MaxSigs signatures
// without passing takes no more (CodeRefused).
func TestCoSignMaxSigs(t *testing.T) {
	f := newFx(t)
	f.team()
	h := f.header()
	body := teamlog.ScopeChange{Header: h, Scope: "x"}.Marshal()
	e := teamlog.Entry{Kind: teamlog.KindScopeCreate, Body: body}
	for i := range teamlog.MaxSigs {
		e.Sigs = append(e.Sigs, wire.Signed{Alg: wire.AlgEd25519, Signer: [32]byte{0xff, byte(i)}, Domain: e.Kind.Domain(), Body: body,
			Sig: make([]byte, 64)})
	}
	id := teamlog.EntryHash(e.Kind, body)
	if err := f.s.st.PutPending(store.PendingEntry{ID: id, Proposer: kid(f.f1), Entry: e.Marshal(), Created: f.clk.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	if perr := f.refused(f.sess(f.f2), proto.TypeCoSignEntry, cosignReq(e, id, f.f2), proto.CodeRefused); !strings.Contains(perr.Msg, "the most an entry can carry") {
		t.Fatalf("refusal %q", perr.Msg)
	}
}

// TestCoSignThreeRefusedWithTwo: the server appends nothing short of the
// rule: the entry with 2 of its 3 signatures, sent fully formed, is
// refused, saying what it lacks.
func TestCoSignThreeRefusedWithTwo(t *testing.T) {
	f, _, e, id := groupAddFx(t)
	f.coSignResult(f.f2, e, id)
	perr := f.refused(f.sess(f.f2), proto.TypeAppendLog, mkEntry(e.Kind, e.Body, f.f1, f.f2).Marshal(), proto.CodeRefused)
	if !strings.Contains(perr.Msg, "needs 3 distinct signers, has 2") {
		t.Fatalf("refusal %q", perr.Msg)
	}
}

// TestCoSignTwoUnchanged (PF3-1): every kind that needs 2 signatures is
// appended at the first co-signature, as before.
func TestCoSignTwoUnchanged(t *testing.T) {
	f := newFx(t)
	f.team()
	g := [16]byte{0xa0, 2}
	w2 := newEd(t)
	run := func(kind teamlog.Kind, build func(h teamlog.Header) []byte) {
		t.Helper()
		h := f.header()
		e := mkEntry(kind, build(h), f.f1)
		r, err := proto.UnmarshalHash(f.ok(f.sess(f.f1), proto.TypePropose, proto.Blob{Data: e.Marshal()}.Marshal()))
		if err != nil {
			t.Fatal(err)
		}
		n := f.s.cur.Seq
		if res := f.coSignResult(f.f2, e, r.H); res != (proto.CoSignResult{Index: n, Have: 2, Need: 2}) || f.s.cur.Seq != n+1 {
			t.Fatalf("%v: %+v", kind, res)
		}
		if f.st, err = teamlog.Apply(f.st, mkEntry(kind, e.Body, f.f1, f.f2)); err != nil {
			t.Fatal(err)
		}
	}
	run(teamlog.KindScopeCreate, func(h teamlog.Header) []byte { return teamlog.ScopeChange{Header: h, Scope: "dev"}.Marshal() })
	run(teamlog.KindScopeDelete, func(h teamlog.Header) []byte { return teamlog.ScopeChange{Header: h, Scope: "dev"}.Marshal() })
	run(teamlog.KindScopeAdminAdd, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: kid(f.m1)}.Marshal()
	})
	run(teamlog.KindScopeAdminRemove, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: kid(f.m1)}.Marshal()
	})
	run(teamlog.KindTeamAdminAdd, func(h teamlog.Header) []byte { return teamlog.TeamAdminChange{Header: h, Key: kid(f.m1)}.Marshal() })
	run(teamlog.KindTeamAdminRemove, func(h teamlog.Header) []byte { return teamlog.TeamAdminChange{Header: h, Key: kid(f.m1)}.Marshal() })
	run(teamlog.KindPolicySet, func(h teamlog.Header) []byte {
		return teamlog.PolicySet{Header: h, Scope: "ops", Tier: uint8(items.TierStandard), K: 1, Ceiling: 3600}.Marshal()
	})
	run(teamlog.KindGroupCreate, func(h teamlog.Header) []byte {
		return teamlog.GroupCreate{Header: h, GroupID: g, Scope: "ops", Name: "oncall"}.Marshal()
	})
	run(teamlog.KindGroupMembers, func(h teamlog.Header) []byte { // an add with the default k
		return teamlog.GroupMembers{Header: h, GroupID: g, Add: [][32]byte{kid(f.m1)}}.Marshal()
	})
	run(teamlog.KindGroupMembers, func(h teamlog.Header) []byte {
		return teamlog.GroupMembers{Header: h, GroupID: g, Remove: [][32]byte{kid(f.m1)}}.Marshal()
	})
	run(teamlog.KindGroupDelete, func(h teamlog.Header) []byte { return teamlog.GroupDelete{Header: h, GroupID: g}.Marshal() })
	f.inviteUsed(f.m3, "ops")
	run(teamlog.KindMemberAdd, func(h teamlog.Header) []byte {
		return teamlog.MemberAdd{Header: h, Member: f.m3.Public(), Name: "m3", Scope: "ops"}.Marshal()
	})
	run(teamlog.KindMemberRemove, func(h teamlog.Header) []byte {
		return teamlog.MemberRemove{Header: h, Key: kid(f.m3), Scope: "ops"}.Marshal()
	})
	run(teamlog.KindNodeSet, func(h teamlog.Header) []byte {
		return teamlog.NodeSet{Header: h, Nodes: []teamlog.Node{{Key: f.node.pub, Role: teamlog.RoleLog, Addr: "127.0.0.1:7001"}}}.Marshal()
	})
	if !f.cosign(f.wit) { // a witness change needs a published head (R17)
		t.Fatal("head")
	}
	run(teamlog.KindWitnessSet, func(h teamlog.Header) []byte {
		return teamlog.WitnessSet{Header: h, Witnesses: []ed25519.PublicKey{f.wit.pub, w2.pub}, Quorum: 1}.Marshal()
	})
}
