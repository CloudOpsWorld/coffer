package server

import (
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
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
	idx, err := proto.UnmarshalIndex(f.ok(f.sess(f.f2), proto.TypeCoSignEntry, cosignReq(e, id, f.f2)))
	if err != nil || idx.Index != n {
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
