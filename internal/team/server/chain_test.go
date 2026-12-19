package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// appendChain appends n records to f's server and returns every leaf of
// its chain.
func (f *fx) appendChain(n int) [][32]byte {
	f.t.Helper()
	for range n {
		i := f.s.ChainLen()
		f.s.AppendChainForTest(chain.Record{Kind: chain.KindVersion, Time: f.clk.Now().Unix(), Scope: "ops", V: i})
	}
	return f.s.st.ChainLeaves()
}

// leavesWith is the chain's leaves now, checked to be want followed by
// alert batch records only (one is written each AlertBatchInterval, so a
// tick past RepublishAfter may add one).
func (f *fx) leavesWith(want [][32]byte) [][32]byte {
	f.t.Helper()
	got := f.s.st.ChainLeaves()
	if len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
		f.t.Fatalf("the chain (%d records) does not start with the %d expected", len(got), len(want))
	}
	for i, r := range f.chainRecs(uint64(len(want))) {
		if r.Kind != chain.KindAlertBatch {
			f.t.Fatalf("record %d after the expected ones is a %s", len(want)+i, r.Kind)
		}
	}
	return got
}

// ChainLen is the number of records in s's chain (tests).
func (s *Server) ChainLen() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uint64(len(s.chainLeaves))
}

// published returns the published head.
func (f *fx) published() *teamlog.CoSigned {
	f.t.Helper()
	hs, err := proto.UnmarshalHeads(f.ok(f.sess(f.f1), proto.TypeGetHead, nil))
	if err != nil {
		f.t.Fatal(err)
	}
	return hs.Published
}

// TestCandidateCarriesChain: the candidate head carries the server's chain
// reference, computed from its records; chain growth alone makes no new
// candidate (P6-3).
func TestCandidateCarriesChain(t *testing.T) {
	f := newFx(t)
	f.team()
	if !f.cosign(f.wit) {
		t.Fatal("first head")
	}
	if p := f.published(); len(p.Head.Chains) != 1 || p.Head.Chains[0] != (chain.Ref{Shard: f.logChain(), Root: merkle.Root(nil)}) {
		t.Fatalf("first head's chains %+v", p.Head.Chains)
	}
	leaves := f.appendChain(3)
	f.s.tick(f.clk.Add(time.Minute))
	if f.s.cand != nil {
		t.Fatal("chain growth alone made a candidate")
	}
	f.s.tick(f.clk.Add(RepublishAfter))
	if f.s.cand == nil {
		t.Fatal("no candidate after RepublishAfter")
	}
	leaves = f.leavesWith(leaves)
	want := chain.Ref{Shard: f.logChain(), Size: uint64(len(leaves)), Root: merkle.Root(leaves)}
	if c := f.s.cand.ch.Head.Chains; len(c) != 1 || c[0] != want {
		t.Fatalf("candidate chains %+v, want %+v", c, want)
	}
	if !f.cosign(f.wit) {
		t.Fatal("candidate not published")
	}
}

// recConn records the request types a witness sends.
type recConn struct {
	*handleConn
	types []uint16
}

func (c *recConn) WriteFrame(typ uint16, body []byte) error {
	c.types = append(c.types, typ)
	return c.handleConn.WriteFrame(typ, body)
}

// stepRec runs one Step of w's witness and returns how many chain proofs
// it asked for.
func (f *fx) stepRec(w edKey) int {
	f.t.Helper()
	wt := f.wits[wire.KeyID(w.pub)]
	c := &recConn{handleConn: &handleConn{s: f.s, ss: newSession(w.pub)}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := wt.Step(ctx, c); err != nil {
		f.t.Fatalf("witness: %v", err)
	}
	n := 0
	for _, typ := range c.types {
		if typ == proto.TypeChainProofs {
			n++
		}
	}
	return n
}

// TestWitnessChainGrows: the chain grows by 2 then 3 records (and the
// alert batches written meanwhile) between candidates;
// the real witness fetches a consistency proof where one exists (not from
// size 0) and co-signs each head.
func TestWitnessChainGrows(t *testing.T) {
	f := newFx(t)
	f.team()
	if !f.cosign(f.wit) {
		t.Fatal("first head")
	}
	for _, c := range []struct {
		add    int
		proofs int
	}{{2, 0}, {3, 1}} {
		leaves := f.appendChain(c.add)
		f.s.tick(f.clk.Add(RepublishAfter))
		leaves = f.leavesWith(leaves)
		if n := f.stepRec(f.wit); n != c.proofs {
			t.Fatalf("size %d: %d chain proof requests, want %d", len(leaves), n, c.proofs)
		}
		p := f.published()
		if want := (chain.Ref{Shard: f.logChain(), Size: uint64(len(leaves)), Root: merkle.Root(leaves)}); len(p.Head.Chains) != 1 || p.Head.Chains[0] != want {
			t.Fatalf("published chains %+v, want %+v", p.Head.Chains, want)
		}
	}
}

// TestChainProofs: a member gets a consistency proof between two sizes of
// the chain, and a record it may read (a version record of its scope it
// fetched; TestChainProofsAccess), not one of its scope it did not; another
// shard, a size past the chain and an old size above the size are not
// found; a stranger may not ask.
func TestChainProofs(t *testing.T) {
	f := newFx(t)
	f.team()
	leaves := f.appendChain(5)
	f.s.AppendChainForTest(chain.Record{Kind: chain.KindFetch, Time: f.clk.Now().Unix(), Actor: kid(f.m1), Scope: "ops", V: 1})
	f.publishChain()
	m := f.sess(f.m1)
	pr, err := proto.UnmarshalChainProofs(f.ok(m, proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: 5, OldSize: 2}.Marshal()))
	if err != nil {
		t.Fatal(err)
	}
	if err := merkle.VerifyConsistency(2, 5, merkle.Root(leaves[:2]), merkle.Root(leaves[:5]), pr.Consistency); err != nil {
		t.Fatal(err)
	}
	if pr, err := proto.UnmarshalChainProofs(f.ok(m, proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: 5}.Marshal())); err != nil || len(pr.Consistency) != 0 {
		t.Fatalf("old size 0: %v %+v", err, pr)
	}
	if pr, err := proto.UnmarshalChainProofs(f.ok(m, proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: 5, Indices: []uint64{1}}.Marshal())); err != nil || len(pr.Records) != 1 {
		t.Fatalf("a version record of the member's scope it fetched: %v %+v", err, pr)
	}
	if pr, err := proto.UnmarshalChainProofs(f.ok(f.sess(f.m2), proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: 5, Indices: []uint64{1}}.Marshal())); err != nil || len(pr.Records) != 0 {
		t.Fatalf("a version record of the member's scope it did not fetch: %v %+v", err, pr)
	}
	for _, r := range []proto.ChainProofsReq{
		{Shard: [32]byte{1}, Size: 5, OldSize: 2},
		{Shard: f.logChain(), Size: f.s.ChainLen() + 1, OldSize: 2},
		{Shard: f.logChain(), Size: 0},
		{Shard: f.logChain(), Size: 3, OldSize: 4},
	} {
		f.refused(m, proto.TypeChainProofs, r.Marshal(), proto.CodeNotFound)
	}
	if _, _, keep := call(t, f.s, newSession(newEd(t).pub), proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: 5}.Marshal()); keep {
		t.Fatal("a stranger's chain proofs request kept the session")
	}
}

// TestOutgoingWitnessChainCapped: while a handover is pending, an outgoing
// witness reads the chain only up to the size the handover candidate
// carries (as R31 caps its log reads); the new witness reads it all.
func TestOutgoingWitnessChainCapped(t *testing.T) {
	f := newFx(t)
	f.team()
	if !f.cosign(f.wit) {
		t.Fatal("first head")
	}
	f.appendChain(2)
	w2 := newEd(t)
	f.apply(mkEntry(teamlog.KindWitnessSet, teamlog.WitnessSet{Header: f.header(), Witnesses: []ed25519.PublicKey{w2.pub}, Quorum: 1}.Marshal(), f.f1, f.f2))
	f.s.tick(f.clk.Add(time.Minute))
	if c := f.s.cand; c == nil || len(c.ch.Head.Chains) != 1 || c.ch.Head.Chains[0].Size != 2 {
		t.Fatal("no handover candidate at chain size 2")
	}
	f.appendChain(3)
	out := newSession(f.wit.pub)
	f.ok(out, proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: 2, OldSize: 1}.Marshal())
	f.refused(out, proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: 5, OldSize: 2}.Marshal(), proto.CodeNotFound)
	f.ok(newSession(w2.pub), proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: 5, OldSize: 2}.Marshal())
}

// logChain is the id of the team's log chain (chain.LogChainID).
func (f *fx) logChain() [32]byte { return chain.LogChainID(f.st.TeamID) }

// chainRecs decodes f's chain records from index from on.
func (f *fx) chainRecs(from uint64) []chain.Record {
	f.t.Helper()
	var out []chain.Record
	for i := from; i < f.s.ChainLen(); i++ {
		b, err := f.s.st.ChainRecord(i)
		if err != nil {
			f.t.Fatal(err)
		}
		r, err := chain.Unmarshal(b)
		if err != nil {
			f.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// kinds lists the kinds of rs.
func kinds(rs []chain.Record) []chain.Kind {
	out := make([]chain.Kind, len(rs))
	for i, r := range rs {
		out[i] = r.Kind
	}
	return out
}

// actionFlow runs one grant's life on f's team: f1 stores a version of
// item in ops, m1 posts a request for it, f2 approves (which completes the
// grant), m1 fetches W, f2 revokes the grant and m1 posts an audit event.
// It returns the version, the signed request, approval and event, the
// grant id and the indices PutVersion and PostAudit answered.
type flow struct {
	ver              items.Built
	req, app, ev     []byte
	grant            [16]byte
	verIdx, eventIdx uint64
}

func (f *fx) actionFlow(item [16]byte) flow {
	f.t.Helper()
	var fl flow
	fl.ver = f.newVersion(item, "ops", 1, items.TierSensitive, []byte("secret content"), f.f1)
	ix, err := proto.UnmarshalIndex(f.ok(f.sess(f.f1), proto.TypePutVersion, f.putReq(fl.ver, nil)))
	if err != nil {
		f.t.Fatal(err)
	}
	fl.verIdx = ix.Index
	r := items.Request{RequestID: [16]byte{0x77, item[0]}, ItemID: item, Want: time.Hour}
	envs, err := items.SealRequestReason(f.s.cur, testTeam, "ops", kid(f.m1), &r, "deploy")
	if err != nil {
		f.t.Fatal(err)
	}
	req, err := items.NewRequest(f.m1, r)
	if err != nil {
		f.t.Fatal(err)
	}
	fl.req = req.Marshal()
	f.ok(f.sess(f.m1), proto.TypePostRequest, proto.Reasoned{Signed: fl.req, Envelopes: envs}.Marshal())
	app, aenvs, g := f.mkApprovalFor(fl.ver, f.f2, f.m1, r.RequestID, f.clk.Now().Add(-time.Minute).Unix(), 0, items.RightsUse, time.Hour)
	fl.app, fl.grant = app.Marshal(), g
	f.ok(f.sess(f.f2), proto.TypePostApproval, postBody(app, aenvs))
	if _, perr := f.fetchW(f.m1, g); perr != nil {
		f.t.Fatal(perr)
	}
	f.ok(f.sess(f.f2), proto.TypeRevoke, proto.GrantID{ID: g}.Marshal())
	fl.ev = wire.Sign(f.m1.Sign, proto.DomainAudit, []byte("grant used")).Marshal()
	if ix, err = proto.UnmarshalIndex(f.ok(f.sess(f.m1), proto.TypePostAudit, proto.Blob{Data: fl.ev}.Marshal())); err != nil {
		f.t.Fatal(err)
	}
	fl.eventIdx = ix.Index
	return fl
}

// TestChainRecordsActions (P6-4): one grant's life leaves one record per
// action, in order, each with its actor, subject, item, version and grant,
// a digest of the signed object it carried, and that object as its body
// where the table says so; PutVersion and PostAudit answer their record's
// index.
func TestChainRecordsActions(t *testing.T) {
	f := newFx(t)
	f.team()
	start := f.s.ChainLen()
	item := [16]byte{0x61}
	fl := f.actionFlow(item)
	rs := f.chainRecs(start)
	want := []chain.Kind{chain.KindVersion, chain.KindRequest, chain.KindApproval, chain.KindGrant, chain.KindRelease, chain.KindRevoke, chain.KindEvent}
	if !slices.Equal(kinds(rs), want) {
		t.Fatalf("kinds %v, want %v", kinds(rs), want)
	}
	if fl.verIdx != start || fl.eventIdx != start+6 {
		t.Fatalf("answered indices %d and %d", fl.verIdx, fl.eventIdx)
	}
	m1, f1, f2 := kid(f.m1), kid(f.f1), kid(f.f2)
	sum := func(b []byte) [32]byte { return sha256.Sum256(b) }
	for i, c := range []struct {
		actor, subject [32]byte
		scope          string
		item           [16]byte
		v              uint64
		grant          [16]byte
		digest         [32]byte
		body           []byte
	}{
		{f1, [32]byte{}, "ops", item, 1, [16]byte{}, sum(fl.ver.Signed.Marshal()), nil},
		{m1, m1, "ops", item, 1, [16]byte{}, sum(fl.req), fl.req},
		{f2, m1, "ops", item, 1, fl.grant, sum(fl.app), fl.app},
		{f.s.nodeID, m1, "ops", item, 1, fl.grant, [32]byte{}, nil},
		{m1, m1, "ops", item, 1, fl.grant, [32]byte{}, nil},
		{f2, m1, "ops", item, 1, fl.grant, [32]byte{}, nil},
		{m1, [32]byte{}, "", [16]byte{}, 0, [16]byte{}, sum(fl.ev), fl.ev},
	} {
		r := rs[i]
		if r.Actor != c.actor || r.Subject != c.subject || r.Scope != c.scope || r.Item != c.item || r.V != c.v ||
			r.Grant != c.grant || r.Digest != c.digest || !bytes.Equal(r.Body, c.body) || r.Time != f.clk.Now().Unix() {
			t.Errorf("record %d (%v): %+v", i, r.Kind, r)
		}
	}
}

// TestChainRecordFailRefuses: when the release record cannot be written,
// fetchW answers CodeInternal with no sealed W, the use stays counted
// (fail closed) and nothing is added to the chain; a retry after the
// failure clears works (an unlimited grant, F28).
func TestChainRecordFailRefuses(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem([16]byte{0x62}, "ops", items.TierSensitive)
	_, g := f.approve(ver, f.f2, f.m1, 0, items.RightsUse, time.Hour)
	n := f.s.ChainLen()
	storeFail = func(op string) bool { return op == "chain" }
	resp, perr, _ := call(t, f.s, f.sess(f.m1), proto.TypeFetchW, proto.GrantID{ID: g}.Marshal())
	storeFail = nil
	if perr == nil || perr.Code != proto.CodeInternal || resp != nil {
		t.Fatalf("fetch with the chain failing: %v, %d response bytes", perr, len(resp))
	}
	if gr := must(f.s.st.Grant(g)); gr.Uses != 1 {
		t.Fatalf("uses %d after the refused fetch, want 1", gr.Uses)
	}
	if f.s.ChainLen() != n {
		t.Fatal("a record was added although its write failed")
	}
	if _, perr := f.fetchW(f.m1, g); perr != nil {
		t.Fatalf("retry: %v", perr)
	}
	if gr := must(f.s.st.Grant(g)); gr.Uses != 2 {
		t.Fatalf("uses %d after the retry", gr.Uses)
	}
	if rs := f.chainRecs(n); len(rs) != 1 || rs[0].Kind != chain.KindRelease || rs[0].Grant != g {
		t.Fatalf("records after the retry: %+v", rs)
	}
}

// TestRevokeActor (F26): an admin's revocation records that admin as
// Actor; a P3-19 revocation by tickGroups records the server's node id.
func TestRevokeActor(t *testing.T) {
	t.Run("admin", func(t *testing.T) {
		f := newFx(t)
		f.team()
		ver := f.putItem([16]byte{0x63}, "ops", items.TierSensitive)
		_, g := f.approve(ver, f.f2, f.m1, 0, items.RightsUse, time.Hour)
		n := f.s.ChainLen()
		f.ok(f.sess(f.f2), proto.TypeRevoke, proto.GrantID{ID: g}.Marshal())
		rs := f.chainRecs(n)
		if len(rs) != 1 || rs[0].Kind != chain.KindRevoke || rs[0].Actor != kid(f.f2) || rs[0].Subject != kid(f.m1) || rs[0].Grant != g {
			t.Fatalf("records %+v", rs)
		}
	})
	t.Run("P3-19", func(t *testing.T) {
		f, ver, _ := groupFx(t, 1, false)
		k0, _ := f.firstKey(f.m1, oncall, f.m1, f.m2)
		a := f.groupGrant(ver, f.m1, k0, 0)
		m5, m6 := f.m5(), f.m6()
		f.addMember(m5, "m5", "ops")
		f.addMember(m6, "m6", "ops")
		n := f.s.ChainLen()
		f.groupMembers(oncall, []*identity.Identity{m5, m6}, []*identity.Identity{f.m1, f.m2})
		f.s.tick(f.clk.Add(time.Second))
		var got []chain.Record
		for _, r := range f.chainRecs(n) {
			if r.Kind == chain.KindRevoke {
				got = append(got, r)
			}
		}
		if len(got) != 1 || got[0].Actor != f.s.nodeID || got[0].Subject != kid(f.m1) || got[0].Grant != a {
			t.Fatalf("revocation records %+v", got)
		}
	})
}

// TestChainCrashBetweenRecordAndResponse (Review Focus 1): the server
// stops after the release record is written and before it answers.
// Reopened, the chain holds the record and Releases the release, and the
// witness that co-signed the chain before co-signs the next head, which
// covers the record, with no alarm.
func TestChainCrashBetweenRecordAndResponse(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem([16]byte{0x64}, "ops", items.TierSensitive)
	_, g := f.approve(ver, f.f2, f.m1, 0, items.RightsUse, time.Hour)
	f.s.tick(f.clk.Add(RepublishAfter))
	if !f.cosign(f.wit) {
		t.Fatal("head before the crash")
	}
	before := f.published().Head.Chains[0].Size
	if before == 0 {
		t.Fatal("the co-signed head covers no record")
	}
	storeFail = func(op string) bool { return op == "chain-written" }
	_, perr, _ := call(t, f.s, f.sess(f.m1), proto.TypeFetchW, proto.GrantID{ID: g}.Marshal())
	storeFail = nil
	if perr == nil || perr.Code != proto.CodeInternal {
		t.Fatalf("fetch: %v", perr)
	}
	leaves := f.s.st.ChainLeaves()
	f.reopen()
	rs := f.chainRecs(0)
	if uint64(len(rs)) != uint64(len(leaves)) || rs[len(rs)-1].Kind != chain.KindRelease || rs[len(rs)-1].Grant != g {
		t.Fatalf("chain after the restart: %v", kinds(rs))
	}
	if rel, err := f.s.st.Releases(g); err != nil || len(rel) != 1 {
		t.Fatalf("releases after the restart: %v %d", err, len(rel))
	}
	f.s.tick(f.clk.Add(RepublishAfter))
	leaves = f.leavesWith(leaves)
	want := chain.Ref{Shard: f.logChain(), Size: uint64(len(leaves)), Root: merkle.Root(leaves)}
	if c := f.s.cand; c == nil || len(c.ch.Head.Chains) != 1 || c.ch.Head.Chains[0] != want {
		t.Fatal("the next candidate does not cover the record")
	}
	if !f.cosign(f.wit) {
		t.Fatal("the witness did not co-sign the head after the restart")
	}
}

// publishChain has the witness co-sign a head covering the whole chain
// now (and the log): ChainProofs serves only records a published head
// covers, at its state.
func (f *fx) publishChain() {
	f.t.Helper()
	f.s.tick(f.clk.Add(RepublishAfter))
	if !f.cosign(f.wit) {
		f.t.Fatal("the witness did not co-sign the head")
	}
	if got, want := f.s.chainSize(f.published()), f.s.ChainLen(); got != want {
		f.t.Fatalf("the published head covers %d records, want %d", got, want)
	}
}

// chainRead is the indices of id's ChainProofs answer for indices at the
// chain's size now (published first), each proof checked against the
// chain's root.
func (f *fx) chainRead(ss *session, indices ...uint64) []uint64 {
	f.t.Helper()
	f.publishChain()
	leaves := f.s.st.ChainLeaves()
	size := uint64(len(leaves))
	pr, err := proto.UnmarshalChainProofs(f.ok(ss, proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: size, Indices: indices}.Marshal()))
	if err != nil {
		f.t.Fatal(err)
	}
	var out []uint64
	for _, l := range pr.Records {
		if err := merkle.VerifyInclusion(l.Index, size, chain.LeafHash(l.Leaf), l.Proof, merkle.Root(leaves)); err != nil {
			f.t.Fatalf("record %d: %v", l.Index, err)
		}
		out = append(out, l.Index)
	}
	return out
}

// TestChainProofsAccess (P6-7 as amended, F27): a member reads its own
// event, its own fetch record and the version record of its scope it
// fetched; another member's event, an index past the chain, a version of
// another scope, a version of its scope it did not fetch (m2) and an
// alert batch are left out and the request still succeeds; so are an
// alert, a setting and a flag record naming it, and another member's
// bad-wrap report (its own it reads). A scope admin reads every record of
// its scope, a team admin every record but the alert batch; a witness
// gets CodeRefused.
func TestChainProofsAccess(t *testing.T) {
	f := newFx(t)
	f.team()
	m1, m2 := kid(f.m1), kid(f.m2)
	ix := func(b []byte) uint64 {
		i, err := proto.UnmarshalIndex(b)
		if err != nil {
			t.Fatal(err)
		}
		return i.Index
	}
	opsV := ix(f.ok(f.sess(f.f1), proto.TypePutVersion, f.putReq(f.newVersion([16]byte{0x65}, "ops", 1, items.TierStandard, []byte("x"), f.f1), nil)))
	engV := ix(f.ok(f.sess(f.f1), proto.TypePutVersion, f.putReq(f.newVersion([16]byte{0x66}, "eng", 1, items.TierStandard, []byte("x"), f.f1), nil)))
	ev1 := ix(f.ok(f.sess(f.m1), proto.TypePostAudit, proto.Blob{Data: wire.Sign(f.m1.Sign, proto.DomainAudit, []byte("e1")).Marshal()}.Marshal()))
	ev2 := ix(f.ok(f.sess(f.m2), proto.TypePostAudit, proto.Blob{Data: wire.Sign(f.m2.Sign, proto.DomainAudit, []byte("e2")).Marshal()}.Marshal()))
	at := f.clk.Now().Unix()
	alert := f.s.AppendChainForTest(chain.Record{Kind: chain.KindAlert, Time: at, Actor: f.s.nodeID, Subject: m1, Scope: "ops"})
	setting := f.s.AppendChainForTest(chain.Record{Kind: chain.KindSetting, Time: at, Actor: kid(f.f1), Subject: m1, Scope: "ops"})
	flag := f.s.AppendChainForTest(chain.Record{Kind: chain.KindFlag, Time: at, Actor: f.s.nodeID, Subject: m1, Scope: "ops"})
	bad2 := f.s.AppendChainForTest(chain.Record{Kind: chain.KindBadReport, Time: at, Actor: m2, Subject: m1, Scope: "ops"})
	bad1 := f.s.AppendChainForTest(chain.Record{Kind: chain.KindBadReport, Time: at, Actor: m1, Scope: "ops"})
	fetch := f.s.ChainLen()
	f.ok(f.sess(f.m1), proto.TypeGetVersion, proto.GetVersion{ItemID: [16]byte{0x65}}.Marshal())
	if r := f.chainRecs(fetch); len(r) != 1 || r[0].Kind != chain.KindFetch || r[0].Actor != m1 || r[0].Item != [16]byte{0x65} || r[0].V != 1 {
		t.Fatalf("the fetch's records: %+v", r)
	}
	f.s.mu.Lock()
	f.s.alertBatch() // an empty one
	f.s.mu.Unlock()
	batch := f.s.ChainLen() - 1
	all := []uint64{ev1, opsV, ev2, f.s.ChainLen() + 5, engV, alert, setting, flag, bad2, bad1, fetch, batch}

	if got, want := f.chainRead(f.sess(f.m1), all...), []uint64{ev1, opsV, bad1, fetch}; !slices.Equal(got, want) {
		t.Fatalf("member reads %v, want %v", got, want)
	}
	if got, want := f.chainRead(f.sess(f.m2), all...), []uint64{ev2, bad2}; !slices.Equal(got, want) {
		t.Fatalf("a member that fetched nothing reads %v, want %v", got, want)
	}
	f.scopeAdmin(f.m2, "ops", true)
	if got, want := f.chainRead(f.sess(f.m2), all...), []uint64{opsV, ev2, alert, setting, flag, bad2, bad1, fetch}; !slices.Equal(got, want) {
		t.Fatalf("scope admin reads %v, want %v", got, want)
	}
	if got, want := f.chainRead(f.sess(f.f1), all...), []uint64{ev1, opsV, ev2, engV, alert, setting, flag, bad2, bad1, fetch}; !slices.Equal(got, want) {
		t.Fatalf("team admin reads %v, want %v", got, want)
	}
	f.refused(newSession(f.wit.pub), proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: f.s.ChainLen(), Indices: []uint64{opsV}}.Marshal(), proto.CodeRefused)
}

// TestChainProofsAfterDemotion (Task 4 fix round 2): a scope admin demoted
// by an entry not yet co-signed reads no alert or flag record written
// after the demotion (the published head does not cover them: no rights
// at any state yet), nor once a head covering them and the demotion is
// co-signed; a member's own event, covered by the published head, is still
// served, so its receipt is confirmed.
func TestChainProofsAfterDemotion(t *testing.T) {
	f := newFx(t)
	f.team()
	ix := func(b []byte) uint64 {
		i, err := proto.UnmarshalIndex(b)
		if err != nil {
			t.Fatal(err)
		}
		return i.Index
	}
	f.scopeAdmin(f.m2, "ops", true)
	ev := ix(f.ok(f.sess(f.m1), proto.TypePostAudit, proto.Blob{Data: wire.Sign(f.m1.Sign, proto.DomainAudit, []byte("e1")).Marshal()}.Marshal()))
	f.publishChain()
	pubSize := f.s.ChainLen()

	f.scopeAdmin(f.m2, "ops", false) // applied, not co-signed
	at := f.clk.Now().Unix()
	alert := f.s.AppendChainForTest(chain.Record{Kind: chain.KindAlert, Time: at, Actor: f.s.nodeID, Subject: kid(f.m1), Scope: "ops"})
	flag := f.s.AppendChainForTest(chain.Record{Kind: chain.KindFlag, Time: at, Actor: f.s.nodeID, Subject: kid(f.m1), Scope: "ops"})
	read := func(ss *session, size uint64, indices ...uint64) []uint64 {
		t.Helper()
		pr, err := proto.UnmarshalChainProofs(f.ok(ss, proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: size, Indices: indices}.Marshal()))
		if err != nil {
			t.Fatal(err)
		}
		var out []uint64
		for _, l := range pr.Records {
			out = append(out, l.Index)
		}
		return out
	}
	if got := read(f.sess(f.m2), f.s.ChainLen(), alert, flag); len(got) != 0 {
		t.Fatalf("the demoted admin read %v before the next head", got)
	}
	if got := read(f.sess(f.f1), f.s.ChainLen(), alert, flag); len(got) != 0 {
		t.Fatalf("a team admin read %v past the published head", got)
	}
	if got := read(f.sess(f.m1), pubSize, ev); !slices.Equal(got, []uint64{ev}) {
		t.Fatalf("the member's covered event: read %v", got)
	}
	f.publishChain() // the demotion and the records co-signed
	if got := f.chainRead(f.sess(f.m2), alert, flag); len(got) != 0 {
		t.Fatalf("the demoted admin read %v after the next head", got)
	}
	if got := f.chainRead(f.sess(f.f1), alert, flag); !slices.Equal(got, []uint64{alert, flag}) {
		t.Fatalf("a team admin read %v once covered", got)
	}
}

// TestVersionRespChain (P6-6): GetVersion answers the chain index of the
// version's record, whose leaf is a KindVersion record of the same item
// and version with the digest of the signed version. A version whose
// record fails is not stored. A member's first read of a version writes
// one KindFetch record (its own, the version's scope, item, number and
// digest), a later read none, another member's read its own; a fetch
// whose record fails is refused, and the retry records it.
func TestVersionRespChain(t *testing.T) {
	f := newFx(t)
	f.team()
	item := [16]byte{0x67}
	f.putItem(item, "ops", items.TierStandard)
	f.ok(f.sess(f.f1), proto.TypePutVersion, f.putReq(f.newVersion(item, "ops", 2, items.TierStandard, []byte("two"), f.f1), nil))
	check := func(v, wantV uint64) uint64 {
		t.Helper()
		vr, err := proto.UnmarshalVersionResp(f.ok(f.sess(f.m1), proto.TypeGetVersion, proto.GetVersion{ItemID: item, V: v}.Marshal()))
		if err != nil {
			t.Fatal(err)
		}
		b, err := f.s.st.ChainRecord(vr.Chain)
		if err != nil {
			t.Fatal(err)
		}
		r, err := chain.Unmarshal(b)
		if err != nil || r.Kind != chain.KindVersion || r.Item != item || r.V != wantV || r.Digest != sha256.Sum256(vr.Signed) {
			t.Fatalf("V %d: record %d is %+v (%v)", v, vr.Chain, r, err)
		}
		return vr.Chain
	}
	n := f.s.ChainLen()
	storeFail = func(op string) bool { return op == "chain-fetch" }
	f.refused(f.sess(f.m1), proto.TypeGetVersion, proto.GetVersion{ItemID: item, V: 1}.Marshal(), proto.CodeInternal)
	storeFail = nil
	if f.s.ChainLen() != n {
		t.Fatal("a refused fetch wrote a record")
	}
	v1 := check(1, 1)
	v2 := check(0, 2)
	rs := f.chainRecs(n)
	if len(rs) != 2 {
		t.Fatalf("two first reads wrote %d records", len(rs))
	}
	for i, r := range rs {
		vb, _ := f.s.st.ChainRecord([]uint64{v1, v2}[i])
		vr, _ := chain.Unmarshal(vb)
		if r.Kind != chain.KindFetch || r.Actor != kid(f.m1) || r.Scope != "ops" || r.Item != item || r.V != uint64(i+1) || r.Digest != vr.Digest {
			t.Fatalf("fetch record %d: %+v", i, r)
		}
	}
	check(1, 1)
	check(0, 2)
	if f.s.ChainLen() != n+2 {
		t.Fatal("a second read wrote a record")
	}
	f.ok(f.sess(f.m2), proto.TypeGetVersion, proto.GetVersion{ItemID: item, V: 1}.Marshal())
	if rs := f.chainRecs(n + 2); len(rs) != 1 || rs[0].Kind != chain.KindFetch || rs[0].Actor != kid(f.m2) {
		t.Fatalf("another member's first read: %+v", rs)
	}
	n = f.s.ChainLen()
	// Version 3's record fails: the put is refused and nothing is stored.
	storeFail = func(op string) bool { return op == "chain" }
	f.refused(f.sess(f.f1), proto.TypePutVersion, f.putReq(f.newVersion(item, "ops", 3, items.TierStandard, []byte("three"), f.f1), nil), proto.CodeInternal)
	storeFail = nil
	if f.s.st.CurrentV(item) != 2 || f.s.ChainLen() != n {
		t.Fatal("a refused version left state")
	}
}

// TestChainIndexesReload: the chain's indexes rebuilt at load equal those
// built live.
func TestChainIndexesReload(t *testing.T) {
	f := newFx(t)
	f.team()
	f.actionFlow([16]byte{0x68})
	f.actionFlow([16]byte{0x69})
	f.s.AppendChainForTest(chain.Record{Kind: chain.KindAlert, Time: f.clk.Now().Unix(), Actor: f.s.nodeID})
	f.s.mu.Lock()
	live := f.s.chainIdx
	f.s.mu.Unlock()
	if len(live.byItem) != 2 || len(live.byMember) == 0 || len(live.byScope) != 2 || len(live.byVersion) != 2 {
		t.Fatalf("live indexes %+v", live)
	}
	f.reopen()
	if !reflect.DeepEqual(live, f.s.chainIdx) {
		t.Fatalf("reloaded indexes differ:\n%+v\n%+v", live, f.s.chainIdx)
	}
}

// failCase is one recording action for TestChainRecordFailLeavesNoState:
// setup prepares f and returns the action, a check that the refused action
// left no state, and the kind the retry records.
type failCase struct {
	name  string
	setup func(t *testing.T) (f *fx, act func() *proto.Error, noState func() bool, kind chain.Kind)
}

// callp is the error of one request (nil on success).
func (f *fx) callp(id *identity.Identity, typ uint16, body []byte) *proto.Error {
	f.t.Helper()
	_, perr, _ := call(f.t, f.s, f.sess(id), typ, body)
	return perr
}

// TestChainRecordFailLeavesNoState (review minor 7): every recording
// handler whose record cannot be written is refused with CodeInternal,
// adds no record and leaves no state the next request takes as done; the
// same request succeeds once the store recovers and adds its record.
// (fetchW, whose use stays counted by design, is TestChainRecordFailRefuses.)
func TestChainRecordFailLeavesNoState(t *testing.T) {
	sensitive := func(f *fx, item [16]byte) items.Built {
		f.team()
		return f.putItem(item, "ops", items.TierSensitive)
	}
	for _, c := range []failCase{
		{"version", func(t *testing.T) (*fx, func() *proto.Error, func() bool, chain.Kind) {
			f := newFx(t)
			f.team()
			body := f.putReq(f.newVersion([16]byte{0x70}, "ops", 1, items.TierStandard, []byte("x"), f.f1), nil)
			return f, func() *proto.Error { return f.callp(f.f1, proto.TypePutVersion, body) },
				func() bool { return f.s.st.CurrentV([16]byte{0x70}) == 0 }, chain.KindVersion
		}},
		{"edit", func(t *testing.T) (*fx, func() *proto.Error, func() bool, chain.Kind) {
			f := newFx(t)
			f.team()
			v1 := f.putItem([16]byte{0x71}, "ops", items.TierStandard)
			_, g := f.approve(v1, f.f2, f.m1, 1, items.RightsEdit, time.Hour)
			body := f.putReq(f.newVersion([16]byte{0x71}, "ops", 2, items.TierStandard, []byte("y"), f.m1), &g)
			return f, func() *proto.Error { return f.callp(f.m1, proto.TypePutVersion, body) },
				func() bool { return f.s.st.CurrentV([16]byte{0x71}) == 1 && !must(f.s.st.Grant(g)).EditUsed }, chain.KindVersion
		}},
		{"request", func(t *testing.T) (*fx, func() *proto.Error, func() bool, chain.Kind) {
			f := newFx(t)
			item := [16]byte{0x72}
			sensitive(f, item)
			r := items.Request{RequestID: [16]byte{0x72}, ItemID: item, Want: time.Hour}
			envs, err := items.SealRequestReason(f.s.cur, testTeam, "ops", kid(f.m1), &r, "deploy")
			if err != nil {
				t.Fatal(err)
			}
			req := must(items.NewRequest(f.m1, r))
			body := proto.Reasoned{Signed: req.Marshal(), Envelopes: envs}.Marshal()
			mail := f.s.st.MailCount(kid(f.f1))
			return f, func() *proto.Error { return f.callp(f.m1, proto.TypePostRequest, body) },
				func() bool {
					_, _, err := f.s.st.Request(r.RequestID)
					return err != nil && f.s.st.MailCount(kid(f.f1)) == mail
				}, chain.KindRequest
		}},
		{"approval", func(t *testing.T) (*fx, func() *proto.Error, func() bool, chain.Kind) {
			f := newFx(t)
			ver := sensitive(f, [16]byte{0x73})
			app, envs, g := f.mkApprovalEnv(ver, f.f2, f.m1, 0, items.RightsUse, time.Hour)
			return f, func() *proto.Error { return f.callp(f.f2, proto.TypePostApproval, postBody(app, envs)) },
				func() bool { _, err := f.s.st.Grant(g); return err != nil }, chain.KindApproval
		}},
		{"revoke", func(t *testing.T) (*fx, func() *proto.Error, func() bool, chain.Kind) {
			f := newFx(t)
			ver := sensitive(f, [16]byte{0x74})
			_, g := f.approve(ver, f.f2, f.m1, 0, items.RightsUse, time.Hour)
			return f, func() *proto.Error { return f.callp(f.f2, proto.TypeRevoke, proto.GrantID{ID: g}.Marshal()) },
				func() bool {
					gr := must(f.s.st.Grant(g))
					return !gr.Revoked && len(f.mailOf(f.m1, proto.MailRevoked)) == 0
				}, chain.KindRevoke
		}},
		{"drop pending", func(t *testing.T) (*fx, func() *proto.Error, func() bool, chain.Kind) {
			f := newFx(t)
			f.team()
			f.addMember(f.m3, "m3", "ops")
			f.scopeAdmin(f.m3, "ops", true) // k 2 needs 3 admins
			f.setPolicy("ops", items.TierSensitive, 2)
			ver := f.putItem([16]byte{0x75}, "ops", items.TierSensitive)
			_, g := f.approve(ver, f.f2, f.m1, 0, items.RightsUse, time.Hour)
			return f, func() *proto.Error { return f.callp(f.f2, proto.TypeRevoke, proto.GrantID{ID: g}.Marshal()) },
				func() bool { gr, err := f.s.st.Grant(g); return err == nil && !gr.Complete }, chain.KindRevoke
		}},
		{"audit", func(t *testing.T) (*fx, func() *proto.Error, func() bool, chain.Kind) {
			f := newFx(t)
			f.team()
			ev := wire.Sign(f.m1.Sign, proto.DomainAudit, []byte("event")).Marshal()
			f.s.maxAuditBytes = uint64(len(ev)) // one event fits: a stored failed attempt would fill it
			return f, func() *proto.Error { return f.callp(f.m1, proto.TypePostAudit, proto.Blob{Data: ev}.Marshal()) },
				func() bool { return f.s.st.AuditFits(kid(f.m1), len(ev), f.s.maxAuditBytes) }, chain.KindEvent
		}},
		{"group key", func(t *testing.T) (*fx, func() *proto.Error, func() bool, chain.Kind) {
			f, _, _ := groupFx(t, 1, false)
			sk, _ := f.newKey(f.m1, oncall)
			return f, func() *proto.Error { return f.putKey(f.m1, sk) },
				func() bool { _, err := f.s.st.GroupKey(oncall, 0); return err != nil }, chain.KindGroupKey
		}},
		{"wraps", func(t *testing.T) (*fx, func() *proto.Error, func() bool, chain.Kind) {
			f, _, _ := groupFx(t, 1, false)
			sk, p := f.newKey(f.m1, oncall)
			if perr := f.putKey(f.m1, sk); perr != nil {
				t.Fatal(perr)
			}
			return f, func() *proto.Error { return f.putWraps(f.m1, p, f.m1, f.m2) },
				func() bool { return !f.s.st.HasGroupWrap(oncall, 0, kid(f.m1)) }, chain.KindWraps
		}},
		{"rewraps", func(t *testing.T) (*fx, func() *proto.Error, func() bool, chain.Kind) {
			f, ver, _, p0, a, _ := rekeyFx(t)
			f.groupMembers(oncall, nil, []*identity.Identity{f.m3})
			sk, p1 := f.newKey(f.m1, oncall)
			if perr := f.putKey(f.m1, sk); perr != nil {
				t.Fatal(perr)
			}
			if perr := f.putWraps(f.m1, p1, f.m1, f.m2); perr != nil {
				t.Fatal(perr)
			}
			l := f.rewrapList(ver, f.m1, a, p0, nil, p1.Key())
			return f, func() *proto.Error { return f.putRewraps(f.m1, l) },
				func() bool { return !f.s.st.HasRewraps(a, 1) }, chain.KindRewraps
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, act, noState, kind := c.setup(t)
			defer func() { storeFail = nil }()
			srv := f.s
			n := srv.ChainLen()
			storeFail = func(op string) bool { return op == "chain" }
			if perr := act(); perr == nil || perr.Code != proto.CodeInternal {
				t.Fatalf("with the chain failing: %v", perr)
			}
			storeFail = nil
			if srv.ChainLen() != n {
				t.Fatal("a failed record was added")
			}
			if !noState() {
				t.Fatal("the refused action left state")
			}
			if perr := act(); perr != nil {
				t.Fatalf("retry: %v", perr)
			}
			found := 0
			for i := n; i < srv.ChainLen(); i++ {
				if r := must(chain.Unmarshal(must(srv.st.ChainRecord(i)))); r.Kind == kind {
					found++
				}
			}
			if found != 1 {
				t.Fatalf("%d %v records after the retry", found, kind)
			}
		})
	}
}

// TestChainNoRecordForRefusedOrRepeats: a repeat of a request already
// stored, a revoke of a revoked grant, a second approval by an approver
// the grant holds, and a request no admin mailbox can take append no
// record.
func TestChainNoRecordForRefusedOrRepeats(t *testing.T) {
	f := newFx(t)
	f.team()
	f.addMember(f.m3, "m3", "ops")
	f.scopeAdmin(f.m3, "ops", true) // k 2 needs 3 admins
	f.setPolicy("ops", items.TierSensitive, 2)
	item := [16]byte{0x80}
	ver := f.putItem(item, "ops", items.TierSensitive)
	r := items.Request{RequestID: [16]byte{0x80}, ItemID: item, Want: time.Hour}
	envs, err := items.SealRequestReason(f.s.cur, testTeam, "ops", kid(f.m1), &r, "deploy")
	if err != nil {
		t.Fatal(err)
	}
	post := proto.Reasoned{Signed: must(items.NewRequest(f.m1, r)).Marshal(), Envelopes: envs}.Marshal()
	f.ok(f.sess(f.m1), proto.TypePostRequest, post)
	n := f.s.ChainLen()
	f.ok(f.sess(f.m1), proto.TypePostRequest, post)
	if f.s.ChainLen() != n {
		t.Fatal("a repeated request was recorded again")
	}
	// A pending grant (k 2) approved by f2, then a second, different
	// approval by f2.
	a1, e1, g := f.mkApprovalFor(ver, f.f2, f.m1, r.RequestID, f.clk.Now().Add(-time.Minute).Unix(), 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f2), proto.TypePostApproval, postBody(a1, e1))
	n = f.s.ChainLen()
	a2, e2, g2 := f.mkApprovalFor(ver, f.f2, f.m1, r.RequestID, f.clk.Now().Add(-time.Minute).Unix(), 0, items.RightsUse, 2*time.Hour)
	if g2 != g {
		t.Fatal("not the same grant")
	}
	f.refused(f.sess(f.f2), proto.TypePostApproval, postBody(a2, e2), proto.CodeConflict)
	if f.s.ChainLen() != n {
		t.Fatal("a refused approval was recorded")
	}
	// The grant completes with f1's approval; a revoke of it twice
	// records once.
	a3, e3, _ := f.mkApprovalFor(ver, f.f1, f.m1, r.RequestID, f.clk.Now().Add(-time.Minute).Unix(), 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a3, e3))
	f.ok(f.sess(f.f2), proto.TypeRevoke, proto.GrantID{ID: g}.Marshal())
	n = f.s.ChainLen()
	f.ok(f.sess(f.f2), proto.TypeRevoke, proto.GrantID{ID: g}.Marshal())
	if f.s.ChainLen() != n {
		t.Fatal("a repeated revoke was recorded again")
	}
	// No admin mailbox takes another of m2's requests.
	f.s.maxHeldRequests = 0
	r2 := items.Request{RequestID: [16]byte{0x81}, ItemID: item, Want: time.Hour}
	envs2, err := items.SealRequestReason(f.s.cur, testTeam, "ops", kid(f.m2), &r2, "deploy")
	if err != nil {
		t.Fatal(err)
	}
	f.refused(f.sess(f.m2), proto.TypePostRequest, proto.Reasoned{Signed: must(items.NewRequest(f.m2, r2)).Marshal(), Envelopes: envs2}.Marshal(), proto.CodeFull)
	if f.s.ChainLen() != n {
		t.Fatal("a refused request was recorded")
	}
	if _, _, err := f.s.st.Request(r2.RequestID); err == nil {
		t.Fatal("a refused request was stored")
	}
}

// TestChainGrantRecordFails: when the completion's record fails, the
// approval that completes the grant is refused with the approval stored
// and recorded and the grant still pending; the next tick completes it
// and records the completion.
func TestChainGrantRecordFails(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem([16]byte{0x82}, "ops", items.TierSensitive)
	app, envs, g := f.mkApprovalEnv(ver, f.f2, f.m1, 0, items.RightsUse, time.Hour)
	n := f.s.ChainLen()
	storeFail = func(op string) bool { return op == "chain-grant" }
	f.refused(f.sess(f.f2), proto.TypePostApproval, postBody(app, envs), proto.CodeInternal)
	storeFail = nil
	if gr := must(f.s.st.Grant(g)); gr.Complete {
		t.Fatal("complete without its record")
	}
	if !slices.Equal(kinds(f.chainRecs(n)), []chain.Kind{chain.KindApproval}) {
		t.Fatalf("records %v", kinds(f.chainRecs(n)))
	}
	f.s.tick(f.clk.Add(time.Second))
	if gr := must(f.s.st.Grant(g)); !gr.Complete {
		t.Fatal("tick did not complete the grant")
	}
	if !slices.Equal(kinds(f.chainRecs(n)), []chain.Kind{chain.KindApproval, chain.KindGrant}) {
		t.Fatalf("records %v", kinds(f.chainRecs(n)))
	}
}

// TestRevokeRecordFailRetried (P3-19): when a server revocation's record
// fails, the grant stays unrevoked; the next tick revokes and records it.
func TestRevokeRecordFailRetried(t *testing.T) {
	f, ver, _ := groupFx(t, 1, false)
	k0, _ := f.firstKey(f.m1, oncall, f.m1, f.m2)
	a := f.groupGrant(ver, f.m1, k0, 0)
	m5, m6 := f.m5(), f.m6()
	f.addMember(m5, "m5", "ops")
	f.addMember(m6, "m6", "ops")
	n := f.s.ChainLen()
	storeFail = func(op string) bool { return op == "chain-revoke" }
	f.groupMembers(oncall, []*identity.Identity{m5, m6}, []*identity.Identity{f.m1, f.m2})
	f.s.tick(f.clk.Add(time.Second))
	storeFail = nil
	if must(f.s.st.Grant(a)).Revoked {
		t.Fatal("revoked without its record")
	}
	f.s.tick(f.clk.Add(time.Second))
	if !must(f.s.st.Grant(a)).Revoked {
		t.Fatal("the next tick did not revoke the grant")
	}
	var revokes []chain.Record
	for _, r := range f.chainRecs(n) {
		if r.Kind == chain.KindRevoke {
			revokes = append(revokes, r)
		}
	}
	if len(revokes) != 1 || revokes[0].Grant != a || revokes[0].Actor != f.s.nodeID {
		t.Fatalf("revocation records %+v", revokes)
	}
}

// TestChainProofsBudget (review minor 6): a team admin asking for 64
// records of the largest body gets an answer within MaxFrame; the records
// past the budget are left out (the first ones are served, in order).
func TestChainProofsBudget(t *testing.T) {
	f := newFx(t)
	f.team()
	var idx []uint64
	for range proto.MaxProofIndices {
		idx = append(idx, f.s.AppendChainForTest(chain.Record{Kind: chain.KindEvent, Time: f.clk.Now().Unix(), Actor: kid(f.m1),
			Body: bytes.Repeat([]byte{7}, chain.MaxBody)}))
	}
	f.publishChain()
	resp := f.ok(f.sess(f.f1), proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: f.s.ChainLen(), Indices: idx}.Marshal())
	if len(resp) > proto.MaxFrame {
		t.Fatalf("answer of %d bytes", len(resp))
	}
	pr, err := proto.UnmarshalChainProofs(resp)
	if err != nil {
		t.Fatal(err)
	}
	if len(pr.Records) == 0 || len(pr.Records) == len(idx) {
		t.Fatalf("%d of %d records served", len(pr.Records), len(idx))
	}
	for i, l := range pr.Records {
		if l.Index != idx[i] {
			t.Fatalf("record %d is index %d", i, l.Index)
		}
	}
}

// TestRevokeOrphansRecordFailRetried: when the revocation record of a
// grant a completed key left behind fails, the grant stays unrevoked and
// the group's orphan mark is kept; a later tick revokes it and records the
// revocation once, by the server.
func TestRevokeOrphansRecordFailRetried(t *testing.T) {
	f, ver, k0, p0, a, b := rekeyFx(t)
	p1 := f.rekeyOne(ver, p0, a, b)
	d := f.injectGrant(ver, f.m2, k0)
	m4 := f.m4()
	f.addMember(m4, "m4", "ops")
	f.groupMembers(oncall, []*identity.Identity{m4}, nil)
	f.groupMembers(oncall, nil, []*identity.Identity{m4})
	f.mustKeyJob(f.m1, oncall, 2, 1)
	sk2, p2 := f.newKey(f.m1, oncall)
	if perr := f.putKey(f.m1, sk2); perr != nil {
		t.Fatal(perr)
	}
	if perr := f.putWraps(f.m1, p2, f.m1, f.m2); perr != nil {
		t.Fatal(perr)
	}
	n := f.s.ChainLen()
	defer func() { storeFail = nil }()
	storeFail = func(op string) bool { return op == "chain-revoke" }
	for _, id := range [][16]byte{a, b} {
		v, _ := f.getGrant(f.m1, id)
		if perr := f.putRewraps(f.m1, f.rewrapList(ver, f.m1, id, p1, v.Rewraps, p2.Key())); perr != nil {
			t.Fatal(perr)
		}
	}
	if !f.keyComplete(oncall, 2) {
		t.Fatal("rekey 2 not complete")
	}
	if must(f.s.st.Grant(d)).Revoked {
		t.Fatal("revoked without its record")
	}
	f.s.mu.Lock()
	rekey, marked := f.s.orphans[oncall]
	f.s.mu.Unlock()
	if !marked || rekey != 2 {
		t.Fatalf("orphan mark %v at rekey %d", marked, rekey)
	}
	f.s.tick(f.clk.Add(time.Second))
	if must(f.s.st.Grant(d)).Revoked {
		t.Fatal("revoked without its record at a failing tick")
	}
	storeFail = nil
	f.s.tick(f.clk.Add(time.Second))
	if !must(f.s.st.Grant(d)).Revoked {
		t.Fatal("a later tick did not revoke the orphan")
	}
	f.s.mu.Lock()
	_, marked = f.s.orphans[oncall]
	f.s.mu.Unlock()
	if marked {
		t.Fatal("the orphan mark stayed after the revocation")
	}
	var revokes []chain.Record
	for _, r := range f.chainRecs(n) {
		if r.Kind == chain.KindRevoke {
			revokes = append(revokes, r)
		}
	}
	if len(revokes) != 1 || revokes[0].Grant != d || revokes[0].Actor != f.s.nodeID {
		t.Fatalf("revocation records %+v", revokes)
	}
}

// TestChainNoRecordGroupKeyBelowComplete: a key at the group's rekey while
// a complete key above it is stored is refused before it is recorded or
// stored. keyJobFrom refuses it first (CodeRefused: it offers no key job
// while the latest complete key is at or above the group's rekey), so
// putGroupKey's own below-complete check (CodeConflict) is a backstop no
// request reaches today; this pins that the refusal leaves no record.
func TestChainNoRecordGroupKeyBelowComplete(t *testing.T) {
	f, _, _ := groupFx(t, 1, false)
	gk := PutGroupKeyForTest(t, f.s, oncall, 3, true)
	f.holdWraps(gk, f.m1, f.m2)
	sk, _ := f.newKey(f.m1, oncall) // at the group's rekey, 0
	n := f.s.ChainLen()
	perr := f.putKey(f.m1, sk)
	if perr == nil || perr.Code != proto.CodeRefused {
		t.Fatalf("a key below the complete rekey: %v", perr)
	}
	if f.s.ChainLen() != n {
		t.Fatal("a refused group key was recorded")
	}
	if _, err := f.s.st.GroupKey(oncall, 0); err == nil {
		t.Fatal("a refused group key was stored")
	}
}

// TestChainNoRecordMailboxFull: a request when every admin's mailbox is
// full (not the per-member held limit) is refused with CodeFull, and is
// neither recorded nor stored.
func TestChainNoRecordMailboxFull(t *testing.T) {
	f := newFx(t)
	f.team()
	item := [16]byte{0x84}
	f.putItem(item, "ops", items.TierSensitive)
	f.s.maxMailbox = 1
	f.s.mu.Lock()
	admins := f.s.scopeAdmins("ops")
	f.s.mu.Unlock()
	for id := range admins {
		for f.s.st.MailCount(id) < f.s.maxMailbox {
			if _, err := f.s.st.Deliver(id, proto.MailRequest, []byte("filler"), 0, false); err != nil {
				t.Fatal(err)
			}
		}
		if f.s.st.HeldFrom(id, kid(f.m1)) >= f.s.maxHeldRequests {
			t.Fatal("setup: the held limit, not the mailbox, would refuse")
		}
	}
	r := items.Request{RequestID: [16]byte{0x84}, ItemID: item, Want: time.Hour}
	envs, err := items.SealRequestReason(f.s.cur, testTeam, "ops", kid(f.m1), &r, "deploy")
	if err != nil {
		t.Fatal(err)
	}
	n := f.s.ChainLen()
	f.refused(f.sess(f.m1), proto.TypePostRequest, proto.Reasoned{Signed: must(items.NewRequest(f.m1, r)).Marshal(), Envelopes: envs}.Marshal(), proto.CodeFull)
	if f.s.ChainLen() != n {
		t.Fatal("a request no mailbox can take was recorded")
	}
	if _, _, err := f.s.st.Request(r.RequestID); err == nil {
		t.Fatal("a request no mailbox can take was stored")
	}
}

// ---- reports (TypeChainRecords, Task 11) ----

// pagedRecords is one member's whole ChainRecords answer for a filter:
// the records (each proof checked against its page's head) with their
// indices, the batches (a batch over two pages merged), and the pages.
type pagedRecords struct {
	idx     []uint64
	recs    []chain.Record
	batches []proto.ReportBatch
	pages   [][]byte
	roots   map[uint64][32]byte // each batch's root, from its record
	// capped is the capped rows' K summed by member and version over
	// the pages, cappedAt their proven leaves' indices (T12-5).
	capped   map[memberV]uint32
	cappedAt []uint64
}

// kinds is the records' kinds, in order.
func (p pagedRecords) kinds() []chain.Kind {
	var out []chain.Kind
	for _, r := range p.recs {
		out = append(out, r.Kind)
	}
	return out
}

// alerts is every batch alert, in order.
func (p pagedRecords) alerts() []proto.Alert {
	var out []proto.Alert
	for _, b := range p.batches {
		out = append(out, b.Alerts...)
	}
	return out
}

// chainRecordsOf pages through id's ChainRecords answer for flt from the
// start, checking each page: the head decodes, every proof verifies at
// its chain reference, the log node signed the page with its request
// (T11-6), every alert is proven in its batch's record (T11-5), indices
// ascend across pages, and the cursor moves.
func (f *fx) chainRecordsOf(id *identity.Identity, flt chain.Filter) pagedRecords {
	f.t.Helper()
	var out pagedRecords
	q := proto.ChainRecordsReq{Filter: flt}
	for range 10000 {
		b := f.ok(f.sess(id), proto.TypeChainRecords, q.Marshal())
		out.pages = append(out.pages, b)
		l, err := proto.UnmarshalChainRecordList(b)
		if err != nil {
			f.t.Fatal(err)
		}
		ch, err := proto.UnmarshalCoSigned(l.Head)
		if err != nil {
			f.t.Fatal(err)
		}
		var ref chain.Ref
		for _, r := range ch.Head.Chains {
			if r.Shard == f.logChain() {
				ref = r
			}
		}
		for _, r := range l.Records {
			if len(out.idx) > 0 && r.Index <= out.idx[len(out.idx)-1] || r.Index < q.After {
				f.t.Fatalf("record %d after %v (cursor %d)", r.Index, out.idx, q.After)
			}
			if err := merkle.VerifyInclusion(r.Index, ref.Size, chain.LeafHash(r.Leaf), r.Proof, ref.Root); err != nil {
				f.t.Fatalf("record %d: %v", r.Index, err)
			}
			rec, err := chain.Unmarshal(r.Leaf)
			if err != nil {
				f.t.Fatal(err)
			}
			out.idx, out.recs = append(out.idx, r.Index), append(out.recs, rec)
		}
		end := l.Next
		for _, c := range l.Capped {
			r := c.Leaf
			if err := merkle.VerifyInclusion(r.Index, ref.Size, chain.LeafHash(r.Leaf), r.Proof, ref.Root); err != nil {
				f.t.Fatalf("capped row %d: %v", r.Index, err)
			}
			rec, err := chain.Unmarshal(r.Leaf)
			if err != nil || rec.Kind != chain.KindEvent || flt.By != chain.ByItem || rec.Item != flt.Item || r.Index < q.After || r.Index >= end {
				f.t.Fatalf("capped row %d (page %d..%d): %+v %v", r.Index, q.After, end, rec, err)
			}
			if out.capped == nil {
				out.capped = map[memberV]uint32{}
			}
			out.capped[memberV{rec.Actor, rec.Item, rec.V}] += c.K
			out.cappedAt = append(out.cappedAt, r.Index)
		}
		sum := proto.PageSummary(f.s.pub.TeamID, kid(id), flt, l.Head, q.After, q.Token, l.Page())
		if err := (wire.Signed{Alg: wire.AlgEd25519, Signer: f.s.nodeID, Domain: proto.DomainReportPage, Body: sum, Sig: l.Sig}).Verify(f.s.cfg.NodeKey.Public().(ed25519.PublicKey)); err != nil {
			f.t.Fatalf("page signature: %v", err)
		}
		for _, b := range l.Batches {
			continued := len(out.batches) > 0 && out.batches[len(out.batches)-1].Index == b.Index
			var root [32]byte
			switch {
			case b.Gap != 0:
			case continued:
				root = out.roots[b.Index]
			default:
				if err := merkle.VerifyInclusion(b.Index, ref.Size, chain.LeafHash(b.Record), b.RecordProof, ref.Root); err != nil {
					f.t.Fatalf("batch %d's record: %v", b.Index, err)
				}
				rec, err := chain.Unmarshal(b.Record)
				if err != nil || rec.Kind != chain.KindAlertBatch {
					f.t.Fatalf("batch %d's record: %+v %v", b.Index, rec, err)
				}
				root = rec.Digest
				if out.roots == nil {
					out.roots = map[uint64][32]byte{}
				}
				out.roots[b.Index] = root
			}
			for k, a := range b.Alerts {
				if err := b.Proofs[k].Verify(proto.AlertLeaf(b.Proofs[k].Salt, a), root); err != nil {
					f.t.Fatalf("batch %d alert %d: %v", b.Index, k, err)
				}
			}
			if len(b.Overflow) > 0 {
				if err := b.OverflowProof.Verify(proto.OverflowLeaf(b.OverflowProof.Salt, b.Overflow), root); err != nil {
					f.t.Fatalf("batch %d's counts: %v", b.Index, err)
				}
			}
			if continued {
				out.batches[len(out.batches)-1].Alerts = append(out.batches[len(out.batches)-1].Alerts, b.Alerts...)
				if b.Overflow != nil || b.Gap != 0 || len(b.Record) != 0 {
					f.t.Fatalf("batch %d's second part carries counts, a gap or a record", b.Index)
				}
				continue
			}
			out.batches = append(out.batches, b)
		}
		if !l.More {
			return out
		}
		if l.Next < q.After || l.Next == q.After && bytes.Equal(l.Token, q.Token) {
			f.t.Fatalf("the cursor does not move: %d after %d", l.Next, q.After)
		}
		q.After, q.Token = l.Next, l.Token
	}
	f.t.Fatal("pages do not end")
	return out
}

// TestChainRecordsFilterAndAccess (Task 11, ruling 1): ChainRecords
// returns, by item, member or scope, only the records canRead lets the
// caller read, filtered before paging: a plain member its own actions and
// the version records it fetched, never an alert, denial or setting about
// it, a flag, or a batch; a scope admin its scopes' records only; a team
// admin all but batches; a member asking by member for someone else it
// shares no record with gets an empty list. Paging (by size, and by the
// window, whose empty pages still move on) returns every record exactly
// once; a witness may not ask.
func TestChainRecordsFilterAndAccess(t *testing.T) {
	f := settingsFx(t) // m1 an admin of ops; f1, f2 team admins
	f.addMember(f.m3, "m3", "eng")
	opsItem, engItem := [16]byte{0x71}, [16]byte{0x72}
	f.putItem(opsItem, "ops", items.TierStandard)
	f.putItem(engItem, "eng", items.TierStandard)
	m1, m2, m3 := kid(f.m1), kid(f.m2), kid(f.m3)
	if _, perr := f.getVersion(f.m2, opsItem); perr != nil {
		t.Fatal(perr)
	}
	event := func(id *identity.Identity, body string) {
		f.ok(f.sess(id), proto.TypePostAudit, proto.Blob{Data: wire.Sign(id.Sign, proto.DomainAudit, []byte(body)).Marshal()}.Marshal())
	}
	event(f.m2, string(proto.AuditEvent{Kind: "team-use", ItemID: opsItem, V: 1}.Marshal())) // under the item
	event(f.m3, "m3's event")
	at := f.clk.Now().Unix()
	alert := f.s.AppendChainForTest(chain.Record{Kind: chain.KindAlert, Time: at, Actor: f.s.nodeID, Subject: m2, Scope: "ops", Item: opsItem})
	deny := f.s.AppendChainForTest(chain.Record{Kind: chain.KindDeny, Time: at, Actor: m1, Subject: m2, Scope: "ops", Item: opsItem})
	setting := f.s.AppendChainForTest(chain.Record{Kind: chain.KindSetting, Time: at, Actor: kid(f.f1), Scope: "ops", Item: opsItem})
	flag := f.s.AppendChainForTest(chain.Record{Kind: chain.KindFlag, Time: at, Actor: f.s.nodeID, Subject: m2})
	f.s.FlushAlertsForTest()
	f.s.mu.Lock()
	f.s.alertBatch()
	f.s.mu.Unlock()
	f.publishChain()

	byItem := chain.Filter{By: chain.ByItem, Item: opsItem}
	all := f.chainRecordsOf(f.f1, byItem)
	if got, want := all.kinds(), []chain.Kind{chain.KindVersion, chain.KindFetch, chain.KindEvent, chain.KindAlert, chain.KindDeny, chain.KindSetting}; !slices.Equal(got, want) {
		t.Fatalf("team admin, by item: %v, want %v", got, want)
	}
	// m2's event is its own and the team admins' (scope ""), not ops's.
	if got := f.chainRecordsOf(f.m1, byItem); !slices.Equal(got.idx, slices.Delete(slices.Clone(all.idx), 2, 3)) {
		t.Fatalf("ops admin, by item: %v, want %v but the event", got.idx, all.idx)
	}
	if got, want := f.chainRecordsOf(f.m2, byItem).kinds(), []chain.Kind{chain.KindVersion, chain.KindFetch, chain.KindEvent}; !slices.Equal(got, want) {
		t.Fatalf("m2, by an item it fetched: %v, want %v", got, want)
	}
	if got := f.chainRecordsOf(f.m3, byItem); len(got.recs) != 0 || len(got.pages) != 1 {
		t.Fatalf("m3, by an item of another scope: %v", got.kinds())
	}
	self := f.chainRecordsOf(f.m2, chain.Filter{By: chain.ByMember, Member: m2})
	for _, r := range self.recs {
		if r.Actor != m2 || r.Kind == chain.KindAlert || r.Kind == chain.KindDeny || r.Kind == chain.KindFlag {
			t.Fatalf("m2 by itself reads %+v", r)
		}
	}
	if len(self.recs) != 2 || len(self.batches) != 0 {
		t.Fatalf("m2 by itself: %v", self.kinds())
	}
	if got := f.chainRecordsOf(f.m2, chain.Filter{By: chain.ByMember, Member: m3}); len(got.recs) != 0 {
		t.Fatalf("m2 by m3: %v", got.kinds())
	}
	byF1 := f.chainRecordsOf(f.m1, chain.Filter{By: chain.ByMember, Member: kid(f.f1)})
	for _, r := range byF1.recs {
		if r.Scope != "ops" {
			t.Fatalf("ops admin by f1 reads a record of scope %q: %+v", r.Scope, r)
		}
	}
	if !slices.Contains(byF1.kinds(), chain.KindSetting) {
		t.Fatalf("ops admin by f1: %v", byF1.kinds())
	}
	team := f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByScope})
	if !slices.Contains(team.idx, flag) || slices.Contains(team.kinds(), chain.KindAlertBatch) {
		t.Fatalf("team admin, scope \"\": %v", team.kinds())
	}
	if got := f.chainRecordsOf(f.m1, chain.Filter{By: chain.ByScope}); slices.Contains(got.idx, flag) {
		t.Fatal("a scope admin reads a flag")
	}
	if got := f.chainRecordsOf(f.m1, chain.Filter{By: chain.ByScope, Scope: "eng"}); len(got.recs) != 0 {
		t.Fatalf("ops admin, scope eng: %v", got.kinds())
	}
	if got := f.chainRecordsOf(f.m1, chain.Filter{By: chain.ByScope, Scope: "ops"}); !slices.Contains(got.idx, alert) ||
		!slices.Contains(got.idx, deny) || !slices.Contains(got.idx, setting) {
		t.Fatalf("ops admin, scope ops: %v", got.kinds())
	}
	if got := f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByItem, Item: opsItem, Since: at + 1}); len(got.recs) != 0 {
		t.Fatalf("since after every record: %v", got.kinds())
	}

	// Paging: 600 events by m2, with an alert about it among them.
	from := f.s.ChainLen()
	for i := range 600 {
		event(f.m2, fmt.Sprint("event ", i))
		if i == 300 {
			f.s.AppendChainForTest(chain.Record{Kind: chain.KindAlert, Time: at, Actor: f.s.nodeID, Subject: m2, Scope: "ops"})
		}
	}
	last := f.s.ChainLen() - 1
	f.publishChain()
	mine := f.chainRecordsOf(f.m2, chain.Filter{By: chain.ByMember, Member: m2})
	if len(mine.recs) != 602 || len(mine.pages) != 3 || mine.idx[len(mine.idx)-1] != last {
		t.Fatalf("m2's %d records in %d pages", len(mine.recs), len(mine.pages))
	}
	if n := len(f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByMember, Member: m2}).recs); n != 602+4 {
		t.Fatalf("team admin by m2: %d records", n)
	}
	defer func(w uint64) { chainWindow = w }(chainWindow)
	chainWindow = 64
	windowed := f.chainRecordsOf(f.m2, chain.Filter{By: chain.ByMember, Member: m2})
	if !slices.Equal(windowed.idx, mine.idx) || len(windowed.pages) <= int(f.s.ChainLen()-from)/64 {
		t.Fatalf("windowed: %d records in %d pages", len(windowed.recs), len(windowed.pages))
	}
	other := f.chainRecordsOf(f.m3, chain.Filter{By: chain.ByMember, Member: m2})
	if len(other.recs) != 0 || len(other.pages) != int((f.s.ChainLen()+63)/64) {
		t.Fatalf("m3 by m2: %d records in %d pages", len(other.recs), len(other.pages))
	}
	f.closed(newSession(f.wit.pub), proto.TypeChainRecords, proto.ChainRecordsReq{Filter: byItem}.Marshal())
	// A member's event naming a version that does not exist is its own
	// claim: indexed under the item for reports, never as a version
	// written (a flag's resolution, P6-16) or a version touched.
	event(f.m2, string(proto.AuditEvent{Kind: "team-use", ItemID: opsItem, V: 9}.Marshal()))
	f.s.mu.Lock()
	_, written := f.s.chainIdx.byVersion[itemV{opsItem, 9}]
	touched := f.s.chainIdx.touched[memberV{m2, opsItem, 9}]
	f.s.mu.Unlock()
	if written || touched != 0 {
		t.Fatalf("an event made version 9 written (%v) or touched (%v)", written, touched)
	}
}

// batchFile is the path of alert batch i's file.
func (f *fx) batchFile(i uint64) string {
	f.t.Helper()
	body, err := f.s.st.AlertBatch(i)
	if err != nil {
		f.t.Fatal(err)
	}
	var path string
	filepath.WalkDir(f.dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Base(filepath.Dir(p)) == "alertbatch" {
			if got, _ := os.ReadFile(p); bytes.Equal(got, body) {
				path = p
			}
		}
		return nil
	})
	if path == "" {
		f.t.Fatalf("no file for batch %d", i)
	}
	return path
}

// batchOf queues each alert (with its exclusions, ex[i]) and writes one
// batch of them; it returns the batch's index.
func (f *fx) batchOf(alerts []proto.Alert, ex ...[][32]byte) uint64 {
	f.t.Helper()
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	for i, a := range alerts {
		var x [][32]byte
		if i < len(ex) {
			x = ex[i]
		}
		f.s.raiseKeyed(a, false, uint64(len(f.s.chainLeaves)), 0, x)
	}
	f.s.alertBatch()
	return uint64(len(f.s.chainLeaves)) - 1
}

// TestChainRecordsBatchAlerts (Task 11, rulings T8-7, R3, R9): an
// admin's report holds the alerts about members it may see, read from
// the batches in chain order through alertBatchOf: never its subject's
// nor one it is excluded from, a scope admin only its scopes'; the
// filter selects them by item, subject or scope; a batch file lost or
// changed is a gap in the report, which goes on; a team admin gets each
// batch's overflow counts, a scope admin none; a plain member no batch.
func TestChainRecordsBatchAlerts(t *testing.T) {
	f := settingsFx(t) // m1 an admin of ops
	f.addMember(f.m3, "m3", "ops")
	m1, m2, m3 := kid(f.m1), kid(f.m2), kid(f.m3)
	x := [16]byte{0x7a}
	a1 := proto.Alert{Rule: proto.RuleOffHours, Scope: "ops", Subject: m2, Count: 1, Note: "a1"}
	a2 := proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: m1, Item: x, Count: 1, Note: "a2"}
	a3 := proto.Alert{Rule: proto.RuleRequestBurst, Scope: "eng", Subject: m3, Count: 1, Note: "a3"}
	f.s.mu.Lock()
	f.s.alertOverflow[proto.RuleLateUse] = 4
	f.s.mu.Unlock()
	b1 := f.batchOf([]proto.Alert{a1, a2, a3}, [][32]byte{m1}) // the counts stay in every later batch
	b2 := f.batchOf([]proto.Alert{{Rule: proto.RuleOffHours, Scope: "ops", Subject: m2, Count: 1, Note: "lost"}})
	b3 := f.batchOf([]proto.Alert{{Rule: proto.RuleOffHours, Scope: "ops", Subject: m2, Count: 1, Note: "changed"}})
	b4 := f.batchOf([]proto.Alert{{Rule: proto.RuleOffHours, Scope: "ops", Subject: m3, Count: 1, Note: "a4"}})
	f.publishChain()
	if err := os.Remove(f.batchFile(b2)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.batchFile(b3), []byte("not the batch"), 0o600); err != nil {
		t.Fatal(err)
	}
	notes := func(p pagedRecords) []string {
		var out []string
		for _, a := range p.alerts() {
			if a.Chain == proto.NoChain || !slices.ContainsFunc(p.batches, func(b proto.ReportBatch) bool { return b.Index == a.Chain }) {
				t.Fatalf("alert %q names batch %d", a.Note, a.Chain)
			}
			out = append(out, a.Note)
		}
		return out
	}
	gaps := func(p pagedRecords) map[uint64]uint8 {
		out := map[uint64]uint8{}
		for _, b := range p.batches {
			if b.Gap != 0 {
				out[b.Index] = b.Gap
			}
		}
		return out
	}
	ops := chain.Filter{By: chain.ByScope, Scope: "ops"}
	team := f.chainRecordsOf(f.f1, ops)
	if got := notes(team); !slices.Equal(got, []string{"a2", "a1", "a4"}) { // decoy alerts first in a batch
		t.Fatalf("team admin, scope ops: %v", got)
	}
	if want := map[uint64]uint8{b2: proto.GapLost, b3: proto.GapChanged}; !reflect.DeepEqual(gaps(team), want) {
		t.Fatalf("gaps %v, want %v", gaps(team), want)
	}
	if team.batches[0].Index != b1 || team.batches[0].Overflow[proto.RuleLateUse] != 4 {
		t.Fatalf("the first batch: %+v", team.batches[0])
	}
	admin := f.chainRecordsOf(f.m1, ops)
	if got := notes(admin); !slices.Equal(got, []string{"a4"}) || admin.alerts()[0].Chain != b4 {
		t.Fatalf("ops admin (a1 kept from it, a2 about it): %v", got)
	}
	for _, b := range admin.batches {
		if b.Overflow != nil || b.Index == b1 {
			t.Fatalf("ops admin gets %+v", b)
		}
	}
	if len(gaps(admin)) != 0 {
		t.Fatalf("ops admin's gaps %v (the team admins' only, Minor 4)", gaps(admin))
	}
	// Overflow counts go with a batch of alerts the report holds, never
	// alone: the later batches carrying only counts are not sent.
	for _, b := range team.batches {
		if b.Gap == 0 && len(b.Alerts) == 0 {
			t.Fatalf("team admin gets a batch for its counts alone: %+v", b)
		}
	}
	if got := f.chainRecordsOf(f.m2, ops); len(got.batches) != 0 {
		t.Fatalf("a plain member gets batches %+v", got.batches)
	}
	if got := notes(f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByMember, Member: m2})); !slices.Equal(got, []string{"a1"}) {
		t.Fatalf("team admin, by m2: %v", got)
	}
	if got := notes(f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByItem, Item: x})); !slices.Equal(got, []string{"a2"}) {
		t.Fatalf("team admin, by the item: %v", got)
	}
	if got := notes(f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByScope, Scope: "eng"})); !slices.Equal(got, []string{"a3"}) {
		t.Fatalf("team admin, scope eng: %v", got)
	}
	if got := notes(f.chainRecordsOf(f.m1, chain.Filter{By: chain.ByScope, Scope: "eng"})); len(got) != 0 {
		t.Fatalf("ops admin, scope eng: %v", got)
	}
}

// TestChainRecordsCursorToken (Minor 4): a page cut inside a batch
// gives an opaque token, which opens only for its caller, filter and
// batch: another member's, another filter's, another batch's or an edited
// token is refused; and each batch file has its own random seed.
func TestChainRecordsCursorToken(t *testing.T) {
	f := settingsFx(t)
	var alerts []proto.Alert
	for i := range 300 {
		alerts = append(alerts, proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{byte(i), byte(i >> 8), 1}, Item: [16]byte{9}, Count: 1})
	}
	b := f.batchOf(alerts)
	b2 := f.batchOf(alerts[:1])
	f.publishChain()
	flt := chain.Filter{By: chain.ByItem, Item: [16]byte{9}}
	q := proto.ChainRecordsReq{Filter: flt}
	var l proto.ChainRecordList
	for {
		var err error
		l, err = proto.UnmarshalChainRecordList(f.ok(f.sess(f.f1), proto.TypeChainRecords, q.Marshal()))
		if err != nil {
			t.Fatal(err)
		}
		if len(l.Token) > 0 || !l.More {
			break
		}
		q.After = l.Next
	}
	if l.Next != b || len(l.Token) != proto.CursorTokenSize {
		t.Fatalf("no cut inside batch %d: next %d, token %x", b, l.Next, l.Token)
	}
	good := proto.ChainRecordsReq{Filter: flt, After: l.Next, Token: l.Token}
	f.ok(f.sess(f.f1), proto.TypeChainRecords, good.Marshal())
	edited := good
	edited.Token = append([]byte{}, good.Token...)
	edited.Token[0] ^= 1
	for name, c := range map[string]struct {
		id *identity.Identity
		q  proto.ChainRecordsReq
	}{
		"another member": {f.f2, good},
		"another filter": {f.f1, proto.ChainRecordsReq{Filter: chain.Filter{By: chain.ByScope, Scope: "ops"}, After: good.After, Token: good.Token}},
		"another batch":  {f.f1, proto.ChainRecordsReq{Filter: flt, After: b2, Token: good.Token}},
		"edited":         {f.f1, edited},
	} {
		t.Log(name)
		f.refused(f.sess(c.id), proto.TypeChainRecords, c.q.Marshal(), proto.CodeRefused)
	}
	seeds := map[[32]byte]bool{}
	for _, i := range []uint64{b, b2} {
		ab, err := f.s.alertBatchOf(i)
		if err != nil || ab.Seed == ([32]byte{}) || seeds[ab.Seed] {
			t.Fatalf("batch %d: seed %x %v", i, ab.Seed, err)
		}
		seeds[ab.Seed] = true
	}
}

// TestCursorKeyNotNodeKey (F-1): the cursor key is the server's own
// random key, made in New: a token is cut and opened without reading the
// node key (here removed, so a Seed() call would panic), a server on the
// same node key does not open another's token, and Close wipes the key.
func TestCursorKeyNotNodeKey(t *testing.T) {
	f := newFx(t)
	id := [32]byte{1}
	flt := chain.Filter{By: chain.ByItem, Item: [16]byte{9}}
	node := f.s.cfg.NodeKey
	f.s.cfg.NodeKey = nil
	tok := f.s.cursorToken(id, flt, 7, 3)
	skip, ok := f.s.cursorSkip(id, flt, 7, tok)
	f.s.cfg.NodeKey = node
	if !ok || skip != 3 {
		t.Fatalf("token opened to %d %v; want 3 true", skip, ok)
	}
	k := f.s.cursorK
	if len(k) != 32 || bytes.Equal(k, make([]byte, 32)) {
		t.Fatalf("cursor key %x", k)
	}
	old := f.s
	f.reopen() // the same node key
	if _, ok := f.s.cursorSkip(id, flt, 7, tok); ok {
		t.Fatal("a server on the same node key opened another server's cursor token")
	}
	if !bytes.Equal(old.cursorK, make([]byte, 32)) {
		t.Fatalf("Close left the cursor key: %x", old.cursorK)
	}
}

// TestChainRecordsBatchSplit: a batch whose alerts run past a page is
// split over pages, each alert served exactly once and its counts once;
// and with maxPageBatches batches a page, every batch is still walked.
func TestChainRecordsBatchSplit(t *testing.T) {
	f := settingsFx(t)
	var alerts []proto.Alert
	for i := range 600 {
		alerts = append(alerts, proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{byte(i), byte(i >> 8), 1}, Item: [16]byte{9}, Count: 1})
	}
	f.s.mu.Lock()
	f.s.alertOverflow[proto.RuleOffHours] = 2
	f.s.mu.Unlock()
	b := f.batchOf(alerts)
	f.publishChain()
	p := f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByItem, Item: [16]byte{9}})
	// Later batches (the heads' ticks write them) carry the counts still
	// not named, and no alert.
	if len(p.pages) != 3 || p.batches[0].Index != b || len(p.batches[0].Alerts) != 600 || p.batches[0].Overflow[proto.RuleOffHours] != 2 ||
		len(p.alerts()) != 600 {
		t.Fatalf("%d pages, %d batches", len(p.pages), len(p.batches))
	}
	seen := map[[32]byte]bool{}
	for _, a := range p.alerts() {
		if seen[a.Subject] {
			t.Fatalf("alert about %x twice", a.Subject[:3])
		}
		seen[a.Subject] = true
	}
	defer func(n int) { maxPageBatches = n }(maxPageBatches)
	maxPageBatches = 2
	var want []uint64
	for i := range 5 {
		want = append(want, f.batchOf([]proto.Alert{{Rule: proto.RuleOffHours, Scope: "ops", Subject: [32]byte{byte(i), 2}, Count: 1}}))
	}
	f.publishChain()
	p = f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByScope, Scope: "ops"})
	var got []uint64
	for _, b := range p.batches {
		if len(b.Alerts) > 0 && b.Alerts[0].Rule == proto.RuleOffHours {
			got = append(got, b.Index)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("batches %v, want %v", got, want)
	}
}

// TestChainRecordsDecoyParity (Task 11, ruling 3): a plain member that
// fetched a decoy and a normal item the same way gets the same answer
// for each, but for their ids: the same records, sizes and pages; the
// decoy's mark and its alert reach it in no report. An admin of another
// scope reads the same from disk for each too (T11-7), and the decoy's
// scope admin still reads its mark.
func TestChainRecordsDecoyParity(t *testing.T) {
	f := settingsFx(t)
	f.addMember(f.m3, "m3", "eng")
	f.scopeAdmin(f.m3, "eng", true)
	f.putItem(baitItem, "ops", items.TierStandard)
	f.putItem(realItem, "ops", items.TierStandard)
	f.mark(baitItem, 1, true)
	for _, item := range [][16]byte{baitItem, realItem} {
		if _, perr := f.getVersion(f.m2, item); perr != nil {
			t.Fatal(perr)
		}
	}
	f.s.FlushAlertsForTest()
	if l := f.decoyAlerts(f.f1); len(l) != 1 || l[0].Subject != kid(f.m2) {
		t.Fatalf("decoy alerts %+v", l)
	}
	f.publishChain()
	reads := 0
	judgeHook = func(n int) { reads += n }
	defer func() { judgeHook = nil }()
	bait := f.chainRecordsOf(f.m2, chain.Filter{By: chain.ByItem, Item: baitItem})
	baitReads := reads
	reads = 0
	real := f.chainRecordsOf(f.m2, chain.Filter{By: chain.ByItem, Item: realItem})
	if baitReads != reads {
		t.Fatalf("records read from disk: %d for the decoy, %d for the normal item", baitReads, reads)
	}
	judgeHook = nil
	if !slices.Equal(bait.kinds(), real.kinds()) || len(bait.recs) != 2 || len(bait.pages) != len(real.pages) {
		t.Fatalf("decoy %v, normal %v", bait.kinds(), real.kinds())
	}
	for i := range bait.pages {
		if len(bait.pages[i]) != len(real.pages[i]) {
			t.Fatalf("page %d: %d bytes for the decoy, %d for the normal item", i, len(bait.pages[i]), len(real.pages[i]))
		}
		lb, _ := proto.UnmarshalChainRecordList(bait.pages[i])
		lr, _ := proto.UnmarshalChainRecordList(real.pages[i])
		if lb.More != lr.More || lb.Next != lr.Next || !bytes.Equal(lb.Head, lr.Head) {
			t.Fatalf("page %d differs: %+v / %+v", i, lb, lr)
		}
	}
	for _, flt := range []chain.Filter{{By: chain.ByMember, Member: kid(f.m2)}, {By: chain.ByScope, Scope: "ops"}} {
		p := f.chainRecordsOf(f.m2, flt)
		if slices.Contains(p.kinds(), chain.KindSetting) || len(p.batches) != 0 {
			t.Fatalf("m2 reads the mark or its alert: %v", p.kinds())
		}
	}
	if got := f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByItem, Item: baitItem}); len(got.alerts()) != 1 || got.alerts()[0].Subject != kid(f.m2) {
		t.Fatalf("team admin, by the decoy: %+v", got.alerts())
	}
	reads = 0
	judgeHook = func(n int) { reads += n }
	engBait := f.chainRecordsOf(f.m3, chain.Filter{By: chain.ByItem, Item: baitItem})
	baitReads = reads
	reads = 0
	engReal := f.chainRecordsOf(f.m3, chain.Filter{By: chain.ByItem, Item: realItem})
	judgeHook = nil
	if baitReads != reads || len(engBait.recs) != len(engReal.recs) {
		t.Fatalf("eng admin: %d records read from disk for the decoy, %d for the normal item (%d, %d records)", baitReads, reads,
			len(engBait.recs), len(engReal.recs))
	}
	if k := f.chainRecordsOf(f.m1, chain.Filter{By: chain.ByItem, Item: baitItem}).kinds(); !slices.Contains(k, chain.KindSetting) {
		t.Fatalf("the ops admin does not read the decoy's mark: %v", k)
	}
}

// TestBatchTreeCache (T11-7): a batch's tree is built once and reused
// while its record and file are the bytes it was built from; a file
// changed or lost after it was cached is still a gap, and drops it.
func TestBatchTreeCache(t *testing.T) {
	f := settingsFx(t)
	builds := 0
	var b uint64
	batchTreeHook = func(i uint64) {
		if i == b {
			builds++
		}
	}
	defer func() { batchTreeHook = nil }()
	b = f.batchOf([]proto.Alert{{Rule: proto.RuleOffHours, Scope: "ops", Subject: kid(f.m2), Count: 1, Note: "cached"}})
	f.publishChain()
	ops := chain.Filter{By: chain.ByScope, Scope: "ops"}
	gapOf := func() (uint8, int) {
		t.Helper()
		for _, rb := range f.chainRecordsOf(f.f1, ops).batches {
			if rb.Index == b {
				return rb.Gap, len(rb.Alerts)
			}
		}
		return 0, 0
	}
	for range 3 {
		if gap, n := gapOf(); gap != 0 || n != 1 {
			t.Fatalf("batch %d: gap %d, %d alerts", b, gap, n)
		}
	}
	if _, _, err := f.s.alertBatchTree(b); err != nil || builds != 1 {
		t.Fatalf("%d builds of one batch read four times (%v)", builds, err)
	}
	path := f.batchFile(b)
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(slices.Clone(orig[:len(orig)-1]), orig[len(orig)-1]^1), 0o600); err != nil {
		t.Fatal(err)
	}
	if gap, _ := gapOf(); gap != proto.GapChanged || f.s.batchTrees.entries[b] != nil {
		t.Fatalf("a file changed after it was cached: gap %d, still cached", gap)
	}
	before := builds
	if err := os.WriteFile(path, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if gap, n := gapOf(); gap != 0 || n != 1 || builds != before+1 {
		t.Fatalf("the file restored: gap %d, %d alerts, %d builds", gap, n, builds)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if gap, _ := gapOf(); gap != proto.GapLost || f.s.batchTrees.entries[b] != nil {
		t.Fatalf("a file lost after it was cached: gap %d, still cached", gap)
	}
}

// TestBatchTreeCacheBounded (T11-7): the cache keeps at most
// maxCachedBatches batches, the least recently used dropped first.
func TestBatchTreeCacheBounded(t *testing.T) {
	var c batchTreeCache
	for i := range uint64(maxCachedBatches + 4) {
		c.put(i, [32]byte{byte(i)}, 10, 1, proto.AlertBatch{}, batchTree{leaf: []byte{byte(i)}})
		if i == maxCachedBatches-1 {
			if _, _, ok := c.get(0, []byte{0}, [32]byte{0}); !ok {
				t.Fatal("batch 0 not cached")
			}
		}
	}
	if c.len() != maxCachedBatches || c.bytes != maxCachedBatches*cachedBatchCost(10, 1) {
		t.Fatalf("%d cached, %d bytes", c.len(), c.bytes)
	}
	for i, want := range map[uint64]bool{0: true, 1: false, 2: false, 3: false, 4: false, 5: true, maxCachedBatches + 3: true} {
		if _, _, ok := c.get(i, []byte{byte(i)}, [32]byte{byte(i)}); ok != want {
			t.Errorf("batch %d cached: %v, want %v", i, ok, want)
		}
	}
	c.put(99, [32]byte{99}, maxCachedBatchBytes, 0, proto.AlertBatch{}, batchTree{})
	if _, _, ok := c.get(99, nil, [32]byte{99}); ok {
		t.Fatal("a batch past the byte bound is cached")
	}

	// By bytes (review Minor 5): entries each just over a third of the
	// bound, far fewer than maxCachedBatches; a third evicts the least
	// recently used of the first two, and a small one then fits beside.
	var b batchTreeCache
	big := maxCachedBatchBytes/3 + 1 - cachedBatchCost(0, 0)
	for i := range uint64(3) {
		if i == 2 {
			b.get(0, []byte{0}, [32]byte{0}) // 0 is used: 1 is the least recent
		}
		b.put(i, [32]byte{byte(i)}, big, 0, proto.AlertBatch{}, batchTree{leaf: []byte{byte(i)}})
	}
	if b.len() != 2 || b.bytes != 2*cachedBatchCost(big, 0) {
		t.Fatalf("by bytes: %d cached, %d bytes", b.len(), b.bytes)
	}
	for i, want := range map[uint64]bool{0: true, 1: false, 2: true} {
		if _, _, ok := b.get(i, []byte{byte(i)}, [32]byte{byte(i)}); ok != want {
			t.Errorf("by bytes: batch %d cached: %v, want %v", i, ok, want)
		}
	}
	b.put(9, [32]byte{9}, 10, 1, proto.AlertBatch{}, batchTree{leaf: []byte{9}})
	if b.len() != 3 || b.bytes > maxCachedBatchBytes {
		t.Fatalf("a small batch beside them: %d cached, %d bytes", b.len(), b.bytes)
	}
}
