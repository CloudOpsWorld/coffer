package server

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"coffer/internal/team/chain"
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
	want := chain.Ref{Shard: f.logChain(), Size: 3, Root: merkle.Root(leaves)}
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

// TestWitnessChainGrows: the chain grows 0 -> 2 -> 5 between candidates;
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
		size   uint64
		proofs int
	}{{2, 2, 0}, {3, 5, 1}} {
		leaves := f.appendChain(c.add)
		f.s.tick(f.clk.Add(RepublishAfter))
		if n := f.stepRec(f.wit); n != c.proofs {
			t.Fatalf("size %d: %d chain proof requests, want %d", c.size, n, c.proofs)
		}
		p := f.published()
		if want := (chain.Ref{Shard: f.logChain(), Size: c.size, Root: merkle.Root(leaves)}); len(p.Head.Chains) != 1 || p.Head.Chains[0] != want {
			t.Fatalf("published chains %+v, want %+v", p.Head.Chains, want)
		}
	}
}

// TestChainProofs: a member gets a consistency proof between two sizes of
// the chain; indices (records) are refused in this version; another
// shard, a size past the chain and an old size above the size are not
// found; a stranger may not ask.
func TestChainProofs(t *testing.T) {
	f := newFx(t)
	f.team()
	leaves := f.appendChain(5)
	m := f.sess(f.m1)
	pr, err := proto.UnmarshalChainProofs(f.ok(m, proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: 5, OldSize: 2}.Marshal()))
	if err != nil {
		t.Fatal(err)
	}
	if err := merkle.VerifyConsistency(2, 5, merkle.Root(leaves[:2]), merkle.Root(leaves), pr.Consistency); err != nil {
		t.Fatal(err)
	}
	if pr, err := proto.UnmarshalChainProofs(f.ok(m, proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: 5}.Marshal())); err != nil || len(pr.Consistency) != 0 {
		t.Fatalf("old size 0: %v %+v", err, pr)
	}
	f.refused(m, proto.TypeChainProofs, proto.ChainProofsReq{Shard: f.logChain(), Size: 5, Indices: []uint64{1}}.Marshal(), proto.CodeRefused)
	for _, r := range []proto.ChainProofsReq{
		{Shard: [32]byte{1}, Size: 5, OldSize: 2},
		{Shard: f.logChain(), Size: 6, OldSize: 2},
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
