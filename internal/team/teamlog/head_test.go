package teamlog

import (
	"crypto/ed25519"
	"errors"
	"reflect"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/wire"
)

func signHead(k ed25519.PrivateKey, h TreeHead) wire.Signed {
	return wire.Sign(k, HeadDomain, h.Marshal())
}

func TestCheckHeadQuorum(t *testing.T) {
	w := newWorld(t, 3, 2)
	st := w.start(t)
	h := headAt(st)
	srv := signHead(w.log.priv, h)
	w0, w1 := signHead(w.wits[0].priv, h), signHead(w.wits[1].priv, h)
	h2 := h
	h2.Root[0] ^= 1
	for _, c := range []struct {
		name   string
		server wire.Signed
		wits   []wire.Signed
		ok     bool
	}{
		{"1 of quorum 2", srv, []wire.Signed{w0}, false},
		{"2 of 2", srv, []wire.Signed{w0, w1}, true},
		{"duplicates count once", srv, []wire.Signed{w0, w0}, false},
		{"non-witness does not count", srv, []wire.Signed{w0, signHead(newEd(t).priv, h)}, false},
		{"front node as server", signHead(w.front.priv, h), []wire.Signed{w0, w1}, false},
		{"witness sig over another head", srv, []wire.Signed{w0, signHead(w.wits[1].priv, h2)}, false},
		{"wrong domain", srv, []wire.Signed{w0, wire.Sign(w.wits[1].priv, "teamlog/other", h.Marshal())}, false},
	} {
		wantHead(t, c.name, checkHead(st, st, CoSigned{Head: h, Server: c.server, Witnesses: c.wits}), c.ok)
	}
}

func TestCheckHeadTeamBound(t *testing.T) {
	w := newWorld(t, 1, 1)
	st := w.start(t)
	h := headAt(st)
	h.TeamID[0] ^= 1
	wantHead(t, "other team", checkHead(st, st, cosign(h, w.log.priv, w.wits[0].priv)), false)
}

var headNow = time.Unix(1765584000+3600, 0)

func cosign(h TreeHead, server ed25519.PrivateKey, wits ...ed25519.PrivateKey) CoSigned {
	ch := CoSigned{Head: h, Server: signHead(server, h)}
	for _, k := range wits {
		ch.Witnesses = append(ch.Witnesses, signHead(k, h))
	}
	return ch
}

func headAt(st *State) TreeHead {
	return TreeHead{TeamID: st.TeamID, GenesisHash: st.GenesisHash, Size: st.Seq, Root: [32]byte{7}, Time: headNow.Unix()}
}

func checkHead(prev, cur *State, ch CoSigned) error {
	return CheckHead(prev, cur, ch, headNow)
}

func wantHead(t *testing.T, what string, err error, ok bool) {
	t.Helper()
	if ok && err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if !ok && !errors.Is(err, ErrHead) {
		t.Fatalf("%s: want ErrHead, got %v", what, err)
	}
}

// TestHeadSpanningWitnessChange is the audit S2 fork: after a witness-set
// change, a head must have quorum under the old set and the new one (R17).
func TestHeadSpanningWitnessChange(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	w0, w1 := w.wits[0], newEd(t)
	prev := w.start(t)

	// Add W1 at the same quorum: the S2 scenario.
	added := mustApply(t, prev, witnessSet(prev, []ed25519.PublicKey{w0.pub, w1.pub}, 1, A, A, B))
	h := headAt(added)
	wantHead(t, "new witness alone", checkHead(prev, added, cosign(h, w.log.priv, w1.priv)), false)
	wantHead(t, "old and new witness", checkHead(prev, added, cosign(h, w.log.priv, w0.priv, w1.priv)), true)
	wantHead(t, "old witness (in both sets)", checkHead(prev, added, cosign(h, w.log.priv, w0.priv)), true)
	// Once a head at the change is accepted, the new set alone applies.
	wantHead(t, "after handover", checkHead(added, added, cosign(h, w.log.priv, w1.priv)), true)

	// Replace W0 by W1: both must sign.
	rotated := mustApply(t, prev, witnessSet(prev, []ed25519.PublicKey{w1.pub}, 1, A, A, B))
	h = headAt(rotated)
	wantHead(t, "rotation, new only", checkHead(prev, rotated, cosign(h, w.log.priv, w1.priv)), false)
	wantHead(t, "rotation, old only", checkHead(prev, rotated, cosign(h, w.log.priv, w0.priv)), false)
	wantHead(t, "rotation, both", checkHead(prev, rotated, cosign(h, w.log.priv, w0.priv, w1.priv)), true)

	// Two witness changes in one span: refused whoever signs.
	twice := mustApply(t, added, witnessSet(added, []ed25519.PublicKey{w0.pub, w1.pub}, 2, A, A, B))
	h = headAt(twice)
	wantHead(t, "two changes in a span", checkHead(prev, twice, cosign(h, w.log.priv, w0.priv, w1.priv)), false)
	wantHead(t, "one change in a span", checkHead(added, twice, cosign(h, w.log.priv, w0.priv, w1.priv)), true)

	// No previous head: the span starts at genesis, under the genesis set.
	wantHead(t, "first head, no change", checkHead(nil, prev, cosign(headAt(prev), w.log.priv, w0.priv)), true)
	wantHead(t, "first head after a change", checkHead(nil, added, cosign(headAt(added), w.log.priv, w0.priv, w1.priv)), false)
}

func TestHeadBoundToStates(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	st := w.start(t)
	next := mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	h := headAt(next)
	wantHead(t, "ok", checkHead(st, next, cosign(h, w.log.priv, w.wits[0].priv)), true)
	// prev after cur.
	wantHead(t, "prev after cur", checkHead(next, st, cosign(headAt(st), w.log.priv, w.wits[0].priv)), false)
	// Size not the state's size.
	h2 := h
	h2.Size++
	wantHead(t, "size", checkHead(st, next, cosign(h2, w.log.priv, w.wits[0].priv)), false)
	// Another genesis (same team id, R19).
	h3 := h
	h3.GenesisHash[0] ^= 1
	wantHead(t, "genesis hash", checkHead(st, next, cosign(h3, w.log.priv, w.wits[0].priv)), false)
	other := next.Clone()
	other.GenesisHash[0] ^= 1
	wantHead(t, "prev of another log", checkHead(other, next, cosign(h, w.log.priv, w.wits[0].priv)), false)
	if st.GenesisHash != EntryHash(KindGenesis, w.genesisEntry().Body) || next.GenesisHash != st.GenesisHash {
		t.Fatal("GenesisHash is not the genesis entry hash")
	}
}

func TestHeadFreshness(t *testing.T) {
	w := newWorld(t, 1, 1)
	st := w.start(t)
	at := func(d time.Duration) CoSigned {
		h := headAt(st)
		h.Time = headNow.Add(d).Unix()
		return cosign(h, w.log.priv, w.wits[0].priv)
	}
	wantHead(t, "now", checkHead(st, st, at(0)), true)
	wantHead(t, "max age", checkHead(st, st, at(-DefaultMaxHeadAge)), true)
	wantHead(t, "too old", checkHead(st, st, at(-DefaultMaxHeadAge-time.Second)), false)
	wantHead(t, "max skew", checkHead(st, st, at(MaxHeadSkew)), true)
	wantHead(t, "future", checkHead(st, st, at(MaxHeadSkew+time.Second)), false)
}

func TestTreeHeadGenesisRoundTrip(t *testing.T) {
	h := TreeHead{TeamID: testTeam, GenesisHash: [32]byte{3, 4}, Size: 7, Root: [32]byte{1, 2}, Time: -5}
	got, err := UnmarshalTreeHead(h.Marshal())
	if err != nil || !reflect.DeepEqual(got, h) {
		t.Fatalf("round trip: %v %+v", err, got)
	}
	if _, err := UnmarshalTreeHead(append(h.Marshal(), 0)); err == nil {
		t.Fatal("trailing byte accepted")
	}
}

// TestHeadCatchUpAcrossWitnessChanges (R20): a client two witness changes
// behind walks the handover heads, which may be years old, then checks the
// newest head for freshness.
func TestHeadCatchUpAcrossWitnessChanges(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	w0, w1, w2 := w.wits[0], newEd(t), newEd(t)
	e0 := w.start(t)
	e1 := mustApply(t, e0, witnessSet(e0, []ed25519.PublicKey{w1.pub}, 1, A, A, B))
	e2 := mustApply(t, e1, witnessSet(e1, []ed25519.PublicKey{w2.pub}, 1, A, A, B))

	wantHead(t, "both changes at once", checkHead(e0, e2, cosign(headAt(e2), w.log.priv, w0.priv, w1.priv, w2.priv)), false)
	old := headAt(e1)
	old.Time = headNow.AddDate(-3, 0, 0).Unix()
	handover := cosign(old, w.log.priv, w0.priv, w1.priv)
	wantHead(t, "old handover head as newest", checkHead(e0, e1, handover), false)
	wantHead(t, "old handover head", CheckHandoverHead(e0, e1, handover, headNow), true)
	wantHead(t, "handover head without the old set", CheckHandoverHead(e0, e1, cosign(old, w.log.priv, w1.priv), headNow), false)
	future := headAt(e1)
	future.Time = headNow.Add(MaxHeadSkew + time.Second).Unix()
	wantHead(t, "handover head in the future", CheckHandoverHead(e0, e1, cosign(future, w.log.priv, w0.priv, w1.priv), headNow), false)
	wantHead(t, "newest head", checkHead(e1, e2, cosign(headAt(e2), w.log.priv, w1.priv, w2.priv)), true)
}

// TestHandoverHeadNeedsOneChange: CheckHandoverHead only accepts a span with
// exactly one witness change from a known previous state.
func TestHandoverHeadNeedsOneChange(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	w0, w1, w2 := w.wits[0], newEd(t), newEd(t)
	e0 := w.start(t)
	e0b := mustApply(t, e0, scopeCreate(e0, "eng", A, A, B))
	e1 := mustApply(t, e0b, witnessSet(e0b, []ed25519.PublicKey{w1.pub}, 1, A, A, B))
	e2 := mustApply(t, e1, witnessSet(e1, []ed25519.PublicKey{w2.pub}, 1, A, A, B))
	all := []ed25519.PrivateKey{w0.priv, w1.priv, w2.priv}
	wantHead(t, "no change", CheckHandoverHead(e0, e0b, cosign(headAt(e0b), w.log.priv, all...), headNow), false)
	wantHead(t, "two changes", CheckHandoverHead(e0b, e2, cosign(headAt(e2), w.log.priv, all...), headNow), false)
	wantHead(t, "nil prev", CheckHandoverHead(nil, e1, cosign(headAt(e1), w.log.priv, all...), headNow), false)
	wantHead(t, "one change", CheckHandoverHead(e0b, e1, cosign(headAt(e1), w.log.priv, all...), headNow), true)
}

// refs returns n chain references with strictly ascending shards.
func refs(n int) []chain.Ref {
	out := make([]chain.Ref, n)
	for i := range out {
		out[i] = chain.Ref{Shard: [32]byte{byte(i >> 8), byte(i)}, Size: uint64(i), Root: [32]byte{byte(i), 9}}
	}
	return out
}

// TestTreeHeadChains: the chain references round-trip (0, 1 and
// chain.MaxRefs of them); unsorted, duplicate and too many are refused;
// CheckChainGrowth accepts growth and a new shard and refuses a shrink, a
// second root at a size and a missing shard.
func TestTreeHeadChains(t *testing.T) {
	base := TreeHead{TeamID: testTeam, GenesisHash: [32]byte{3}, Size: 7, Root: [32]byte{1}, Time: 99}
	for _, n := range []int{0, 1, chain.MaxRefs} {
		h := base
		h.Chains = refs(n)
		if n == 0 {
			h.Chains = nil
		}
		b := h.Marshal()
		if want := 16 + 32 + 8 + 32 + 8 + 2 + n*chain.RefLen; len(b) != want {
			t.Fatalf("%d refs: %d bytes, want %d", n, len(b), want)
		}
		got, err := UnmarshalTreeHead(b)
		if err != nil || !reflect.DeepEqual(got, h) || !got.Equal(h) {
			t.Fatalf("%d refs: round trip %v %+v", n, err, got)
		}
	}
	// Decode refusals are decode errors, like every other malformed
	// encoding, never ErrHead.
	bad := func(name string, rs []chain.Ref, want error) {
		t.Helper()
		h := base
		h.Chains = rs
		if _, err := UnmarshalTreeHead(h.Marshal()); !errors.Is(err, want) || errors.Is(err, ErrHead) {
			t.Fatalf("%s: %v, want %v", name, err, want)
		}
	}
	rs := refs(3)
	bad("unsorted", []chain.Ref{rs[1], rs[0], rs[2]}, errRefOrder)
	bad("duplicate", []chain.Ref{rs[0], rs[1], rs[1]}, errRefOrder)
	bad("too many", refs(chain.MaxRefs+1), wire.ErrTooLong)

	a, b := chain.Ref{Shard: [32]byte{1}, Size: 2, Root: [32]byte{2}}, chain.Ref{Shard: [32]byte{5}, Size: 4, Root: [32]byte{4}}
	at := func(rs ...chain.Ref) TreeHead { h := base; h.Chains = rs; return h }
	grown := a
	grown.Size, grown.Root = 3, [32]byte{3}
	shrunk := a
	shrunk.Size = 1
	forked := a
	forked.Root[0] ^= 1
	for _, c := range []struct {
		name       string
		prev, next TreeHead
		want       error // nil: accepted
	}{
		{"same", at(a, b), at(a, b), nil},
		{"growth", at(a, b), at(grown, b), nil},
		{"a new shard", at(a), at(a, b), nil},
		{"from none", at(), at(a), nil},
		{"shrink", at(a, b), at(shrunk, b), ErrChainRollback},
		{"second root at a size", at(a, b), at(forked, b), ErrChainFork},
		{"missing shard", at(a, b), at(b), ErrChainRollback},
	} {
		err := CheckChainGrowth(c.prev, c.next)
		wantHead(t, c.name, err, c.want == nil)
		if c.want != nil && !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

// TestHeadChainKnownID: CheckHead accepts a chain reference only with a
// known chain id of the team: the log chain's id (chain.LogChainID), not
// a node's key id (P6-2), nor another team's log chain id.
func TestHeadChainKnownID(t *testing.T) {
	w := newWorld(t, 1, 1)
	st := w.start(t)
	with := func(id [32]byte) CoSigned {
		h := headAt(st)
		h.Chains = []chain.Ref{{Shard: id, Size: 3, Root: [32]byte{1}}}
		return cosign(h, w.log.priv, w.wits[0].priv)
	}
	other := st.TeamID
	other[0] ^= 1
	wantHead(t, "the log chain id", checkHead(st, st, with(chain.LogChainID(st.TeamID))), true)
	wantHead(t, "the log node's key id", checkHead(st, st, with(wire.KeyID(w.log.pub))), false)
	wantHead(t, "another team's log chain id", checkHead(st, st, with(chain.LogChainID(other))), false)
	wantHead(t, "an unknown id", checkHead(st, st, with([32]byte{1})), false)
}
