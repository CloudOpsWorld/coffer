package teamlog

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/wire"
)

// HeadDomain is the signature domain of team log tree heads (server and
// witnesses). Other co-signed chains (the shard chains of spec §11.1) must
// use their own domain, never this one.
const HeadDomain = "teamlog/head"

// Head freshness (R18, spec §9.3).
const (
	// MaxHeadSkew is how far in the future a head's Time may be. A witness
	// (package witness) refuses to co-sign a head whose Time is more than
	// MaxHeadSkew from its own clock, in either direction.
	MaxHeadSkew = 5 * time.Minute

	// DefaultMaxHeadAge is the oldest head CheckHead accepts as the newest
	// head (handover heads have no age limit, R20).
	//
	// The server (package server, RepublishAfter) makes a fresh head
	// candidate every 4 minutes, even when no entry was appended, so that
	// an honest co-signed head is never older than this.
	DefaultMaxHeadAge = 15 * time.Minute
)

// TreeHead is a signed statement of the log's size and Merkle root. It
// binds the team id and the genesis entry hash (R19), so a head of another
// team, or of another log under the same team id, never verifies here.
// Time is in Unix seconds.
//
// Chains are the chains' references (P6-3): each chain's id (Shard), size
// and root, strictly ascending by Shard, at most chain.MaxRefs. The one
// co-signature covers the log and the chains, so there is no separate
// chain head. A shard's chain only grows (CheckChainGrowth).
type TreeHead struct {
	TeamID      [16]byte
	GenesisHash [32]byte // EntryHash of the genesis entry
	Size        uint64
	Root        [32]byte
	Time        int64
	Chains      []chain.Ref
}

// MaxTreeHead is the largest encoded TreeHead: the fixed part, the U16
// count and chain.MaxRefs references.
const MaxTreeHead = 16 + 32 + 8 + 32 + 8 + 2 + chain.MaxRefs*chain.RefLen

// Marshal is team[16] ‖ genesis[32] ‖ U64 size ‖ root[32] ‖ U64 time ‖
// U16 n ‖ n × chain.Ref.
func (h TreeHead) Marshal() []byte {
	var e wire.Enc
	e.Fixed(h.TeamID[:])
	e.Fixed(h.GenesisHash[:])
	e.U64(h.Size)
	e.Fixed(h.Root[:])
	e.U64(uint64(h.Time))
	e.U16(uint16(len(h.Chains)))
	for _, r := range h.Chains {
		e.Fixed(r.Marshal())
	}
	return e.Out()
}

// Equal reports whether h and o encode the same head.
func (h TreeHead) Equal(o TreeHead) bool { return bytes.Equal(h.Marshal(), o.Marshal()) }

// errRefOrder is the decode error for chain references not strictly
// ascending by Shard.
var errRefOrder = errors.New("teamlog: chain references not strictly ascending")

// Chain growth refusals (CheckChainGrowth); both wrap ErrHead.
var (
	// ErrChainRollback: a chain is missing or shorter than before.
	ErrChainRollback = fmt.Errorf("%w: chain rollback", ErrHead)
	// ErrChainFork: a chain has another root at the same size.
	ErrChainFork = fmt.Errorf("%w: chain fork", ErrHead)
)

// UnmarshalTreeHead strictly decodes a head: more than chain.MaxRefs
// references (wire.ErrTooLong), or references not strictly ascending by
// Shard, are refused like any other malformed encoding, not as ErrHead.
// No references decode to a nil Chains.
func UnmarshalTreeHead(b []byte) (TreeHead, error) {
	d := wire.NewDec(b, MaxTreeHead)
	var h TreeHead
	copy(h.TeamID[:], d.Fixed(16))
	copy(h.GenesisHash[:], d.Fixed(32))
	h.Size = d.U64()
	copy(h.Root[:], d.Fixed(32))
	h.Time = int64(d.U64())
	for i := range decCount(d, chain.MaxRefs) {
		r, err := chain.UnmarshalRef(d.Fixed(chain.RefLen))
		if err != nil {
			d.Fail(err)
			break
		}
		if i > 0 && bytes.Compare(h.Chains[i-1].Shard[:], r.Shard[:]) >= 0 {
			d.Fail(errRefOrder)
			break
		}
		h.Chains = append(h.Chains, r)
	}
	if err := d.Done(); err != nil {
		return TreeHead{}, err
	}
	return h, nil
}

// CheckChainGrowth refuses next if a shard's chain shrank or forked since
// prev: every shard of prev must be in next, at a size at least prev's,
// and at an equal size with an equal root. A shard may appear; it may
// never disappear. Proving that a grown chain extends the old one
// (merkle.VerifyConsistency) is the witnesses' job. A missing or shorter
// chain is ErrChainRollback, another root ErrChainFork; both wrap ErrHead.
func CheckChainGrowth(prev, next TreeHead) error {
	refs := make(map[[32]byte]chain.Ref, len(next.Chains))
	for _, r := range next.Chains {
		refs[r.Shard] = r
	}
	for _, p := range prev.Chains {
		n, ok := refs[p.Shard]
		switch {
		case !ok:
			return errf(ErrChainRollback, "chain %x (size %d) is missing from the head", p.Shard[:4], p.Size)
		case n.Size < p.Size:
			return errf(ErrChainRollback, "chain %x shrank from %d to %d records", p.Shard[:4], p.Size, n.Size)
		case n.Size == p.Size && n.Root != p.Root:
			return errf(ErrChainFork, "chain %x has a second root at size %d", p.Shard[:4], n.Size)
		}
	}
	return nil
}

// CheckChainIDs refuses a chain reference whose id is not a known chain
// id of st's team: today only chain.LogChainID (P6-2; plan 7 adds the
// shards' ids). The id does not depend on any node key, so a node set
// that replaces the log node's key keeps the chain.
func (st *State) CheckChainIDs(refs []chain.Ref) error {
	log := chain.LogChainID(st.TeamID)
	for _, r := range refs {
		if r.Shard != log {
			return errf(ErrHead, "chain %x is not a known chain of this team", r.Shard[:4])
		}
	}
	return nil
}

// CoSigned is a tree head with the log server's and witnesses' signatures.
type CoSigned struct {
	Head      TreeHead
	Server    wire.Signed
	Witnesses []wire.Signed
}

// CheckHead accepts the co-signed head ch as the newest head the caller
// acts on: checkHeadChain, plus freshness (R18): Time is no older than
// DefaultMaxHeadAge and no more than MaxHeadSkew ahead of now.
//
// prev is the state at the last head the caller accepted, or nil if there
// is none (the span then starts at genesis and must contain no witness
// change). To catch up across witness changes (R20), walk the server's
// handover heads in order with CheckHandoverHead (no age limit), each
// accepted one becoming the next prev, and finish with CheckHead on the
// newest head. A joiner replays from genesis and starts the walk with the
// state after the genesis entry as prev.
func CheckHead(prev, cur *State, ch CoSigned, now time.Time) error {
	if err := checkHeadChain(prev, cur, ch); err != nil {
		return err
	}
	switch t := time.Unix(ch.Head.Time, 0); {
	case t.Before(now.Add(-DefaultMaxHeadAge)):
		return errf(ErrHeadTime, "head is older than %v", DefaultMaxHeadAge)
	case t.After(now.Add(MaxHeadSkew)):
		return errf(ErrHeadTime, "head time is in the future")
	}
	return nil
}

// CheckHandoverHead accepts a historical head published right after a
// witness change (R20): checkHeadChain with no age limit, but still no more
// than MaxHeadSkew in the future. prev must be non-nil and the span must
// contain exactly one witness change, so the head carries a quorum of both
// the old and the new witness set. See CheckHead for the catch-up walk.
func CheckHandoverHead(prev, cur *State, ch CoSigned, now time.Time) error {
	if prev == nil || cur.WitnessEpoch != prev.WitnessEpoch+1 {
		return errf(ErrHead, "not a handover head: needs exactly one witness change since a known state")
	}
	if err := checkHeadChain(prev, cur, ch); err != nil {
		return err
	}
	if time.Unix(ch.Head.Time, 0).After(now.Add(MaxHeadSkew)) {
		return errf(ErrHeadTime, "head time is in the future")
	}
	return nil
}

// checkHeadChain checks everything about ch except its time:
//   - the head is for cur's team and genesis, and Head.Size == cur.Seq;
//   - each chain reference has a known chain id of cur's team;
//   - prev (nil, or an earlier state of the same log) relates to cur;
//   - the server signature is by a node of cur with the log role;
//   - witness quorum (R17): if the span (prev, cur] contains a
//     KindWitnessSet entry, the head needs a quorum of prev's witness set
//     AND of cur's; a span with more than one is refused, so the server must
//     publish a head after each witness change. With prev nil, the genesis
//     witness set applies; cur no longer holds it once a witness change has
//     happened, so such a head is refused. Duplicate witness signatures
//     count once; non-witness ones are ignored.
//
// cur must be the state after replaying exactly the head's entries.
// Refusing rollback to an older head, refusing a shard chain that shrank
// since it (CheckChainGrowth), and verifying inclusion and consistency
// proofs (merkle.VerifyInclusion / VerifyConsistency against
// previously accepted heads) stay the caller's job.
func checkHeadChain(prev, cur *State, ch CoSigned) error {
	h := ch.Head
	if h.TeamID != cur.TeamID || h.GenesisHash != cur.GenesisHash {
		return errf(ErrHead, "head is for another team or log")
	}
	if h.Size != cur.Seq {
		return errf(ErrHead, "head size %d, state has %d entries", h.Size, cur.Seq)
	}
	if err := cur.CheckChainIDs(h.Chains); err != nil {
		return err
	}
	sets := []*State{cur}
	switch {
	case prev == nil:
		if cur.WitnessEpoch != 0 {
			return errf(ErrHead, "no earlier head, and the witness set changed since genesis")
		}
	case prev.TeamID != cur.TeamID || prev.GenesisHash != cur.GenesisHash || prev.Seq > cur.Seq ||
		prev.Seq == cur.Seq && prev.LastHash != cur.LastHash:
		return errf(ErrHead, "previous state is not an earlier state of this log")
	case cur.WitnessEpoch < prev.WitnessEpoch || cur.WitnessEpoch-prev.WitnessEpoch > 1:
		return errf(ErrHead, "more than one witness-set change since the last head")
	case cur.WitnessEpoch != prev.WitnessEpoch:
		sets = append(sets, prev)
	}

	for _, st := range sets {
		if err := CheckHeadSigners(ch, st.Nodes, st.Witnesses, st.Quorum); err != nil {
			return err
		}
	}
	return nil
}

// CheckHeadSigners checks ch's signatures against one signer set: all
// under HeadDomain over ch.Head; the server signature by a node with the
// log role among nodes; at least quorum (and at least one) distinct keys
// of witnesses signed (a bad signature by one of them refuses the head,
// a signature by any other key is ignored). It checks nothing about the
// head itself: checkHeadChain uses it with the states the head is judged
// at, and a report's verifier (Task 11, T11-4) with the signer set of the
// log at the head's size (RoleHistory.SignersAt).
func CheckHeadSigners(ch CoSigned, nodes []Node, witnesses []ed25519.PublicKey, quorum uint8) error {
	want := ch.Head.Marshal()
	check := func(s wire.Signed) error {
		if s.Domain != HeadDomain {
			return errf(ErrHead, "signature under domain %q", s.Domain)
		}
		if !bytes.Equal(s.Body, want) {
			return errf(ErrHead, "signature over a different head")
		}
		return nil
	}
	if err := check(ch.Server); err != nil {
		return err
	}
	var server ed25519.PublicKey
	for _, n := range nodes {
		if n.Role == RoleLog && wire.KeyID(n.Key) == ch.Server.Signer {
			server = n.Key
			break
		}
	}
	if server == nil {
		return errf(ErrHead, "server signer is not a log node")
	}
	if err := ch.Server.Verify(server); err != nil {
		return errf(ErrHead, "server signature: %v", err)
	}
	if len(ch.Witnesses) > maxWitnesses*2 {
		return errf(ErrHead, "too many witness signatures")
	}
	for _, s := range ch.Witnesses {
		if err := check(s); err != nil {
			return err
		}
	}
	return (&State{Witnesses: witnesses, Quorum: quorum}).witnessQuorum(ch.Witnesses)
}

// witnessQuorum checks that at least st.Quorum (and at least one) distinct
// keys of st's witness set signed. Signatures by other keys are ignored; a
// bad signature by a witness key refuses the head.
func (st *State) witnessQuorum(sigs []wire.Signed) error {
	wits := make(map[[32]byte]ed25519.PublicKey, len(st.Witnesses))
	for _, w := range st.Witnesses {
		wits[wire.KeyID(w)] = w
	}
	counted := make(map[[32]byte]bool)
	for _, s := range sigs {
		pub, ok := wits[s.Signer]
		if !ok {
			continue
		}
		if err := s.Verify(pub); err != nil {
			return errf(ErrHead, "witness signature: %v", err)
		}
		counted[s.Signer] = true
	}
	if len(counted) < int(st.Quorum) || len(counted) == 0 {
		return errf(ErrHead, "%d witness signatures, quorum %d", len(counted), st.Quorum)
	}
	return nil
}
