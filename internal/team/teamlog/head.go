package teamlog

import (
	"bytes"
	"crypto/ed25519"
	"time"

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
type TreeHead struct {
	TeamID      [16]byte
	GenesisHash [32]byte // EntryHash of the genesis entry
	Size        uint64
	Root        [32]byte
	Time        int64
}

const treeHeadSize = 16 + 32 + 8 + 32 + 8

func (h TreeHead) Marshal() []byte {
	var e wire.Enc
	e.Fixed(h.TeamID[:])
	e.Fixed(h.GenesisHash[:])
	e.U64(h.Size)
	e.Fixed(h.Root[:])
	e.U64(uint64(h.Time))
	return e.Out()
}

func UnmarshalTreeHead(b []byte) (TreeHead, error) {
	d := wire.NewDec(b, treeHeadSize)
	var h TreeHead
	copy(h.TeamID[:], d.Fixed(16))
	copy(h.GenesisHash[:], d.Fixed(32))
	h.Size = d.U64()
	copy(h.Root[:], d.Fixed(32))
	h.Time = int64(d.U64())
	if err := d.Done(); err != nil {
		return TreeHead{}, err
	}
	return h, nil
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
// Refusing rollback to an older head and verifying inclusion and
// consistency proofs (merkle.VerifyInclusion / VerifyConsistency against
// previously accepted heads) stay the caller's job.
func checkHeadChain(prev, cur *State, ch CoSigned) error {
	h := ch.Head
	if h.TeamID != cur.TeamID || h.GenesisHash != cur.GenesisHash {
		return errf(ErrHead, "head is for another team or log")
	}
	if h.Size != cur.Seq {
		return errf(ErrHead, "head size %d, state has %d entries", h.Size, cur.Seq)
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

	want := h.Marshal()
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
	for _, n := range cur.Nodes {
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
	for _, st := range sets {
		if err := st.witnessQuorum(ch.Witnesses); err != nil {
			return err
		}
	}
	return nil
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
