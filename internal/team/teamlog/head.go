package teamlog

import (
	"bytes"
	"crypto/ed25519"

	"coffer/internal/team/wire"
)

// HeadDomain is the signature domain of tree heads (server and witnesses).
const HeadDomain = "teamlog/head"

// TreeHead is a signed statement of the log's size and Merkle root.
type TreeHead struct {
	TeamID [16]byte
	Size   uint64
	Root   [32]byte
	Time   int64
}

func (h TreeHead) Marshal() []byte {
	var e wire.Enc
	e.Fixed(h.TeamID[:])
	e.U64(h.Size)
	e.Fixed(h.Root[:])
	e.U64(uint64(h.Time))
	return e.Out()
}

func UnmarshalTreeHead(b []byte) (TreeHead, error) {
	d := wire.NewDec(b, 16+8+32+8)
	var h TreeHead
	copy(h.TeamID[:], d.Fixed(16))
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

// CheckHead accepts a co-signed tree head only if it is for this team, the
// server signature is by a node-set key with the log role, and at least
// Quorum distinct witness-set keys signed the same head.
//
// st must be the state as of the head's size, i.e. after replaying exactly
// Head.Size entries: its node set, witness set and quorum are the ones that
// apply. CheckHead checks signatures only. Relating Head.Size to anything,
// refusing rollback to an older head, and verifying inclusion and
// consistency proofs (merkle.VerifyInclusion / VerifyConsistency against
// previously accepted heads) are the caller's job.
func (st *State) CheckHead(ch CoSigned) error {
	if ch.Head.TeamID != st.TeamID {
		return errf(ErrHead, "head is for another team")
	}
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
	for _, n := range st.Nodes {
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
	wits := make(map[[32]byte]ed25519.PublicKey, len(st.Witnesses))
	for _, w := range st.Witnesses {
		wits[wire.KeyID(w)] = w
	}
	counted := make(map[[32]byte]bool)
	for _, s := range ch.Witnesses {
		if err := check(s); err != nil {
			return err
		}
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
