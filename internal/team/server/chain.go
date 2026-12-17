package server

import (
	"coffer/internal/team/chain"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
)

// chainID is the id of the server's chain: the team's log chain id (P6-2),
// independent of the node key. Call with s.mu held, after genesis.
func (s *Server) chainID() [32]byte { return chain.LogChainID(s.cur.TeamID) }

// chainRef is the reference to the server's chain as it is now: its id,
// its size and its root. Call with s.mu held, after genesis.
func (s *Server) chainRef() chain.Ref {
	return chain.Ref{Shard: s.chainID(), Size: uint64(len(s.chainLeaves)), Root: merkle.Root(s.chainLeaves)}
}

// chainSize is the size of the server's chain in ch, 0 without ch or a
// reference to it. Call with s.mu held, after genesis.
func (s *Server) chainSize(ch *teamlog.CoSigned) uint64 {
	if ch == nil {
		return 0
	}
	for _, r := range ch.Head.Chains {
		if r.Shard == s.chainID() {
			return r.Size
		}
	}
	return 0
}

// chainCap is the chain size ss may read proofs about: while a handover is
// pending, an outgoing witness reads only up to the chain the handover
// candidate carries (the published head's without a candidate), as R31
// caps its log reads. Call with s.mu held.
func (s *Server) chainCap(ss *session) uint64 {
	if s.handoverPending() && !s.isMember(ss.id) && !hasKey(s.cur.Witnesses, ss.id) {
		if s.cand != nil {
			return s.chainSize(&s.cand.ch)
		}
		return s.chainSize(s.published)
	}
	return uint64(len(s.chainLeaves))
}

// chainProofs answers a ChainProofsReq about the server's own chain with a
// consistency proof, computed after s.mu is released on a snapshot of the
// leaves, as getProofs does. Records (Indices) are not served yet.
func (s *Server) chainProofs(ss *session, body []byte) (func() ([]byte, *proto.Error), *proto.Error) {
	r, err := proto.UnmarshalChainProofsReq(body)
	if err != nil {
		return nil, malformed("chain proofs", err)
	}
	if len(r.Indices) > 0 {
		return nil, proto.Errf(proto.CodeRefused, "chain proofs: chain records are not served")
	}
	if r.Shard != s.chainID() {
		return nil, proto.Errf(proto.CodeNotFound, "chain proofs: not this server's chain")
	}
	if r.Size == 0 || r.Size > s.chainCap(ss) || r.OldSize > r.Size {
		return nil, proto.Errf(proto.CodeNotFound, "chain proofs: size outside the chain")
	}
	leaves := s.chainLeaves[:r.Size:r.Size]
	return func() ([]byte, *proto.Error) {
		var out proto.ChainProofs
		if r.OldSize > 0 {
			p, err := merkle.ConsistencyProof(r.OldSize, leaves)
			if err != nil {
				return nil, proto.Errf(proto.CodeNotFound, "chain proofs: %v", err)
			}
			out.Consistency = p
		}
		return out.Marshal(), nil
	}, nil
}
