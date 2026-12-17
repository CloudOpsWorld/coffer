package server

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"coffer/internal/team/chain"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
)

// chainIndex is the in-memory index of the server's chain records, rebuilt
// from the store at load and extended by record: the indices of the
// records about each item, each member (as Actor or Subject) and each
// scope ("" for team-wide records), in chain order, and the index of the
// latest KindVersion record of each item version.
type chainIndex struct {
	byItem    map[[16]byte][]uint64
	byMember  map[[32]byte][]uint64
	byScope   map[string][]uint64
	byVersion map[itemV]uint64
}

// itemV names one version of an item.
type itemV struct {
	item [16]byte
	v    uint64
}

func newChainIndex() chainIndex {
	return chainIndex{byItem: make(map[[16]byte][]uint64), byMember: make(map[[32]byte][]uint64),
		byScope: make(map[string][]uint64), byVersion: make(map[itemV]uint64)}
}

// add indexes record i: under its item (none for a zero item), its Actor
// and its Subject (each once, none for a zero key) and its scope.
func (x chainIndex) add(i uint64, r chain.Record) {
	if r.Item != ([16]byte{}) {
		x.byItem[r.Item] = append(x.byItem[r.Item], i)
	}
	if r.Actor != ([32]byte{}) {
		x.byMember[r.Actor] = append(x.byMember[r.Actor], i)
	}
	if r.Subject != ([32]byte{}) && r.Subject != r.Actor {
		x.byMember[r.Subject] = append(x.byMember[r.Subject], i)
	}
	x.byScope[r.Scope] = append(x.byScope[r.Scope], i)
	if r.Kind == chain.KindVersion {
		x.byVersion[itemV{r.Item, r.V}] = i
	}
}

// loadChain reads the chain's leaves and rebuilds its index from every
// stored record (the store checked at Open that each one decodes).
func (s *Server) loadChain() error {
	s.chainLeaves = s.st.ChainLeaves()
	s.chainIdx = newChainIndex()
	for i := range uint64(len(s.chainLeaves)) {
		r, err := s.chainRecord(i)
		if err != nil {
			return fmt.Errorf("server: chain record %d: %w", i, err)
		}
		s.chainIdx.add(i, r)
	}
	return nil
}

// chainRecord reads and decodes stored record i.
func (s *Server) chainRecord(i uint64) (chain.Record, error) {
	b, err := s.st.ChainRecord(i)
	if err != nil {
		return chain.Record{}, err
	}
	return chain.Unmarshal(b)
}

// record appends r to the server's chain (P6-4), stamped with the time
// now, and indexes it; it returns the record's index. Every authenticated
// action records itself after its durable state change and before its
// response: a record that cannot be written refuses the action
// (CodeInternal; fail closed). Call with s.mu held.
func (s *Server) record(r chain.Record) (uint64, *proto.Error) {
	r.Time = s.now().Unix()
	if storeFail != nil && storeFail("chain") {
		return 0, internal("chain", errors.New("injected"))
	}
	rec := r.Marshal()
	i, err := s.st.AppendChain(rec)
	if err != nil {
		return 0, internal("chain", err)
	}
	s.chainLeaves = append(s.chainLeaves, chain.LeafHash(rec))
	s.chainIdx.add(i, r)
	if storeFail != nil && storeFail("chain-written") {
		return 0, internal("chain", errors.New("injected after the record was written"))
	}
	return i, nil
}

// recordBody is b as a record's Body: b itself when it is at most
// chain.MaxBody, else none (the record keeps its digest only).
func recordBody(b []byte) []byte {
	if len(b) > chain.MaxBody {
		return nil
	}
	return b
}

// versionRecord returns the index of the KindVersion record of version v
// of item whose digest is that of signed, the stored signed version. A
// version stored while its record could not be written (putVersion
// refused it after the store write) has none: it is recorded now, with
// author as Actor, so every version a member reads has its record (P6-6).
// Call with s.mu held.
func (s *Server) versionRecord(item [16]byte, v uint64, scope string, author [32]byte, signed []byte) (uint64, *proto.Error) {
	digest := sha256.Sum256(signed)
	if i, ok := s.chainIdx.byVersion[itemV{item, v}]; ok {
		r, err := s.chainRecord(i)
		if err != nil {
			return 0, internal("chain", err)
		}
		if r.Digest == digest {
			return i, nil
		}
	}
	return s.record(chain.Record{Kind: chain.KindVersion, Actor: author, Scope: scope, Item: item, V: v, Digest: digest})
}

// canRead reports whether member id may read chain record r (P6-7 as
// amended, F2): a team admin every record; an admin of a scope every
// record of it; any other member the records it acted in or that are
// about it, and the version records of its scopes' items, except alert,
// setting and flag records and another member's bad-wrap report, which
// only the admins of their scope (team admins for scope "") read. A
// witness or a non-member reads none. Task 8 adds the decoy rule for
// KindVersion. Call with s.mu held, after genesis.
func (s *Server) canRead(id [32]byte, r chain.Record) bool {
	switch {
	case !s.isMember(id):
		return false
	case s.cur.TeamAdmins[id], r.Scope != "" && s.isAdminOf(id, r.Scope):
		return true
	}
	switch r.Kind {
	case chain.KindAlert, chain.KindSetting, chain.KindFlag:
		return false
	case chain.KindBadReport:
		return r.Actor == id
	}
	if r.Actor == id || r.Subject == id {
		return true
	}
	return r.Kind == chain.KindVersion && s.inScope(id, r.Scope)
}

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

// chainProofs answers a ChainProofsReq about the server's own chain: a
// consistency proof from OldSize, and each requested record the caller may
// read (canRead), below Size, with its inclusion proof at Size. An index
// the caller may not read, at or past Size, or past the chain, is left out
// of Records, never a request error (F27); Records keeps the request's
// order. A witness reads no records (CodeRefused when it asks for any).
// The records are read and checked under s.mu; the proofs are computed
// after it is released on a snapshot of the leaves, as getProofs does.
func (s *Server) chainProofs(ss *session, body []byte) (func() ([]byte, *proto.Error), *proto.Error) {
	r, err := proto.UnmarshalChainProofsReq(body)
	if err != nil {
		return nil, malformed("chain proofs", err)
	}
	if len(r.Indices) > 0 && !s.isMember(ss.id) {
		return nil, proto.Errf(proto.CodeRefused, "chain proofs: a witness reads no chain records")
	}
	if r.Shard != s.chainID() {
		return nil, proto.Errf(proto.CodeNotFound, "chain proofs: not this server's chain")
	}
	if r.Size == 0 || r.Size > s.chainCap(ss) || r.OldSize > r.Size {
		return nil, proto.Errf(proto.CodeNotFound, "chain proofs: size outside the chain")
	}
	var recs []proto.ChainLeaf
	for _, i := range r.Indices {
		if i >= r.Size {
			continue
		}
		b, err := s.st.ChainRecord(i)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, internal("chain proofs", err)
		}
		rec, err := chain.Unmarshal(b)
		if err != nil {
			return nil, internal("chain proofs", err)
		}
		if s.canRead(ss.id, rec) {
			recs = append(recs, proto.ChainLeaf{Index: i, Leaf: b})
		}
	}
	leaves := s.chainLeaves[:r.Size:r.Size]
	return func() ([]byte, *proto.Error) {
		out := proto.ChainProofs{Records: recs}
		if r.OldSize > 0 {
			p, err := merkle.ConsistencyProof(r.OldSize, leaves)
			if err != nil {
				return nil, proto.Errf(proto.CodeNotFound, "chain proofs: %v", err)
			}
			out.Consistency = p
		}
		for j := range out.Records {
			p, err := merkle.InclusionProof(out.Records[j].Index, leaves)
			if err != nil {
				return nil, proto.Errf(proto.CodeInternal, "chain proofs: %v", err)
			}
			out.Records[j].Proof = p
		}
		return out.Marshal(), nil
	}, nil
}
