package server

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"coffer/internal/team/chain"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
)

// chainIndex is the in-memory index of the server's chain records, rebuilt
// from the store at load and extended by record: the indices of the
// records about each item, each member (as Actor or Subject) and each
// scope ("" for team-wide records), in chain order, and the index and
// digest of the latest KindVersion record of each item version; the item
// versions each member fetched (a KindFetch record) or requested (a
// KindRequest record), which canRead lets it read the version records of;
// the index of the latest KindSetting record of each item (its decoy
// mark, or unmark); and, at load, the uses past the last alert batch's
// High (decoyUse: rederiveDecoys takes them).
type chainIndex struct {
	byItem    map[[16]byte][]uint64
	byMember  map[[32]byte][]uint64
	byScope   map[string][]uint64
	byVersion map[itemV]versionRec
	touched   map[memberV]uint8
	settingAt map[[16]byte]uint64
	uses      []decoyUse
	// lastBatch is the index and the batch digest of the latest
	// KindAlertBatch record (hasBatch false while there is none).
	lastBatch       uint64
	lastBatchDigest [32]byte
	hasBatch        bool
	// batchLog is the latest batch's Log, when its record decoded (the
	// High uses were dropped by) and its file was read (batchLogOK).
	batchLog   uint64
	batchLogOK bool
	lastHighOK bool
	// lastAlerts is the latest batch's alerts, batchErr why its file
	// could not be used (lost, changed: checkLastBatch).
	lastAlerts []proto.Alert
	// lastExclude is their exclusions (nil, or one per alert).
	lastExclude [][][32]byte
	batchErr    error
}

// memberV names one version of an item a member touched.
type memberV struct {
	member [32]byte
	item   [16]byte
	v      uint64
}

// The ways a member touched a version (chainIndex.touched).
const (
	touchFetched   uint8 = 1 << iota // a KindFetch record by it
	touchRequested                   // a KindRequest record by it
)

// versionRec is the latest KindVersion record of an item version: its
// index, the digest of the signed version it names and its time (when
// the version was written: what a rotation flag's prune measures its
// resolution from).
type versionRec struct {
	index  uint64
	digest [32]byte
	time   int64
}

// itemV names one version of an item.
type itemV struct {
	item [16]byte
	v    uint64
}

func newChainIndex() chainIndex {
	return chainIndex{byItem: make(map[[16]byte][]uint64), byMember: make(map[[32]byte][]uint64),
		byScope: make(map[string][]uint64), byVersion: make(map[itemV]versionRec), touched: make(map[memberV]uint8),
		settingAt: make(map[[16]byte]uint64)}
}

// add indexes record i: under its item (none for a zero item), its Actor
// and its Subject (each once, none for a zero key) and its scope, and as
// above by kind. At load (loading) it also keeps the uses past the last
// alert batch's High.
func (x *chainIndex) add(i uint64, r chain.Record, loading bool) {
	if r.Kind == chain.KindAlertBatch {
		x.lastBatch, x.lastBatchDigest, x.hasBatch = i, r.Digest, true
		_, err := proto.UnmarshalAlertBatchRecord(r.Body)
		x.lastHighOK = err == nil
	}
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
		x.byVersion[itemV{r.Item, r.V}] = versionRec{i, r.Digest, r.Time}
	}
	switch r.Kind {
	case chain.KindFetch:
		x.touched[memberV{r.Actor, r.Item, r.V}] |= touchFetched
	case chain.KindRequest:
		x.touched[memberV{r.Actor, r.Item, r.V}] |= touchRequested
	case chain.KindSetting:
		if r.Item != ([16]byte{}) {
			x.settingAt[r.Item] = i
		}
	}
	if !loading {
		return
	}
	if r.Kind == chain.KindAlertBatch {
		// The store checked the record decodes, not its body; one that
		// does not keeps every use (re-deriving too many, never too few).
		if b, err := proto.UnmarshalAlertBatchRecord(r.Body); err == nil {
			x.uses = slices.DeleteFunc(x.uses, func(u decoyUse) bool { return u.index < b.High })
		}
	} else if u, ok := decoyUseOf(i, r); ok {
		x.uses = append(x.uses, u)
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
		s.chainIdx.add(i, r, true)
	}
	// The latest batch's file gives its Log (N4) and, unless it is marked
	// delivered, the alerts to mail again (R5). One that was lost or no
	// longer matches its record leaves Log unknown and is reported to the
	// team admins (checkLastBatch, R2); it does not stop the server.
	if x := &s.chainIdx; x.hasBatch {
		b, err := s.st.AlertBatch(x.lastBatch)
		var ab proto.AlertBatch
		switch {
		case err != nil:
			x.batchErr = fmt.Errorf("its file: %w", err)
		case sha256.Sum256(b) != x.lastBatchDigest:
			x.batchErr = errors.New("its file does not match its chain record")
		default:
			if ab, err = proto.UnmarshalAlertBatch(b); err != nil {
				x.batchErr = fmt.Errorf("its file: %w", err)
			}
		}
		if x.batchErr == nil {
			x.batchLog, x.batchLogOK, x.lastAlerts, x.lastExclude = ab.Log, x.lastHighOK, ab.Alerts, ab.Exclude
		}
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
// now, and indexes it; it returns the record's index. Call with s.mu held.
//
// Every authenticated action records itself before its response, and a
// record that cannot be written refuses the action (CodeInternal) leaving
// no state the next request takes as done; a repeat of an action already
// done records nothing. Each action records after all its checks,
// including the store's own refusals, and:
//
//   - before its state change: a version (storeVersion), a new request
//     (after PutRequest, which is dropped again if the record fails),
//     an approval, a grant's completion (before MarkComplete), a
//     revocation and a dropped pending grant (before the store change),
//     an audit event, a group key, wraps and re-wraps;
//   - after it: a release (fetchW), whose use is counted and recorded
//     first and whose W is sealed only after the record (fail closed: a
//     failed record costs the use, never releases W unrecorded).
//
// Digest is the SHA-256 of the signed object the action carried: the
// signed version, request, approval, audit event or group key; for a
// batch of signed objects (wraps, re-wraps) the request body that carries
// the batch. Body is that object for requests, approvals and events (at
// most chain.MaxBody, recordBody), never their envelopes. Grants,
// releases and revocations carry no object (zero digest).
//
// The test hook storeFail fails a record with op "chain" (any record) or
// "chain-" and the kind's name (that kind only), before the write, and
// with "chain-written" after it (a crash before the response).
func (s *Server) record(r chain.Record) (uint64, *proto.Error) {
	r.Time = s.now().Unix()
	if storeFail != nil && (storeFail("chain") || storeFail("chain-"+r.Kind.String())) {
		return 0, internal("chain", errors.New("injected"))
	}
	rec := r.Marshal()
	i, err := s.st.AppendChain(rec)
	if err != nil {
		return 0, internal("chain", err)
	}
	s.chainLeaves = append(s.chainLeaves, chain.LeafHash(rec))
	s.chainIdx.add(i, r, false)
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
// of item whose digest is that of signed, the stored signed version.
// Every stored version was recorded before it was stored (storeVersion),
// so none is missing; one that is (a store changed by hand) is
// CodeInternal. Call with s.mu held.
func (s *Server) versionRecord(item [16]byte, v uint64, signed []byte) (uint64, *proto.Error) {
	if r, ok := s.chainIdx.byVersion[itemV{item, v}]; ok && r.digest == sha256.Sum256(signed) {
		return r.index, nil
	}
	return 0, proto.Errf(proto.CodeInternal, "get version: the version has no chain record")
}

// canRead reports whether member id may read chain record r (P6-7 as
// amended): no one an alert batch (the alerts reach the admins by mail);
// a team admin every other record; an admin of a scope every other
// record of it; any other member the records it acted in or that are
// about it, except alert, setting, flag and deny records and another
// member's bad-wrap report, which only the admins of their scope (team
// admins for scope "") read; an alert record is never read by its own
// subject, an admin included (ruling a of the Task 5 review: no alert
// tips off its subject). A witness or a non-member reads none.
//
// A member who is not an admin of a version's scope reads its version
// record only if it wrote the version, or it is in the scope and fetched
// or requested that version (a KindFetch or KindRequest record of its
// own, chainIndex.touched): the same rule for every item, so the records
// a member reads tell a decoy from no other item, and its own fetch
// receipt always confirms. The fetch or request is taken from the whole
// chain written, not only the co-signed part: a version record under the
// published head that the member fetches now is readable at its next
// sync, before the fetch record is co-signed. Call with s.mu held, after
// genesis.
//
// The rights are those of the team state at the latest co-signed head
// (s.pub), not of s.cur: a member checks its receipts against the state
// of the co-signed head it accepted, so a change applied here but not yet
// co-signed (a scope removal) must not hide a record the member still
// reads there, which it would report missing. chainProofs asks only about
// records that head's chain holds (written before it): one written after
// it is judged at no state at all until a later head covers it, so a
// demotion not yet co-signed grants no read of what follows it. No head
// published: no rights.
func (s *Server) canRead(id [32]byte, r chain.Record) bool {
	st := s.pub
	if st == nil {
		return false
	}
	scopeAdmin := func(scope string) bool {
		_, ok := st.Scopes[scope]
		return ok && slices.Contains(st.ScopeAdmins(scope), id)
	}
	m, member := st.Members[id]
	switch {
	// An alert about a member, a denial of its request, or a bad-wrap
	// report naming it as a signer (P6-15), is never shown to it, even
	// when it is an admin of the record's scope (P6-11).
	case !member, r.Kind == chain.KindAlertBatch, r.Kind == chain.KindAlert && r.Subject == id,
		r.Kind == chain.KindDeny && r.Subject == id, r.Kind == chain.KindBadReport && badReportNames(r.Body, id):
		return false
	case st.TeamAdmins[id], r.Scope != "" && scopeAdmin(r.Scope):
		return true
	}
	switch r.Kind {
	case chain.KindAlert, chain.KindSetting, chain.KindFlag, chain.KindDeny:
		return false
	case chain.KindBadReport:
		return r.Actor == id
	}
	if r.Actor == id || r.Subject == id {
		return true
	}
	return r.Kind == chain.KindVersion && slices.Contains(m.Scopes, r.Scope) && s.chainIdx.touched[memberV{id, r.Item, r.V}] != 0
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

// maxPathBytes is the largest encoded Merkle path: its count and 64
// hashes (a tree of at most 2^64 leaves).
const maxPathBytes = 4 + 64*32

// chainProofs answers a ChainProofsReq about the server's own chain: a
// consistency proof from OldSize, and each requested record the caller may
// read (canRead), below Size, with its inclusion proof at Size. An index
// the caller may not read, at or past Size, or past the chain, or one past
// the response's byte budget (MaxFrame), is left out of Records, never a
// request error (F27); Records keeps the request's order. A witness reads
// no records (CodeRefused when it asks for any).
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
	// Each record served costs its leaf, its index and a proof of at most
	// 64 hashes; past the frame's budget, a record is left out as an
	// unreadable one is (F27). The client never asks for more than the
	// budget holds (its receiptBatch of the largest records, each with a
	// full-depth proof), so it takes a record left out as one the server
	// does not show; an honest server never trims its batch.
	budget := proto.MaxFrame - maxPathBytes - 4
	// Only records the published head's chain holds are served, judged at
	// its state (canRead); a later one is left out as an unreadable one
	// is, until the next co-signed head covers it. Honest clients ask only
	// below a co-signed head's chain size, so they never meet this.
	//
	// The remaining race: a newer head published between a member's Sync
	// and this request is judged here at its newer state, while the
	// member's own check uses the older one; a scope it left in between
	// can make a record it fetched look missing. That is only ever a
	// false alarm (a missing report), never a read it should not get.
	pubSize := s.chainSize(s.published)
	var recs []proto.ChainLeaf
	for _, i := range r.Indices {
		if i >= r.Size || i >= pubSize {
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
		if cost := 8 + 4 + len(b) + maxPathBytes; s.canRead(ss.id, rec) && cost <= budget {
			recs = append(recs, proto.ChainLeaf{Index: i, Leaf: b})
			budget -= cost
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
