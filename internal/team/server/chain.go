package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// chainIndex is the in-memory index of the server's chain records, rebuilt
// from the store at load and extended by record: the indices of the
// records about each item, each member (as Actor or Subject) and each
// scope ("" for team-wide records), in chain order, and the index and
// digest of the latest KindVersion record of each item version; the item
// versions each member fetched (a KindFetch record) or requested (a
// KindRequest record), which canRead lets it read the version records of;
// at load, the index of the record of each item's applied decoy setting
// (final review M6: the one stored, not a later one whose store write
// failed); and, at load, the uses past the last alert batch's
// High (decoyUse: rederiveDecoys takes them).
type chainIndex struct {
	byItem    map[[16]byte][]uint64
	byMember  map[[32]byte][]uint64
	byScope   map[string][]uint64
	byVersion map[itemV]versionRec
	touched   map[memberV]uint8
	settingAt map[[16]byte]uint64
	// recent is the times of the latest KindEvent records indexed under
	// each (member, item, version), at most maxItemEvents, oldest first:
	// at most maxItemEvents are indexed in any eventWindow (a sliding
	// window, T11-7, T12-6). eventsAll counts them over the whole chain:
	// at most maxItemEventsAll (T12-3). An event past either cap is
	// indexed by member only, and kept in over under its item (T12-5).
	// add decides it, in chain order, so a restart decides the same.
	recent    map[memberV][]int64
	eventsAll map[memberV]uint16
	over      map[[16]byte][]overEvent
	uses      []decoyUse
	// batches is every KindAlertBatch record, in chain order: the report
	// walks them (chainRecords), never the batch files' directory.
	batches []batchAt
	// kinds is every record's kind, and scopes its scope (interned in
	// scopeNames), by index: a report drops, from the index, the
	// candidates its caller can never read by their kind and scope,
	// before any is read from disk (Minor 5, T11-7: a decoy's mark and
	// alert cost the page of a plain member, or of an admin of another
	// scope, nothing).
	kinds      []chain.Kind
	scopes     []uint32
	scopeNames []string
	scopeNum   map[string]uint32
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

// batchAt is an alert batch record's index and time.
type batchAt struct {
	index uint64
	time  int64
}

// overEvent is a KindEvent record past the per-version caps (T12-5): its
// index and time, and the member and version it is of.
type overEvent struct {
	index  uint64
	time   int64
	member [32]byte
	v      uint64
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
		settingAt: make(map[[16]byte]uint64), recent: make(map[memberV][]int64), eventsAll: make(map[memberV]uint16), over: make(map[[16]byte][]overEvent), scopeNum: make(map[string]uint32)}
}

// add indexes record i: under its item (none for a zero item), its Actor
// and its Subject (each once, none for a zero key) and its scope, and as
// above by kind. At load (loading) it also keeps the uses past the last
// alert batch's High.
func (x *chainIndex) add(i uint64, r chain.Record, loading bool) {
	x.kinds = append(x.kinds, r.Kind)
	sc, ok := x.scopeNum[r.Scope]
	if !ok {
		sc = uint32(len(x.scopeNames))
		x.scopeNum[r.Scope] = sc
		x.scopeNames = append(x.scopeNames, r.Scope)
	}
	x.scopes = append(x.scopes, sc)
	if r.Kind == chain.KindAlertBatch {
		x.batches = append(x.batches, batchAt{i, r.Time})
		x.lastBatch, x.lastBatchDigest, x.hasBatch = i, r.Digest, true
		_, err := proto.UnmarshalAlertBatchRecord(r.Body)
		x.lastHighOK = err == nil
	}
	if r.Item != ([16]byte{}) && !x.overCap(i, r) {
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

// overCap reports whether record i, r is a member's event past the
// per-version caps (T11-7, T12-3, T12-6): maxItemEventsAll of its events
// on that item version are indexed under the item, or maxItemEvents
// within eventWindow before r's time (the oldest of the last
// maxItemEvents is less than eventWindow older). Such an event is kept
// in over; one under the caps is counted.
func (x *chainIndex) overCap(i uint64, r chain.Record) bool {
	if r.Kind != chain.KindEvent {
		return false
	}
	k := memberV{r.Actor, r.Item, r.V}
	rc := x.recent[k]
	if x.eventsAll[k] >= maxItemEventsAll || len(rc) >= int(maxItemEvents) && r.Time-rc[0] < int64(eventWindow/time.Second) {
		x.over[r.Item] = append(x.over[r.Item], overEvent{i, r.Time, r.Actor, r.V})
		return true
	}
	if len(rc) >= int(maxItemEvents) {
		rc = rc[1:]
	}
	x.recent[k] = append(rc, r.Time)
	x.eventsAll[k]++
	return false
}

// loadChain reads the chain's leaves and rebuilds its index from every
// stored record (the store checked at Open that each one decodes).
func (s *Server) loadChain() error {
	s.chainLeaves = s.st.ChainLeaves()
	s.chainTree = merkle.NewTree(s.chainLeaves)
	s.chainIdx = newChainIndex()
	applied := make(map[[16]byte][32]byte) // by item, its applied decoy setting's digest
	for _, st := range s.st.Settings(proto.SettingDecoy) {
		applied[st.Target] = sha256.Sum256(st.Body)
	}
	for i := range uint64(len(s.chainLeaves)) {
		r, err := s.chainRecord(i)
		if err != nil {
			return fmt.Errorf("server: chain record %d: %w", i, err)
		}
		s.chainIdx.add(i, r, true)
		if d, ok := applied[r.Item]; ok && r.Kind == chain.KindSetting && r.Digest == d {
			s.chainIdx.settingAt[r.Item] = i
		}
	}
	// The latest batch's file gives its Log (N4) and, unless it is marked
	// delivered, the alerts to mail again (R5). One that was lost or no
	// longer matches its record leaves Log unknown and is reported to the
	// team admins (checkLastBatch, R2); it does not stop the server.
	if x := &s.chainIdx; x.hasBatch {
		b, err := s.st.AlertBatch(x.lastBatch)
		var ab proto.AlertBatch
		if err != nil {
			x.batchErr = fmt.Errorf("its file: %w", err)
		} else if ab, err = proto.UnmarshalAlertBatch(b); err != nil {
			x.batchErr = fmt.Errorf("its file: %w", err)
		} else if ab.Root() != x.lastBatchDigest {
			x.batchErr = errors.New("its file does not match its chain record")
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
	s.chainTree.Append(s.chainLeaves[i])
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
func (s *Server) canRead(id [32]byte, r chain.Record) bool { return s.canReadAt(s.pub, id, r) }

// canReadAt is canRead judged at st (a published state: chainRecords
// keeps the one its page started at). Call with s.mu held.
func (s *Server) canReadAt(st *teamlog.State, id [32]byte, r chain.Record) bool {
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
	// when it is an admin of the record's scope (P6-11). The
	// KindAlert case is defensive: an alert with a subject is always
	// batched, never a KindAlert record of its own (raiseAt), so it
	// matches no record this server writes (final review M12).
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
	root, _ := s.chainTree.Root(s.chainTree.Len())
	return chain.Ref{Shard: s.chainID(), Size: uint64(len(s.chainLeaves)), Root: root}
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
	tree := s.chainTree.Snapshot()
	return func() ([]byte, *proto.Error) {
		out := proto.ChainProofs{Records: recs}
		if r.OldSize > 0 {
			// From the cached tree: O(log² n) hashes, not O(chain) (M3).
			p, err := tree.ConsistencyProof(r.OldSize, r.Size)
			if err != nil {
				return nil, proto.Errf(proto.CodeNotFound, "chain proofs: %v", err)
			}
			out.Consistency = p
		}
		for j := range out.Records {
			p, err := tree.InclusionProof(out.Records[j].Index, r.Size)
			if err != nil {
				return nil, proto.Errf(proto.CodeInternal, "chain proofs: %v", err)
			}
			out.Records[j].Proof = p
		}
		return out.Marshal(), nil
	}, nil
}

// Report pages (TypeChainRecords, Task 11); vars for tests.
var (
	// chainWindow is how many chain indices one page looks at, at most:
	// the page's work is bounded by it, never by the records it leaves
	// out, and where a page stops says nothing of those (it stops at the
	// window's end, or after a record or alert it holds).
	chainWindow uint64 = 1 << 14
	// maxPageBatches is how many alert batch files one page reads, at
	// most (an admin's page: the window ends before the next one).
	maxPageBatches = 64
)

// recordsChunk is how many records a page reads (without s.mu) before it
// judges them (with it).
const recordsChunk = 256

// recordsPage is what one ChainRecords page works from, taken under s.mu:
// the caller, the published state and head the page is judged and proven
// at, the filter and cursor, the range [after, end) it looks at, the
// record indices the filter's index lists in it (cands) and, for an
// admin, the alert batches in it.
type recordsPage struct {
	id        [32]byte
	token     []byte // the request's cursor token (signed with the page)
	st        *teamlog.State
	f         chain.Filter
	head      []byte
	size      uint64
	tree      *merkle.Tree // a Snapshot, read without s.mu (T11-2)
	after     uint64
	skip      uint32
	end       uint64
	cands     []uint64
	batches   []uint64
	over      []overEvent // a by-item page's events past the caps the caller reads (T12-5)
	teamAdmin bool
}

// chainRecords answers a ChainRecordsReq (Task 11): from After on, the
// records of the server's chain the filter selects (from the chain
// index: byItem, byMember or byScope) that the caller may read
// (canRead), each with its inclusion proof at the published head's chain
// size, below which alone it looks; and, for an admin (a team admin or an
// admin of some scope, at that head's state), the alert batches of the
// range in chain order (s.chainIdx.batches, never the directory), each
// read through alertBatchOf (checked against its record's digest):
// the alerts the caller may see (reportBatch), a gap for a file lost or
// changed, and for a team admin the batch's overflow counts.
//
// canRead filters before anything is counted or paged: a page holds at
// most proto.MaxChainPage records and alerts and
// proto.MaxChainPageBytes of them, and looks at chainWindow indices (or
// up to maxPageBatches batches) at most; it stops at the window's end
// or before a record or alert it holds no room for, so its length, its
// cursor and its size depend only on what the caller reads (a decoy's
// records look like any item's, ruling T8-5). A plain member reads no
// batch, so its page costs what it costs whatever alerts there are.
//
// The index lists and the batches are taken under s.mu; the records and
// batch files are read without it, the records judged under it again a
// chunk at a time (against the state taken here), and the proofs
// computed without it, on the leaves as of the head.
func (s *Server) chainRecords(ss *session, body []byte) (func() ([]byte, *proto.Error), *proto.Error) {
	r, err := proto.UnmarshalChainRecordsReq(body)
	if err != nil {
		return nil, malformed("chain records", err)
	}
	if s.published == nil || s.pub == nil {
		return nil, proto.Errf(proto.CodeNotFound, "chain records: no published head")
	}
	skip, ok := s.cursorSkip(ss.id, r.Filter, r.After, r.Token)
	if !ok {
		return nil, proto.Errf(proto.CodeRefused, "chain records: a cursor token this server did not give this caller for this filter")
	}
	size := s.chainSize(s.published)
	p := recordsPage{id: ss.id, token: r.Token, st: s.pub, f: r.Filter, head: proto.MarshalCoSigned(*s.published), size: size,
		tree: s.chainTree.Snapshot(), after: r.After, skip: skip, end: max(size, r.After)}
	if r.After < size && size-r.After > chainWindow {
		p.end = r.After + chainWindow
	}
	if _, member := p.st.Members[p.id]; !member || r.After >= size {
		return func() ([]byte, *proto.Error) { return s.recordsPage(p) }, nil
	}
	p.teamAdmin = p.st.TeamAdmins[p.id]
	var admins map[string]bool // the scopes it administers (a team admin reads all)
	if !p.teamAdmin {
		admins = scopesAdministered(p.st, p.id)
	}
	if p.teamAdmin || len(admins) > 0 {
		bl := s.chainIdx.batches
		for k := sort.Search(len(bl), func(k int) bool { return bl[k].index >= r.After }); k < len(bl) && bl[k].index < p.end; k++ {
			if bl[k].time < r.Filter.Since {
				continue // its alerts are all older
			}
			if len(p.batches) == maxPageBatches {
				p.end = bl[k].index
				break
			}
			p.batches = append(p.batches, bl[k].index)
		}
	}
	var list []uint64
	switch r.Filter.By {
	case chain.ByItem:
		list = s.chainIdx.byItem[r.Filter.Item]
		// The item's events past the caps that the caller reads (an
		// event's scope is "": its author and the team admins, as
		// canReadAt), summed into rows (T12-5).
		ov := s.chainIdx.over[r.Filter.Item]
		for _, e := range ov[sort.Search(len(ov), func(k int) bool { return ov[k].index >= r.After }):] {
			if e.index >= p.end {
				break
			}
			if e.time >= r.Filter.Since && (p.teamAdmin || e.member == p.id) {
				p.over = append(p.over, e)
			}
		}
	case chain.ByMember:
		list = s.chainIdx.byMember[r.Filter.Member]
	case chain.ByScope:
		list = s.chainIdx.byScope[r.Filter.Scope]
	}
	lo := sort.Search(len(list), func(i int) bool { return list[i] >= r.After })
	hi := sort.Search(len(list), func(i int) bool { return list[i] >= p.end })
	for _, i := range list[lo:max(lo, hi)] {
		sc := s.chainIdx.scopeNames[s.chainIdx.scopes[i]]
		if !neverReads(s.chainIdx.kinds[i], p.teamAdmin || sc != "" && admins[sc]) {
			p.cands = append(p.cands, i)
		}
	}
	return func() ([]byte, *proto.Error) { return s.recordsPage(p) }, nil
}

// neverReads reports whether a caller can never read a record of kind
// k, whatever it holds (canReadAt): an alert batch no one; an alert, a
// setting, a flag or a denial no one but the admins of its scope
// (admin: the caller is a team admin, or an admin of the record's
// scope, not ""). It refuses only what canReadAt refuses.
func neverReads(k chain.Kind, admin bool) bool {
	switch k {
	case chain.KindAlertBatch:
		return true
	case chain.KindAlert, chain.KindSetting, chain.KindFlag, chain.KindDeny:
		return !admin
	}
	return false
}

// scopesAdministered is the scopes of st id is an admin of (canReadAt's
// scopeAdmin).
func scopesAdministered(st *teamlog.State, id [32]byte) map[string]bool {
	out := map[string]bool{}
	for sc := range st.Scopes {
		if slices.Contains(st.ScopeAdmins(sc), id) {
			out[sc] = true
		}
	}
	return out
}

// judgeHook, when set (tests), is called with the number of records each
// judgeRecords reads from disk.
var judgeHook func(n int)

// recordsPage builds the page p describes (chainRecords), records and
// batches in chain order. Called without s.mu.
func (s *Server) recordsPage(p recordsPage) ([]byte, *proto.Error) {
	out := proto.ChainRecordList{Head: p.head}
	budget := min(proto.MaxChainPageBytes, proto.MaxFrame-len(p.head)-64)
	n, used := 0, 0
	// full reports that an entry of cost bytes does not fit; the first
	// always does, so every page but the last moves the cursor on.
	full := func(cost int) bool { return n > 0 && (n+1 > proto.MaxChainPage || used+cost > budget) }
	var readable map[uint64][]byte // the judged chunk's records the caller reads
	judged := 0                    // p.cands[:judged] are judged
	ci, bi, oi := 0, 0, 0
	rowOf := map[memberV]int{} // the page's capped rows, by member and version
	cut := false
	for !cut && (ci < len(p.cands) || bi < len(p.batches) || oi < len(p.over)) {
		if oi < len(p.over) && (ci == len(p.cands) || p.over[oi].index < p.cands[ci]) &&
			(bi == len(p.batches) || p.over[oi].index < p.batches[bi]) {
			// An event past the caps (T12-5): the first of its member
			// and version on the page is its row's proven leaf; the
			// rest count.
			e := p.over[oi]
			k := memberV{e.member, p.f.Item, e.v}
			if j, ok := rowOf[k]; ok {
				out.Capped[j].K++
				oi++
				continue
			}
			leaf, err := s.st.ChainRecord(e.index)
			if err != nil {
				return nil, internal("chain records", err)
			}
			cost := 8 + 4 + len(leaf) + maxPathBytes + 4
			if full(cost) {
				out.Next, cut = e.index, true
				break
			}
			rowOf[k] = len(out.Capped)
			out.Capped = append(out.Capped, proto.CappedRow{Leaf: proto.ChainLeaf{Index: e.index, Leaf: leaf}, K: 1})
			n, used, oi = n+1, used+cost, oi+1
			continue
		}
		if bi == len(p.batches) || ci < len(p.cands) && p.cands[ci] < p.batches[bi] {
			i := p.cands[ci]
			if ci == judged {
				chunk := p.cands[judged:min(len(p.cands), judged+recordsChunk)]
				var perr *proto.Error
				if readable, perr = s.judgeRecords(p, chunk); perr != nil {
					return nil, perr
				}
				judged += len(chunk)
			}
			ci++
			leaf, ok := readable[i]
			if !ok {
				continue
			}
			cost := 8 + 4 + len(leaf) + maxPathBytes
			if full(cost) {
				out.Next, cut = i, true
				break
			}
			out.Records = append(out.Records, proto.ChainLeaf{Index: i, Leaf: leaf})
			n, used = n+1, used+cost
			continue
		}
		i := p.batches[bi]
		bi++
		rb, perr := s.reportBatch(p, i)
		if perr != nil {
			return nil, perr
		}
		skip := 0
		if i == p.after {
			skip = int(p.skip)
		}
		from := min(skip, len(rb.Alerts))
		alerts, proofs := rb.Alerts[from:], rb.Proofs[from:]
		part := proto.ReportBatch{Index: i, Gap: rb.Gap}
		if skip == 0 {
			// The record (its proof added below) and the overflow counts
			// go with the batch's first part only.
			part.Record, part.Overflow, part.OverflowProof = rb.Record, rb.Overflow, rb.OverflowProof
		}
		if part.Gap == 0 && len(part.Overflow) == 0 && len(alerts) == 0 {
			continue
		}
		if c := part.Size() + maxPathBytes; full(c) {
			out.Next, out.Token, cut = i, s.cursorToken(p.id, p.f, i, uint32(skip)), true
			break
		} else {
			used += c
		}
		for k, a := range alerts {
			cost := 4 + len(a.Marshal()) + proto.BatchProofSize
			if full(cost) {
				out.Next, out.Token, cut = i, s.cursorToken(p.id, p.f, i, uint32(skip+k)), true
				break
			}
			part.Alerts, part.Proofs = append(part.Alerts, a), append(part.Proofs, proofs[k])
			n, used = n+1, used+cost
		}
		// A part cut before its first alert is left to the next page
		// whole (its overflow counts then go with it, once).
		if cut && len(part.Alerts) == 0 {
			break
		}
		out.Batches = append(out.Batches, part)
	}
	if cut {
		out.More = true
	} else {
		out.Next, out.More = p.end, p.end < p.size
	}
	for j := range out.Records {
		proof, err := p.tree.InclusionProof(out.Records[j].Index, p.size)
		if err != nil {
			return nil, proto.Errf(proto.CodeInternal, "chain records: %v", err)
		}
		out.Records[j].Proof = proof
	}
	for j := range out.Capped {
		proof, err := p.tree.InclusionProof(out.Capped[j].Leaf.Index, p.size)
		if err != nil {
			return nil, proto.Errf(proto.CodeInternal, "chain records: %v", err)
		}
		out.Capped[j].Leaf.Proof = proof
	}
	for j := range out.Batches {
		if len(out.Batches[j].Record) == 0 {
			continue
		}
		proof, err := p.tree.InclusionProof(out.Batches[j].Index, p.size)
		if err != nil {
			return nil, proto.Errf(proto.CodeInternal, "chain records: %v", err)
		}
		out.Batches[j].RecordProof = proof
	}
	// The log node signs the page with its request (T11-6): a report
	// carries the signatures, so its pages chain from the first to the
	// last, each as the server served it.
	sum := proto.PageSummary(p.st.TeamID, p.id, p.f, p.head, p.after, p.token, out.Page())
	out.Sig = wire.Sign(s.cfg.NodeKey, proto.DomainReportPage, sum).Sig
	return out.Marshal(), nil
}

// cursorBind is what a cursor token is bound to: the caller, the filter
// and the batch's index.
func cursorBind(id [32]byte, f chain.Filter, after uint64) []byte {
	var e wire.Enc
	e.Fixed(id[:])
	f.Encode(&e)
	e.U64(after)
	return e.Out()
}

// cursorToken is the opaque token of skip alerts read of batch after
// (Minor 4): U32 skip masked ‖ a 16-byte tag, both keyed MACs of the
// caller, the filter and after, so the caller can neither read nor make
// one, nor use one for another filter, batch or member. Skip 0 is the
// empty token.
func (s *Server) cursorToken(id [32]byte, f chain.Filter, after uint64, skip uint32) []byte {
	if skip == 0 {
		return nil
	}
	bind := cursorBind(id, f, after)
	pad := s.cursorMAC("pad", bind, nil)
	var sk [4]byte
	binary.BigEndian.PutUint32(sk[:], skip)
	tag := s.cursorMAC("tag", bind, sk[:])
	out := make([]byte, 0, proto.CursorTokenSize)
	for j := range 4 {
		out = append(out, sk[j]^pad[j])
	}
	return append(out, tag[:16]...)
}

// cursorSkip opens token (cursorToken): 0 for the empty token; false for
// one this server did not make for this caller, filter and index.
func (s *Server) cursorSkip(id [32]byte, f chain.Filter, after uint64, token []byte) (uint32, bool) {
	if len(token) == 0 {
		return 0, true
	}
	if len(token) != proto.CursorTokenSize {
		return 0, false
	}
	bind := cursorBind(id, f, after)
	pad := s.cursorMAC("pad", bind, nil)
	var sk [4]byte
	for j := range 4 {
		sk[j] = token[j] ^ pad[j]
	}
	tag := s.cursorMAC("tag", bind, sk[:])
	skip := binary.BigEndian.Uint32(sk[:])
	return skip, skip > 0 && hmac.Equal(tag[:16], token[4:])
}

// cursorMAC is the keyed MAC of cursor tokens, under the server's own
// random cursor key (cursorK; F-1: never the node key, which no request
// path reads).
func (s *Server) cursorMAC(label string, bind, extra []byte) []byte {
	s.cursorMu.RLock()
	defer s.cursorMu.RUnlock()
	m := hmac.New(sha256.New, s.cursorK)
	m.Write([]byte(label))
	m.Write(bind)
	m.Write(extra)
	return m.Sum(nil)
}

// judgeRecords reads the records at chunk (without s.mu) and returns
// those p's caller reads (canReadAt p's state) that p's filter selects,
// by index (judged under s.mu).
func (s *Server) judgeRecords(p recordsPage, chunk []uint64) (map[uint64][]byte, *proto.Error) {
	if judgeHook != nil {
		judgeHook(len(chunk))
	}
	leaves := make([][]byte, len(chunk))
	recs := make([]chain.Record, len(chunk))
	for j, i := range chunk {
		b, err := s.st.ChainRecord(i)
		if err != nil {
			return nil, internal("chain records", err)
		}
		if recs[j], err = chain.Unmarshal(b); err != nil {
			return nil, internal("chain records", err)
		}
		leaves[j] = b
	}
	out := make(map[uint64][]byte, len(chunk))
	s.mu.Lock()
	defer s.mu.Unlock()
	for j, i := range chunk {
		if p.f.Match(recs[j]) && s.canReadAt(p.st, p.id, recs[j]) {
			out[i] = leaves[j]
		}
	}
	return out, nil
}

// reportBatch is what p's caller gets of alert batch i, read through
// alertBatchOf (its file checked against its record's digest): a gap
// for a file lost (GapLost) or changed or unreadable (GapChanged), to a
// team admin only (nothing to anyone else), else the alerts it may see
// (reportSees) that p's filter selects and, for a team admin and with
// alerts only, the batch's overflow counts. Any other read failure is
// CodeInternal (the page is asked again).
func (s *Server) reportBatch(p recordsPage, i uint64) (proto.ReportBatch, *proto.Error) {
	rb := proto.ReportBatch{Index: i}
	ab, bt, err := s.alertBatchTree(i)
	switch {
	case (errors.Is(err, store.ErrNotFound) || errors.Is(err, errBatchChanged) || errors.Is(err, store.ErrCorrupt)) && !p.teamAdmin:
		return rb, nil // a gap is the team admins' (Minor 4): a batch's being tells a scope admin of other scopes' alerts
	case errors.Is(err, store.ErrNotFound):
		rb.Gap = proto.GapLost
		return rb, nil
	case errors.Is(err, errBatchChanged), errors.Is(err, store.ErrCorrupt):
		rb.Gap = proto.GapChanged
		return rb, nil
	case err != nil:
		return rb, internal("chain records", err)
	}
	// Each alert served with its proof in the batch's commitment, the
	// batch with its record (T11-5): what the caller learns of the rest is
	// the record (the batch's High and root) and the proofs' hashes.
	slots, of, _ := ab.Slots()
	for j, a := range ab.Alerts {
		var ex [][32]byte
		if ab.Exclude != nil {
			ex = ab.Exclude[j]
		}
		if reportSees(p, a, ex) && proto.AlertMatches(p.f, a) {
			rb.Alerts = append(rb.Alerts, a)
			rb.Proofs = append(rb.Proofs, ab.Prove(bt.tree, slots[j]))
		}
	}
	// The overflow counts (unscoped: team admins only) go with a batch the
	// report holds alerts of, never alone: a filter selects no count
	// (Minor 4), and a batch sent for its counts alone would show where
	// the batches are.
	if p.teamAdmin && len(rb.Alerts) > 0 && len(ab.Overflow) > 0 {
		rb.Overflow, rb.OverflowProof = ab.Overflow, ab.Prove(bt.tree, of)
	}
	if len(rb.Alerts) > 0 {
		rb.Record = bt.leaf
	}
	return rb, nil
}

// reportSees reports whether p's caller may see batch alert a, kept from
// the members ex (T9-3): never its subject or one of ex; a team admin
// any other, an admin of a's scope (on p's state) one of that scope. The
// recipients alertRecipients mails, judged at the published state as
// canRead judges.
func reportSees(p recordsPage, a proto.Alert, ex [][32]byte) bool {
	if a.Subject == p.id || slices.Contains(ex, p.id) {
		return false
	}
	if p.teamAdmin {
		return true
	}
	_, ok := p.st.Scopes[a.Scope]
	return a.Scope != "" && ok && slices.Contains(p.st.ScopeAdmins(a.Scope), p.id)
}
