package server

// Re-sharing on the server (rulings P2-6, P2-9, P2-13, P2-14, P2-17).
//
// The server plans the jobs and keeps their state; the admins' agents do
// the cryptography (items.NewSubShares, items.DeriveShare). Whenever the
// verified state or an item's current version changes, planReshare
// compares each current version's complete epoch with the def the state
// gives (items.DefFor: the scope's admins and policy k) and, if they
// differ, starts a new epoch (abandoning one in progress that no longer
// matches: P2-13). For the epoch in progress:
//
//   - holders of the complete epoch who are admins now send sub-shares for
//     every new holder (postSubShares); once K_old of them have posted,
//     K_old senders are frozen, the lowest key ids among those posted
//     (normally exactly the first K_old accepted; after a crash between
//     a post and the freeze there may be more), and later ones are
//     refused (P2-14);
//   - each new holder fetches the frozen senders' sub-shares addressed to
//     it (getSubShares), derives its share and posts its record, which
//     must name the frozen senders (postShare);
//   - once every new holder has posted, the epoch completes: the store
//     drops the sub-shares and every older epoch's records, and the
//     pending grants of the old epoch are dropped.
//
// reshareGate refuses a log entry that would leave a current version's
// complete epoch with fewer than K holders who are admins (P2-9). The
// server never sees a share or a sub-share in the clear: each is sealed to
// its holder, and nothing here combines shares.

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"time"

	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// reshareHook, when set, is called at the kill points of the re-share ops
// (tests): "frozen" right after a post froze the senders, "share-stored"
// right after a record is stored and before the epoch is completed. An
// error stops the op there, as a crash would.
var reshareHook func(point string) error

// jobBudget is the most bytes of a ReshareJobs response (tests lower it).
var jobBudget = proto.MaxFrame

// jobItem is the job index's entry for an item: its current version's
// header (the fields DefFor reads; no ciphertext and no W), the version's
// hash, the def of its current complete epoch, and bornK, the K of its
// epoch 0 (the policy k when the version was written; ListItems reports
// it). K never goes down across a version's epochs (a re-share never
// lowers K: items.CheckJob, every agent; a policy is only strengthened,
// and a re-created scope inherits its policies), so bornK is the lowest
// K the version ever had: 1 means every admin of that time held a_v.
type jobItem struct {
	ver   items.Version
	vh    [32]byte
	def   items.ShareDef
	bornK uint8
}

// indexItem (re)reads item's current version and the def of its current
// complete epoch into the job index.
func (s *Server) indexItem(item [16]byte) error {
	s.unindexItem(item)
	v := s.st.CurrentV(item)
	if v == 0 {
		return store.ErrNotFound
	}
	sv, err := s.st.GetVersion(item, v)
	if err != nil {
		return err
	}
	wipe(sv.W)
	signed, err := wire.UnmarshalSigned(sv.Signed)
	if err != nil {
		return err
	}
	ver, err := items.UnmarshalVersion(signed.Body)
	if err != nil {
		return err
	}
	born, err := items.UnmarshalShareDef(sv.Def) // epoch 0's, kept with the version
	if err != nil {
		return err
	}
	def := born
	if e, err := s.st.ShareEpoch(item, v); err != nil {
		return err
	} else if e > 0 {
		_, defB, err := s.st.CurrentDef(item, v)
		if err != nil {
			return err
		}
		if def, err = items.UnmarshalShareDef(defB); err != nil {
			return err
		}
	}
	ver.Ciphertext, ver.W = nil, nil
	s.idx[item] = &jobItem{ver: ver, vh: items.VersionHash(signed), def: def, bornK: born.K}
	set := s.idxScope[ver.Scope]
	if set == nil {
		set = make(map[[16]byte]struct{})
		s.idxScope[ver.Scope] = set
	}
	set[item] = struct{}{}
	return nil
}

// unindexItem drops item from the job index and from idxScope.
func (s *Server) unindexItem(item [16]byte) {
	j := s.idx[item]
	if j == nil {
		return
	}
	delete(s.idx, item)
	if set := s.idxScope[j.ver.Scope]; set != nil {
		delete(set, item)
		if len(set) == 0 {
			delete(s.idxScope, j.ver.Scope)
		}
	}
}

// rebuildJobs rebuilds the job index from the store (load), finishes what
// a restart interrupted (a freeze or a completion) and plans the jobs.
func (s *Server) rebuildJobs(now time.Time) {
	s.idx = make(map[[16]byte]*jobItem)
	s.idxScope = make(map[string]map[[16]byte]struct{})
	if s.cur == nil {
		return
	}
	for _, item := range s.st.Items() {
		if err := s.indexItem(item); err != nil {
			s.logf("re-share: item %x: %v", item[:4], err)
		}
	}
	for _, r := range s.st.InProgressEpochs() {
		if m, to, ok := s.liveJob(r.ItemID, r.V, r.Epoch); ok {
			if err := s.freezeSenders(m, to); err != nil {
				s.logf("re-share: item %x: freeze: %v", r.ItemID[:4], err)
			}
			if err := s.completeJob(m, to, now); err != nil {
				s.logf("re-share: item %x: complete: %v", r.ItemID[:4], err)
			}
		}
	}
	s.planReshare(now)
}

// holderX is id's x in def, and whether id holds a share of it.
func holderX(def items.ShareDef, id [32]byte) (uint8, bool) {
	for _, h := range def.Holders {
		if h.Key == id {
			return h.X, true
		}
	}
	return 0, false
}

// sameSharing reports whether a and b have the same K and holders.
func sameSharing(a, b items.ShareDef) bool {
	return a.K == b.K && slices.Equal(a.Holders, b.Holders)
}

func (s *Server) sortedIdx() [][16]byte {
	return slices.SortedFunc(maps.Keys(s.idx), func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) })
}

// planReshare brings the jobs in line with the verified state and the
// current versions (P2-13): an epoch in progress of a superseded version is
// abandoned (and that version's pending grants dropped); for each current
// version whose complete epoch's K or holders differ from DefFor on the
// state, the epoch in progress is kept if its def is exactly the wanted
// one, and otherwise abandoned and replaced by a new epoch (NextEpoch, a
// number never used before). A version whose sharing is already right has
// no job. CPU work and local storage only; a failure is logged and the
// next call (tick) retries.
func (s *Server) planReshare(now time.Time) {
	if s.cur == nil {
		return
	}
	for _, r := range s.st.InProgressEpochs() {
		if m := s.idx[r.ItemID]; m == nil || m.ver.V != r.V {
			if err := s.st.AbandonEpoch(r.ItemID, r.V, r.Epoch); err != nil {
				s.logf("re-share: item %x v%d: abandon: %v", r.ItemID[:4], r.V, err)
			}
			s.dropStalePending(r.ItemID, now)
		}
	}
	for _, item := range s.sortedIdx() {
		m := s.idx[item]
		v := m.ver.V
		e, cur, inProg := s.st.InProgress(item, v)
		want, err := items.DefFor(s.cur, m.ver, m.vh, 0)
		if err != nil || sameSharing(want, m.def) {
			if inProg {
				if err := s.st.AbandonEpoch(item, v, e); err != nil {
					s.logf("re-share: item %x v%d: abandon: %v", item[:4], v, err)
				}
			}
			continue
		}
		if inProg {
			want.Epoch = e
			if bytes.Equal(want.Marshal(), cur) {
				continue
			}
			if err := s.st.AbandonEpoch(item, v, e); err != nil {
				s.logf("re-share: item %x v%d: abandon: %v", item[:4], v, err)
				continue
			}
		}
		want.Epoch = s.st.NextEpoch(item, v)
		if err := s.st.StartEpoch(item, v, want.Epoch, want.Marshal()); err != nil {
			s.logf("re-share: item %x v%d: start epoch %d: %v", item[:4], v, want.Epoch, err)
		}
	}
}

// adminHolders counts the holders of def who are admins of scope in st.
func adminHolders(st *teamlog.State, scope string, def items.ShareDef) int {
	n := 0
	admins := st.ScopeAdmins(scope)
	for _, h := range def.Holders {
		if slices.Contains(admins, h.Key) {
			n++
		}
	}
	return n
}

// reshareGate refuses (CodeReshareFirst, not retryable) a change to ns
// that would leave a current version's complete epoch with fewer than its
// K holders who are admins of the scope, where the change lowers that
// count (P2-9). A version of a scope that ns does not have (deleted) is
// not checked (known limitations §58): no re-share runs for it while the
// scope is deleted (DefFor finds no admins), so counting it would refuse
// any removal that leaves fewer than K of its holders as team admins, a
// compromised admin's included, until the scope is re-created and
// re-shared. Skipping it costs availability only: if the
// scope is re-created with fewer than K of the epoch's holders as admins,
// that version needs a new one (team edit). teamlog.Apply cannot see epochs, so this
// is the server's check; clients do not repeat it. It fails closed: an
// item with a current version that the job index lacks (its indexItem
// failed) is read again, and if that fails too the entry is refused
// (CodeInternal), never let through unchecked (final review, T7 m-2).
func (s *Server) reshareGate(ns *teamlog.State) *proto.Error {
	if s.cur == nil {
		return nil
	}
	for _, item := range s.st.Items() {
		if s.idx[item] != nil || s.st.CurrentV(item) == 0 {
			continue
		}
		if err := s.indexItem(item); err != nil {
			s.logf("re-share gate: item %x: %v", item[:4], err)
			return internal("append: the re-share gate cannot read an item", err)
		}
	}
	for _, item := range s.sortedIdx() {
		m := s.idx[item]
		if _, ok := ns.Scopes[m.ver.Scope]; !ok {
			continue
		}
		after := adminHolders(ns, m.ver.Scope, m.def)
		if after < int(m.def.K) && after < adminHolders(s.cur, m.ver.Scope, m.def) {
			return proto.Errf(proto.CodeReshareFirst,
				"append: version %d of item %x would keep %d holders of its share epoch %d who are admins, fewer than its K = %d; let its re-share complete first",
				m.ver.V, item[:4], after, m.def.Epoch, m.def.K)
		}
	}
	return nil
}

// liveJob returns item's job index entry and the def of its epoch in
// progress, if that is epoch of version v (the current one) and still,
// byte for byte, the def the verified state gives. Otherwise (no such
// job, or one planReshare is about to replace) ok is false.
func (s *Server) liveJob(item [16]byte, v uint64, epoch uint32) (*jobItem, items.ShareDef, bool) {
	m := s.idx[item]
	if m == nil || m.ver.V != v {
		return nil, items.ShareDef{}, false
	}
	e, b, ok := s.st.InProgress(item, v)
	if !ok || e != epoch {
		return nil, items.ShareDef{}, false
	}
	want, err := items.DefFor(s.cur, m.ver, m.vh, e)
	if err != nil || !bytes.Equal(want.Marshal(), b) {
		return nil, items.ShareDef{}, false
	}
	return m, want, true
}

// freezeSenders freezes the senders of the job to once K_old (the complete
// epoch's K) holders of that epoch who are admins now have posted their
// sub-shares (P2-14). It does nothing before that, or if they are frozen.
func (s *Server) freezeSenders(m *jobItem, to items.ShareDef) error {
	item, v := m.ver.ItemID, m.ver.V
	if s.st.Senders(item, v, to.Epoch) != nil {
		return nil
	}
	var ok [][32]byte
	for _, id := range s.st.SubShareSenders(item, v, to.Epoch) {
		if _, holds := holderX(m.def, id); holds && s.isAdminOf(id, m.ver.Scope) {
			ok = append(ok, id)
		}
	}
	if len(ok) < int(m.def.K) {
		return nil
	}
	return s.st.FreezeSenders(item, v, to.Epoch, ok[:m.def.K])
}

// completeJob completes the job to once its senders are frozen and every
// holder of to has posted its record: the store makes it the complete
// epoch and drops the old shares, the job index takes its def, and the
// pending grants of the old epoch are dropped. A cleanup that failed after
// the epoch became complete is logged (the store finishes it at its next
// Open).
func (s *Server) completeJob(m *jobItem, to items.ShareDef, now time.Time) error {
	item, v := m.ver.ItemID, m.ver.V
	if s.st.Senders(item, v, to.Epoch) == nil {
		return nil
	}
	posted := s.st.EpochHolders(item, v, to.Epoch)
	for _, h := range to.Holders {
		if !slices.Contains(posted, h.Key) {
			return nil
		}
	}
	err := s.st.CompleteEpoch(item, v, to.Epoch)
	if e, _ := s.st.ShareEpoch(item, v); e != to.Epoch {
		return err
	}
	if err != nil {
		s.logf("re-share: item %x v%d: cleanup after epoch %d: %v", item[:4], v, to.Epoch, err)
	}
	if err := s.indexItem(item); err != nil {
		s.logf("re-share: item %x: %v", item[:4], err)
	}
	s.dropStalePending(item, now)
	return nil
}

// dropStalePending drops item's pending grants that can no longer complete
// (pendingStale: of a superseded version or epoch, among others).
func (s *Server) dropStalePending(item [16]byte, now time.Time) {
	for _, g := range s.st.PendingGrants() {
		if g.ItemID == item && s.pendingStale(g, now) {
			_ = s.dropGrant(g.ID) // tick retries
		}
	}
}

// pageJobs is the first jobs that fit budget bytes encoded, at most
// proto.MaxJobs, with More set if any is left out.
func pageJobs(jobs []proto.Job, budget int) proto.JobList {
	var l proto.JobList
	size := proto.JobListOverhead
	for _, j := range jobs {
		if len(l.Jobs) == proto.MaxJobs || size+j.Size() > budget {
			l.More = true
			break
		}
		size += j.Size()
		l.Jobs = append(l.Jobs, j)
	}
	return l
}

// reshareJobs lists the caller's jobs, by item: MustSend when it holds a
// share of the complete epoch, is an admin of the scope now, has not sent
// and the senders are not frozen yet; MustDerive when it is a holder of
// the epoch in progress, the senders are frozen (Senders, ascending) and it
// has not posted its record. A job with neither is not listed.
func (s *Server) reshareJobs(ss *session) []byte {
	var jobs []proto.Job
	for _, r := range s.st.InProgressEpochs() {
		m, to, ok := s.liveJob(r.ItemID, r.V, r.Epoch)
		if !ok {
			continue
		}
		frozen := s.st.Senders(r.ItemID, r.V, r.Epoch)
		slices.SortFunc(frozen, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
		_, inFrom := holderX(m.def, ss.id)
		_, inTo := holderX(to, ss.id)
		mustSend := len(frozen) == 0 && inFrom && s.isAdminOf(ss.id, m.ver.Scope) &&
			!slices.Contains(s.st.SubShareSenders(r.ItemID, r.V, r.Epoch), ss.id)
		mustDerive := len(frozen) > 0 && inTo && !slices.Contains(s.st.EpochHolders(r.ItemID, r.V, r.Epoch), ss.id)
		if !mustSend && !mustDerive {
			continue
		}
		jobs = append(jobs, proto.Job{From: m.def.Marshal(), To: to.Marshal(), Senders: frozen, MustSend: mustSend, MustDerive: mustDerive})
	}
	return pageJobs(jobs, jobBudget).Marshal()
}

func noJob(what string) *proto.Error {
	return proto.Errf(proto.CodeNotFound, "%s: no such re-share job (it moved or ended: list the jobs again)", what)
}

// postSubShares stores the caller's signed sub-shares for one job: the
// caller is an admin of the scope now and a holder of the complete epoch
// (P2-14), each sub-share verifies as the caller's for the job
// (items.VerifySubShare), and they cover every holder of the epoch in
// progress exactly once. Once K_old senders have posted, they are frozen;
// a later sender is refused (CodeConflict). A repeat of the caller's own
// stored bytes succeeds.
func (s *Server) postSubShares(ss *session, body []byte) *proto.Error {
	l, err := proto.UnmarshalSubShareList(body)
	if err != nil {
		return malformed("sub-shares", err)
	}
	if len(l.Signed) == 0 {
		return malformed("sub-shares", errors.New("an empty list"))
	}
	signed := make([]wire.Signed, len(l.Signed))
	for i, b := range l.Signed {
		if signed[i], err = wire.UnmarshalSigned(b); err != nil {
			return malformed("sub-shares", err)
		}
	}
	first, err := items.UnmarshalSubShare(signed[0].Body)
	if err != nil {
		return malformed("sub-shares", err)
	}
	m, to, ok := s.liveJob(first.ItemID, first.V, first.ToEpoch)
	if !ok {
		return noJob("sub-shares")
	}
	if !s.isAdminOf(ss.id, m.ver.Scope) {
		return proto.Errf(proto.CodeNotAdmin, "sub-shares: only a current admin of the scope sends sub-shares")
	}
	if _, holds := holderX(m.def, ss.id); !holds {
		return proto.Errf(proto.CodeRefused, "sub-shares: not a holder of share epoch %d", m.def.Epoch)
	}
	item, v, e := m.ver.ItemID, m.ver.V, to.Epoch
	if slices.Contains(s.st.SubShareSenders(item, v, e), ss.id) {
		switch err := s.st.PutSubShares(item, v, e, ss.id, l.Signed); {
		case errors.Is(err, store.ErrExists):
			return proto.Errf(proto.CodeConflict, "sub-shares: you sent yours for this job already")
		case err != nil:
			return internal("sub-shares", err)
		}
		if err := s.freezeSenders(m, to); err != nil { // a retry after a crash before the freeze
			return internal("sub-shares", err)
		}
		return nil
	}
	if s.st.Senders(item, v, e) != nil {
		return proto.Errf(proto.CodeConflict, "sub-shares: enough sub-shares; the senders are frozen")
	}
	pub := s.cur.Members[ss.id].Public.Sign
	seen := make(map[[32]byte]bool, len(signed))
	for _, sg := range signed {
		sub, err := items.VerifySubShare(s.cur.TeamID, sg, m.def, to, pub)
		if err != nil {
			return itemErr(err, false)
		}
		if seen[sub.Recipient] {
			return proto.Errf(proto.CodeRefused, "sub-shares: two for one holder")
		}
		seen[sub.Recipient] = true
	}
	if len(seen) != len(to.Holders) {
		return proto.Errf(proto.CodeRefused, "sub-shares: %d of the %d holders of epoch %d; send one to each", len(seen), len(to.Holders), e)
	}
	switch err := s.st.PutSubShares(item, v, e, ss.id, l.Signed); {
	case errors.Is(err, store.ErrExists), errors.Is(err, store.ErrConflict):
		return proto.Errf(proto.CodeConflict, "sub-shares: %v", err)
	case err != nil:
		return internal("sub-shares", err)
	}
	if err := s.freezeSenders(m, to); err != nil {
		return internal("sub-shares", err)
	}
	if reshareHook != nil && s.st.Senders(item, v, e) != nil {
		if err := reshareHook("frozen"); err != nil {
			return internal("sub-shares", err)
		}
	}
	return nil
}

// getSubShares serves a holder of the epoch in progress the frozen
// senders' sub-shares addressed to it. Before the freeze, for an epoch
// that is not in progress (abandoned or complete) and for anyone else:
// CodeNotFound.
func (s *Server) getSubShares(ss *session, body []byte) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalGetSubShares(body)
	if err != nil {
		return nil, malformed("get sub-shares", err)
	}
	_, to, ok := s.liveJob(r.ItemID, r.V, r.Epoch)
	if !ok || s.st.Senders(r.ItemID, r.V, r.Epoch) == nil {
		return nil, noJob("get sub-shares")
	}
	if _, holds := holderX(to, ss.id); !holds {
		return nil, noJob("get sub-shares")
	}
	subs, err := s.st.SubSharesFor(r.ItemID, r.V, r.Epoch, ss.id)
	if err != nil {
		return nil, internal("get sub-shares", err)
	}
	return proto.SubShareList{Signed: subs}.Marshal(), nil
}

// postShare stores the caller's derived record of the epoch in progress:
// the caller is its holder and signed it (items.VerifyShareRecord against
// the epoch's def), the senders are frozen and the record names exactly
// them (Senders = SendersHash(frozen), P2-14). When every holder has
// posted, the epoch completes (completeJob). A repeat of the caller's
// stored bytes succeeds.
func (s *Server) postShare(ss *session, body []byte, now time.Time) *proto.Error {
	b, err := proto.UnmarshalBlob(body, items.MaxSignedShare)
	if err != nil {
		return malformed("share", err)
	}
	sg, err := wire.UnmarshalSigned(b.Data)
	if err != nil {
		return malformed("share", err)
	}
	rec, err := items.UnmarshalShareRecord(sg.Body)
	if err != nil {
		return malformed("share", err)
	}
	m, to, ok := s.liveJob(rec.ItemID, rec.V, rec.Epoch)
	if !ok {
		return noJob("share")
	}
	frozen := s.st.Senders(rec.ItemID, rec.V, rec.Epoch)
	if frozen == nil {
		return proto.Errf(proto.CodeRefused, "share: the senders are not frozen yet")
	}
	if rec.Holder != ss.id {
		return proto.Errf(proto.CodeRefused, "share: a record is posted by its own holder")
	}
	if _, err := items.VerifyShareRecord(s.cur.TeamID, sg, to, s.cur.Members[ss.id].Public.Sign, [32]byte{}); err != nil {
		return itemErr(err, false)
	}
	if rec.Senders != items.SendersHash(frozen) {
		return proto.Errf(proto.CodeRefused, "share: the record does not name the frozen senders")
	}
	switch err := s.st.PutEpochShare(rec.ItemID, rec.V, rec.Epoch, ss.id, b.Data); {
	case errors.Is(err, store.ErrExists):
		return proto.Errf(proto.CodeConflict, "share: you posted another record for this epoch already")
	case err != nil:
		return internal("share", err)
	}
	if reshareHook != nil {
		if err := reshareHook("share-stored"); err != nil {
			return internal("share", err)
		}
	}
	if err := s.completeJob(m, to, now); err != nil {
		return internal("share", err)
	}
	return nil
}
