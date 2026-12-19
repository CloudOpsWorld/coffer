package server

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/knock"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Every op runs with s.mu held (handle), after the class check.

func malformed(what string, err error) *proto.Error {
	return proto.Errf(proto.CodeMalformed, "%s: %v", what, err)
}

func internal(what string, err error) *proto.Error {
	return proto.Errf(proto.CodeInternal, "%s: storage error", what)
}

// itemErr maps an items error to a protocol error. complete is the stored
// grant's Complete flag (false when there is none): ErrPending on a grant
// that was complete means the policy now needs more approvals than it has
// (P2-15), which is no grant; on any other, a grant still pending.
func itemErr(err error, complete bool) *proto.Error {
	code := proto.CodeRefused
	switch {
	case errors.Is(err, items.ErrPending) && complete:
		return proto.Errf(proto.CodeNoGrant, "the policy now needs more approvals than this grant has; re-request (%v)", err)
	case errors.Is(err, items.ErrPending):
		code = proto.CodePendingGrant
	case errors.Is(err, items.ErrApproverInGroup):
		return proto.Errf(proto.CodeSelfApproval, "an approver may not be in the grantee group")
	case errors.Is(err, items.ErrGroupNoApprovers):
		code = proto.CodeStuck
	case errors.Is(err, items.ErrNotInGroup):
		code = proto.CodeNotMember
	case errors.Is(err, items.ErrStuck):
		code = proto.CodeStuck
	case errors.Is(err, items.ErrDuplicateApprover):
		code = proto.CodeConflict
	case errors.Is(err, items.ErrMismatch):
		code = proto.CodeRefused
	case errors.Is(err, items.ErrEpochChanged):
		code = proto.CodeEpochChanged
	case errors.Is(err, items.ErrSelfApproval):
		code = proto.CodeSelfApproval
	case errors.Is(err, items.ErrExpired):
		code = proto.CodeExpired
	case errors.Is(err, items.ErrNoGrant):
		code = proto.CodeNoGrant
	case errors.Is(err, items.ErrCeiling):
		code = proto.CodeCeiling
	case errors.Is(err, items.ErrReasonRequired):
		code = proto.CodeReason
	case errors.Is(err, items.ErrNotMember):
		code = proto.CodeNotMember
	case errors.Is(err, items.ErrNotAdmin):
		code = proto.CodeNotAdmin
	case errors.Is(err, items.ErrNotImplemented):
		code = proto.CodeNotImplemented
	case errors.Is(err, items.ErrMalformed): // before ErrBadVersion, which may wrap it
		code = proto.CodeMalformed
	case errors.Is(err, items.ErrBadVersion):
		code = proto.CodeRefused // a version, share def, record or sub-share that does not check
	case errors.Is(err, items.ErrOpen):
		code = proto.CodeRefused
	}
	return proto.Errf(code, "%v", err)
}

// scopeAdmins is the admin set of a scope, teamlog.State.ScopeAdmins as a
// set: its scope admins plus the team admins, each a member (nil if the
// scope does not exist).
func (s *Server) scopeAdmins(scope string) map[[32]byte]bool {
	if _, ok := s.cur.Scopes[scope]; !ok {
		return nil
	}
	out := make(map[[32]byte]bool)
	for _, id := range s.cur.ScopeAdmins(scope) {
		out[id] = true
	}
	return out
}

// inScope reports whether id may see the scope's items: a member of it or
// one of its admins.
func (s *Server) inScope(id [32]byte, scope string) bool {
	if s.scopeAdmins(scope)[id] {
		return true
	}
	m, ok := s.cur.Members[id]
	if !ok {
		return false
	}
	for _, sc := range m.Scopes {
		if sc == scope {
			return true
		}
	}
	return false
}

// ---- log and heads ----

func (s *Server) appendLog(body []byte, now time.Time) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalAppendLog(body)
	if err != nil {
		return nil, malformed("append", err)
	}
	e, err := teamlog.UnmarshalEntry(r.Entry)
	if err != nil {
		return nil, malformed("append", err)
	}
	if !bytes.Equal(e.Marshal(), r.Entry) { // N5: the stored bytes are the received ones
		return nil, malformed("append", errors.New("entry not in canonical form"))
	}
	idx, perr := s.appendEntry(e, r.Entry, now)
	if perr != nil {
		return nil, perr
	}
	return proto.Index{Index: idx}.Marshal(), nil
}

// appendEntry appends e, whose canonical encoding is raw, if teamlog.Apply
// accepts it (AppendLog, and a co-signed pending entry), and returns its
// log index.
func (s *Server) appendEntry(e teamlog.Entry, raw []byte, now time.Time) (uint64, *proto.Error) {
	if s.cur == nil && e.Kind != teamlog.KindGenesis {
		return 0, proto.Errf(proto.CodeRefused, "append: the first entry must be the genesis")
	}
	// A pending entry whose proposal expired is not appended, whoever
	// gathered its signatures (R1: pending entries live 7 days).
	if p, err := s.st.PendingByID(teamlog.EntryHash(e.Kind, e.Body)); err == nil && !now.Before(pendingExpiry(p)) {
		return 0, proto.Errf(proto.CodeExpired, "append: the proposal expired")
	}
	// R43: a new key is admitted only through a live, used, uncancelled
	// invite, whoever gathered the signatures (propose and co-sign, or a
	// fully signed AppendLog). The genesis's founders are not admissions.
	if s.cur != nil && e.Kind == teamlog.KindMemberAdd {
		if _, perr := s.admissionInvite("append", e, now); perr != nil {
			return 0, perr
		}
	}
	ns, err := teamlog.Apply(s.cur, e)
	if err != nil {
		return 0, proto.Errf(proto.CodeRefused, "append: %v", err)
	}
	if s.cur == nil {
		isLog := false
		for _, n := range ns.Nodes {
			isLog = isLog || (n.Role == teamlog.RoleLog && wire.KeyID(n.Key) == s.nodeID)
		}
		if !isLog {
			return 0, proto.Errf(proto.CodeRefused, "append: the genesis does not list this server's key as the log node")
		}
	}
	// R17: at most one witness change per head span, and none before the
	// first head (whose span starts at genesis).
	var pubEpoch uint64
	if s.pub != nil {
		pubEpoch = s.pub.WitnessEpoch
	}
	if ns.WitnessEpoch > pubEpoch+1 || (s.pub == nil && ns.WitnessEpoch > 0) {
		return 0, proto.Errf(proto.CodeHeadPending, "append: a witness change waits for the next co-signed head")
	}
	// P2-9: no current version may lose the holders its complete epoch
	// needs before its re-share completes.
	if perr := s.reshareGate(ns); perr != nil {
		return 0, perr
	}
	// P6-16: the versions a key the entry takes out could open are
	// flagged, durably, before the entry is appended (a failure refuses
	// it; flags of an entry then not appended are harmless).
	if perr := s.storeFlags(s.removalFlags(s.cur, ns, now)); perr != nil {
		return 0, perr
	}
	if storeFail != nil && storeFail("append-log") {
		return 0, internal("append", errors.New("injected"))
	}
	idx, err := s.st.AppendLog(e)
	if err != nil {
		return 0, internal("append", err)
	}
	old := s.cur
	s.roles.Note(old, ns, e.Kind)
	s.cur = ns
	if old != nil && ns.WitnessEpoch != old.WitnessEpoch {
		s.hand = ns // the handover head covers exactly this (R31)
	}
	s.leaves = append(s.leaves, merkle.LeafHash(raw))
	if old != nil {
		// Only now that the entry is appended (F22): a demoted admin's
		// waiting alerts are taken back, then a tier the entry made stuck
		// is alerted to the scope's admins of the new state.
		if dropsAdmins(e.Kind) {
			s.dropDemotedAlerts(old, ns)
			s.dropIneligibleSettings()
		}
		s.alertStuck(old, ns)
	}
	// Every pending entry was built on the previous log head (its Header
	// binds Seq and Prev, R7): none can apply any more.
	for _, p := range s.st.Pending() {
		_ = s.st.DropPending(p.ID) // a leftover is stale and refused by Apply
	}
	s.noteMembers(ns)
	s.planReshare(now) // the admins or a policy may have changed (P2-13)
	// A removal from a group re-keys it, a deletion ends it: abandon the
	// attempts at an old rekey, revoke orphaned grants (P3-19) and drop a
	// deleted group's keys at once rather than at the next tick.
	switch e.Kind {
	case teamlog.KindGroupMembers, teamlog.KindGroupDelete, teamlog.KindMemberRemove:
		s.tickGroups(now)
	}
	if old != nil {
		admitted := false
		for id := range ns.Members {
			if _, was := old.Members[id]; !was {
				ch, _ := s.st.InviteAdmitted(id, now) // load retries a failed write
				admitted = admitted || ch
			}
		}
		if admitted {
			s.publishKeys(now)
		}
	}
	if old == nil {
		// Genesis: the team knock key replaces the bootstrap key (which
		// stays valid KnockGrace), sealed to the founders.
		if s.rotateKnock(now) != nil { // seals run after s.mu is released
			_ = s.scheduleRotation(now) // retried at the next tick; load rotates a pre-genesis key
		}
		s.st.ClearBootstrap()
	} else if lostKey(old, ns) { // a member or a witness left
		_ = s.scheduleRotation(now.Add(RemovalBatch)) // keeps an earlier time; load's check covers a lost record
	}
	if s.cand == nil || s.cand.state != s.target() { // a pending handover head keeps its co-signatures
		s.newCandidate(now)
	}
	s.refreshView()
	return idx, nil
}

func (s *Server) getLog(ss *session, body []byte) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalGetLog(body)
	if err != nil {
		return nil, malformed("get log", err)
	}
	lim := s.readCap(ss) // R31
	if lim < s.cur.Seq {
		r.To = min(r.To, lim) // any To past the cap answers the same: the log size stays hidden
	}
	if r.From >= r.To || r.To > lim {
		return nil, proto.Errf(proto.CodeNotFound, "get log: range outside the log")
	}
	// The store reads no entry past the frame budget (M3).
	to := min(r.To, r.From+proto.MaxLogBatch)
	es, err := s.st.LogRangeBudget(r.From, to, proto.MaxFrame-64)
	if err != nil {
		return nil, internal("get log", err)
	}
	var out proto.LogEntries
	for _, e := range es {
		out.Entries = append(out.Entries, e.Marshal())
	}
	return out.Marshal(), nil
}

// getProofs checks the request under s.mu and returns the proof work, to
// run after s.mu is released (M3). The work reads a snapshot of the
// leaves: they are append-only, and the snapshot's capacity ends at its
// length, so a later append never writes where it reads.
func (s *Server) getProofs(ss *session, body []byte) (func() ([]byte, *proto.Error), *proto.Error) {
	r, err := proto.UnmarshalGetProofs(body)
	if err != nil {
		return nil, malformed("get proofs", err)
	}
	if r.Size == 0 || r.Size > s.readCap(ss) || r.OldSize > r.Size { // R31
		return nil, proto.Errf(proto.CodeNotFound, "get proofs: size outside the log")
	}
	leaves := s.leaves[:r.Size:r.Size]
	return func() ([]byte, *proto.Error) { return proofs(r, leaves) }, nil
}

func proofs(r proto.GetProofs, leaves [][32]byte) ([]byte, *proto.Error) {
	if proofHook != nil {
		proofHook()
	}
	var err error
	var out proto.Proofs
	for _, i := range r.Indices {
		p, err := merkle.InclusionProof(i, leaves)
		if err != nil {
			return nil, proto.Errf(proto.CodeNotFound, "get proofs: index %d outside the tree", i)
		}
		out.Inclusion = append(out.Inclusion, p)
	}
	if r.OldSize > 0 {
		if out.Consistency, err = merkle.ConsistencyProof(r.OldSize, leaves); err != nil {
			return nil, proto.Errf(proto.CodeNotFound, "get proofs: %v", err)
		}
	}
	return out.Marshal(), nil
}

func (s *Server) coSign(ss *session, body []byte, now time.Time) ([]byte, *proto.Error) {
	b, err := proto.UnmarshalBlob(body, proto.MaxBodyCoSignSig)
	if err != nil {
		return nil, malformed("co-sign", err)
	}
	sig, err := wire.UnmarshalSigned(b.Data)
	if err != nil {
		return nil, malformed("co-sign", err)
	}
	if sig.Domain != teamlog.HeadDomain || sig.Signer != ss.id {
		return nil, proto.Errf(proto.CodeRefused, "co-sign: not a head signature by this witness")
	}
	if s.cand == nil || !bytes.Equal(sig.Body, s.cand.body) {
		return nil, proto.Errf(proto.CodeStale, "co-sign: not the current candidate head")
	}
	key, ok := s.witnessKeys()[ss.id]
	if !ok {
		return nil, proto.Errf(proto.CodeRefused, "co-sign: not a witness")
	}
	if err := sig.Verify(key); err != nil {
		return nil, proto.Errf(proto.CodeRefused, "co-sign: bad signature")
	}
	dup := false
	for _, w := range s.cand.ch.Witnesses {
		dup = dup || w.Signer == sig.Signer
	}
	if !dup {
		if len(s.cand.ch.Witnesses) >= proto.MaxWitnessSigs {
			return nil, proto.Errf(proto.CodeFull, "co-sign: too many signatures")
		}
		s.cand.ch.Witnesses = append(s.cand.ch.Witnesses, sig)
	}
	pub, err := s.tryPublish(now)
	if err != nil {
		return nil, internal("co-sign", err)
	}
	return proto.Published{Published: pub}.Marshal(), nil
}

func (s *Server) sync(ss *session, body []byte) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalSync(body)
	if err != nil {
		return nil, malformed("sync", err)
	}
	out := proto.SyncResp{LogSize: s.cur.Seq, Head: s.published}
	budget := proto.MaxFrame / 4
	for _, h := range s.handovers {
		if h.Head.Size <= r.SinceSize {
			continue
		}
		n := len(proto.MarshalCoSigned(h))
		if len(out.Handovers) >= proto.MaxHandovers || n > budget {
			break // the client syncs again from the last one
		}
		budget -= n
		out.Handovers = append(out.Handovers, h)
	}
	ms, err := s.st.Mailbox(ss.id, r.Cursor, proto.MaxMail, proto.MaxFrame/2)
	if err != nil {
		return nil, internal("sync", err)
	}
	out.Next = r.Cursor
	for _, m := range ms {
		out.Mail = append(out.Mail, proto.Mail{Seq: m.Seq, Kind: m.Kind, Body: m.Body})
		out.Next = m.Seq + 1
	}
	out.More = out.Next < s.st.MailNext(ss.id)
	return out.Marshal(), nil
}

// ---- versions ----

// putVersion stores a new version (storeVersion) and answers the chain
// index of its KindVersion record.
func (s *Server) putVersion(ss *session, body []byte, now time.Time) ([]byte, *proto.Error) {
	i, perr := s.storeVersion(ss, body, now)
	if perr != nil {
		return nil, perr
	}
	return proto.Index{Index: i}.Marshal(), nil
}

// storeVersion checks a PutVersion, records it in the chain (KindVersion:
// the author, the digest of the signed version, no body) and stores it; it
// returns the record's index. The record is written after every check and
// before the version is stored: a version whose record fails is refused
// and not stored (its edit mark is given back).
func (s *Server) storeVersion(ss *session, body []byte, now time.Time) (uint64, *proto.Error) {
	r, err := proto.UnmarshalPutVersion(body)
	if err != nil {
		return 0, malformed("put version", err)
	}
	sv, err := wire.UnmarshalSigned(r.Version)
	if err != nil {
		return 0, malformed("put version", err)
	}
	ver, err := items.UnmarshalVersion(sv.Body)
	if err != nil {
		return 0, malformed("put version", err)
	}
	if ver.Author != ss.id {
		return 0, proto.Errf(proto.CodeRefused, "put version: the author must upload it")
	}
	// N11: the stored current version is prev; creating needs the item id
	// unused in every scope (the store indexes items by id alone).
	var prev *items.Version
	curV := s.st.CurrentV(ver.ItemID)
	if curV > 0 {
		if cur, ok := s.currentVersion(ver.ItemID); ok && s.inScope(ss.id, cur.Scope) {
			// A non-admin's write of a decoy (an edit) is alerted as soon
			// as it names the item, before any check (C2, M5).
			s.noteDecoy(ss.id, ver.ItemID, "edit", now)
		}
	}
	if ver.V != curV+1 {
		// The current version's number goes only to who may write the
		// item (an admin of its scope): to anyone else the answer is the
		// same whether the item exists, in which scope, or is a decoy.
		if cur, ok := s.currentVersion(ver.ItemID); ok && s.isAdminOf(ss.id, cur.Scope) {
			return 0, proto.Errf(proto.CodeConflict, "put version: the current version is %d", curV)
		}
		return 0, proto.Errf(proto.CodeConflict, "put version: not the next version of the item")
	}
	if curV > 0 {
		stored, err := s.st.GetVersion(ver.ItemID, curV)
		if err != nil {
			return 0, internal("put version", err)
		}
		wipe(stored.W)
		ps, err := wire.UnmarshalSigned(stored.Signed)
		if err != nil {
			return 0, internal("put version", err)
		}
		pv, err := items.UnmarshalVersion(ps.Body)
		if err != nil {
			return 0, internal("put version", err)
		}
		prev = &pv
	}
	def, err := items.UnmarshalShareDef(r.Def)
	if err != nil {
		return 0, malformed("put version", err)
	}
	shares := make([]wire.Signed, len(r.Shares))
	holders := make(map[[32]byte][]byte, len(r.Shares))
	for i, b := range r.Shares {
		if shares[i], err = wire.UnmarshalSigned(b); err != nil {
			return 0, malformed("put version", err)
		}
		rec, err := items.UnmarshalShareRecord(shares[i].Body)
		if err != nil {
			return 0, malformed("put version", err)
		}
		holders[rec.Holder] = b
	}
	// N10: shares built for another admin set or another policy k get a
	// distinct retryable error, so a client whose state lags rebuilds.
	if _, ok := s.cur.Scopes[ver.Scope]; ok {
		admins := s.cur.ScopeAdmins(ver.Scope)
		same := len(admins) == len(def.Holders) && def.K == s.cur.Policy(ver.Scope, uint8(ver.Tier)).K
		for i := 0; same && i < len(admins); i++ {
			same = def.Holders[i].Key == admins[i]
		}
		if !same {
			return 0, proto.Errf(proto.CodeAdminSetChanged, "put version: the scope's admin set or policy changed; rebuild the shares")
		}
	}
	var editApps []wire.Signed
	var editGrant *store.Grant
	if r.EditGrant != ([16]byte{}) {
		g, err := s.st.Grant(r.EditGrant)
		if errors.Is(err, store.ErrNotFound) {
			return 0, proto.Errf(proto.CodeNoGrant, "put version: no such grant")
		}
		if err != nil {
			return 0, internal("put version", err)
		}
		switch {
		case g.Revoked:
			return 0, proto.Errf(proto.CodeRevoked, "put version: the edit grant is revoked")
		case g.EditUsed:
			return 0, proto.Errf(proto.CodeNoGrant, "put version: the edit grant was used")
		case !g.Complete:
			return 0, proto.Errf(proto.CodePendingGrant, "put version: the edit grant has fewer approvals than it needs")
		}
		apps, err := signedApprovals(g)
		if err != nil {
			return 0, internal("put version", err)
		}
		editApps, editGrant = apps, &g
	}
	acc, err := items.AcceptVersion(s.cur, sv, def, shares, prev, editApps, now)
	if err != nil {
		return 0, itemErr(err, editGrant != nil)
	}
	// A non-admin's edit grant is also bound to the def of the share epoch
	// its approvals name (items.CheckGrantDef).
	if editGrant != nil && prev != nil && !s.isAdminOf(ss.id, acc.Scope) {
		if perr := s.validGrantOn(*prev, editApps, now, true); perr != nil {
			return 0, perr
		}
	}
	if err := items.CheckW(acc, r.W); err != nil {
		return 0, malformed("put version", err)
	}
	// A one-time edit grant is marked used before the version is stored
	// and given back if the store write fails (final review m-3): a crash
	// between the two writes can cost the grantee the edit, never give it
	// a second one.
	marked := false
	if editGrant != nil && !s.isAdminOf(ss.id, acc.Scope) {
		if storeFail != nil && storeFail("mark-edit") {
			return 0, internal("put version", errors.New("injected"))
		}
		if err := s.st.MarkEditUsed(editGrant.ID); err != nil {
			return 0, internal("put version", err)
		}
		marked = true
	}
	ri, perr := s.record(chain.Record{Kind: chain.KindVersion, Actor: ss.id, Scope: acc.Scope, Item: acc.ItemID, V: acc.V,
		Digest: sha256.Sum256(r.Version)})
	if perr != nil {
		if marked {
			_ = s.st.UnmarkEditUsed(editGrant.ID)
		}
		return 0, perr
	}
	if storeFail != nil && storeFail("put-version") {
		err = fmt.Errorf("%w: injected", store.ErrNotWritten)
	} else {
		err = s.st.PutVersion(store.Version{TeamID: acc.TeamID, ItemID: acc.ItemID, V: acc.V, Signed: r.Version, W: r.W,
			Def: r.Def, Shares: holders}, curV)
		if err == nil && storeFail != nil && storeFail("put-version-written") {
			err = errors.New("injected after the version reached its place")
		}
	}
	// The edit is given back only when the store guarantees the version
	// was not written (ErrNotWritten: a conflict, or a failure before the
	// rename). After the rename the version may persist, so the edit
	// stays spent (fail closed); so does a failed give-back.
	if err != nil && marked && errors.Is(err, store.ErrNotWritten) {
		_ = s.st.UnmarkEditUsed(editGrant.ID)
	}
	if errors.Is(err, store.ErrConflict) {
		return 0, proto.Errf(proto.CodeConflict, "put version: the current version moved")
	}
	if err != nil {
		return 0, internal("put version", err)
	}
	// The new version supersedes prev: prev's job ends and its pending
	// grants can no longer complete.
	if err := s.indexItem(acc.ItemID); err != nil {
		s.logf("put version: job index: %v", err)
	}
	s.moveDecoy(acc.ItemID, acc.Scope) // a decoy mark follows its item's scope (T6-5)
	s.planReshare(now)
	s.dropStalePending(acc.ItemID, now)
	return ri, nil
}

// storeFail, when set and true for op, makes a store write fail (tests):
// of putVersion, "mark-edit" the edit mark, "put-version" the version
// write before anything is written, "put-version-written" after the
// version is in place; "append-log" appendEntry's AppendLog;
// "evict-alert" deliverAlert's eviction; and the chain records (record).
var storeFail func(op string) bool

func (s *Server) isAdminOf(id [32]byte, scope string) bool { return s.scopeAdmins(scope)[id] }

// getVersion serves version V of an item (0: the current one) to a member
// who may see its scope, with the chain index of its KindVersion record
// (P6-6: the client's receipt). A member's first fetch of a version is
// recorded (KindFetch, recordFetch) before the answer: it is what lets the
// member read that version record (canRead).
func (s *Server) getVersion(ss *session, body []byte, now time.Time) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalGetVersion(body)
	if err != nil {
		return nil, malformed("get version", err)
	}
	v := r.V
	if v == 0 {
		v = s.st.CurrentV(r.ItemID)
	}
	notFound := proto.Errf(proto.CodeNotFound, "get version: no such version")
	ver, err := s.st.GetVersion(r.ItemID, v)
	if err != nil {
		return nil, notFound
	}
	wipe(ver.W)
	sv, err := wire.UnmarshalSigned(ver.Signed)
	if err != nil {
		return nil, internal("get version", err)
	}
	body2, err := items.UnmarshalVersion(sv.Body)
	if err != nil {
		return nil, internal("get version", err)
	}
	if !s.inScope(ss.id, body2.Scope) {
		return nil, notFound
	}
	s.noteDecoy(ss.id, body2.ItemID, "version fetch", now) // first, whatever follows (C2)
	i, perr := s.versionRecord(body2.ItemID, body2.V, ver.Signed)
	if perr != nil {
		return nil, perr
	}
	if perr := s.recordFetch(ss.id, body2, ver.Signed); perr != nil {
		return nil, perr
	}
	return proto.VersionResp{Signed: ver.Signed, Chain: i}.Marshal(), nil
}

// recordFetch writes the KindFetch record of member's first fetch of
// version ver (signed, its signed version): Actor the member, the
// version's scope, item and number, Digest that of the signed version.
// A later fetch of the same version by the same member writes none, for
// every item alike (chainIndex.touched, rebuilt from the chain at load).
// A record that fails refuses the fetch (P6-4). Call with s.mu held.
//
// Bound (N3): one record and one touched entry (about 100 B in memory,
// kept for good) per (member, version) fetched, so at most members ×
// versions the members may read; a member fetching every old version of
// every item of its scopes reaches it. It needs a member's own
// authenticated requests and is linear in the data held, not an
// amplification; no rule watches fetch volume yet (a fetch-volume alert
// is out of this plan's scope; known limitations).
func (s *Server) recordFetch(member [32]byte, ver items.Version, signed []byte) *proto.Error {
	if s.chainIdx.touched[memberV{member, ver.ItemID, ver.V}]&touchFetched != 0 {
		return nil
	}
	_, perr := s.record(chain.Record{Kind: chain.KindFetch, Actor: member, Scope: ver.Scope, Item: ver.ItemID, V: ver.V,
		Digest: sha256.Sum256(signed)})
	return perr
}

// getShare serves the caller's own share record of a version (V 0: the
// current one) in its current complete epoch, with that epoch's def; the
// records of an epoch in progress or of a superseded one are never served
// (the store serves only the current epoch's). A caller who is not an
// admin of the scope now, or a version the caller cannot see, gets
// CodeNotFound.
func (s *Server) getShare(ss *session, body []byte) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalGetVersion(body)
	if err != nil {
		return nil, malformed("get share", err)
	}
	v := r.V
	if v == 0 {
		v = s.st.CurrentV(r.ItemID)
	}
	notFound := proto.Errf(proto.CodeNotFound, "get share: no share of yours for this version")
	ver, ok := s.versionBody(r.ItemID, v)
	if !ok || !s.isAdminOf(ss.id, ver.Scope) {
		return nil, notFound
	}
	epoch, err := s.st.ShareEpoch(r.ItemID, v)
	if err != nil {
		return nil, notFound
	}
	def, rec, err := s.st.ShareRecord(r.ItemID, v, epoch, ss.id)
	if err != nil {
		return nil, notFound
	}
	return proto.MyShare{Epoch: epoch, Def: def, Share: rec}.Marshal(), nil
}

// currentVersion is the decoded current version of item.
func (s *Server) currentVersion(item [16]byte) (items.Version, bool) {
	v := s.st.CurrentV(item)
	if v == 0 {
		return items.Version{}, false
	}
	return s.versionBody(item, v)
}

// validGrantOn is items.ValidGrant of apps for ver on the current state at
// t, bound with items.CheckGrantDef to the stored def of the share epoch
// its approvals were made under (all of one grant name one epoch): the K
// that sets the number of approvals needed is the definition's, never the
// approvals' claim. A complete grant therefore keeps working after a
// re-share (controller ruling), as long as its epoch's def is on record
// (the store keeps every complete epoch's def); an epoch that never
// completed is no grant (CodeNoGrant). New approvals are taken only at
// the current complete epoch (postApproval), and pending grants of an
// older epoch are dropped (pendingStale). complete is the stored
// grant's Complete flag (itemErr).
func (s *Server) validGrantOn(ver items.Version, apps []wire.Signed, t time.Time, complete bool) *proto.Error {
	_, perr := s.grantOn(ver, apps, t, false, complete)
	return perr
}

// grantOn is validGrantOn returning the grant, and with pending
// items.ValidPending instead of ValidGrant (a grant that may still lack
// approvals), with the same binding to the stored definition.
func (s *Server) grantOn(ver items.Version, apps []wire.Signed, t time.Time, pending, complete bool) (items.Grant, *proto.Error) {
	check := items.ValidGrant
	if pending {
		check = items.ValidPending
	}
	g, err := check(s.cur, ver, apps, t)
	if err != nil {
		return items.Grant{}, itemErr(err, complete)
	}
	defB, err := s.st.EpochDef(ver.ItemID, ver.V, g.Epoch)
	if errors.Is(err, store.ErrNotFound) {
		return items.Grant{}, proto.Errf(proto.CodeNoGrant, "grant: share epoch %d of this version is not on record", g.Epoch)
	}
	if err != nil {
		return items.Grant{}, internal("grant", err)
	}
	def, err := items.UnmarshalShareDef(defB)
	if err != nil {
		return items.Grant{}, internal("grant", err)
	}
	if err := items.CheckGrantDef(ver, def, g); err != nil {
		return items.Grant{}, itemErr(err, complete)
	}
	return g, nil
}

// epochHook, when set, overrides the current share epoch of a version
// (tests: SetEpochForTest).
var epochHook func(item [16]byte, v uint64) (uint32, bool)

// currentEpoch is the current complete share epoch of version v of item.
func (s *Server) currentEpoch(item [16]byte, v uint64) (uint32, error) {
	if epochHook != nil {
		if e, ok := epochHook(item, v); ok {
			return e, nil
		}
	}
	return s.st.ShareEpoch(item, v)
}

// pendingStale reports whether g is a pending grant that can no longer
// complete, and so counts as absent (P2-10, PF-10): older than
// PendingLife, past its earliest NotAfter, of a version that is no longer
// the item's current one, or of an epoch that is no longer its version's
// current one; a group grant also once its group is deleted or its rekey
// is no longer the group's (P3-10). A complete grant is never stale.
func (s *Server) pendingStale(g store.Grant, now time.Time) bool {
	if g.Complete {
		return false
	}
	if !now.Before(time.Unix(g.Created, 0).Add(PendingLife)) || now.Unix() >= g.NotAfter || s.st.CurrentV(g.ItemID) != g.V {
		return true
	}
	if g.Group != ([16]byte{}) {
		if grp, ok := s.cur.Group(g.Group); !ok || grp.Rekey != g.GroupRekey {
			return true
		}
	}
	e, err := s.currentEpoch(g.ItemID, g.V)
	return err != nil || e != g.Epoch
}

// signedApprovals decodes a stored grant's approvals.
func signedApprovals(g store.Grant) ([]wire.Signed, error) {
	out := make([]wire.Signed, 0, len(g.Approvals))
	for _, a := range g.Approvals {
		sa, err := wire.UnmarshalSigned(a.Signed)
		if err != nil {
			return nil, err
		}
		out = append(out, sa)
	}
	if len(out) == 0 {
		return nil, errors.New("a grant without approvals")
	}
	return out, nil
}

// decodeEnvelopes reads a stored envelope list (nil if it does not decode).
func decodeEnvelopes(b []byte) []items.Envelope {
	d := wire.NewDec(b, items.MaxEnvelopesSize)
	envs := items.DecodeEnvelopes(d, items.MaxEnvelopes)
	if d.Done() != nil {
		return nil
	}
	return envs
}

func (s *Server) versionBody(item [16]byte, v uint64) (items.Version, bool) {
	sv, err := s.st.GetVersion(item, v)
	if err != nil {
		return items.Version{}, false
	}
	wipe(sv.W)
	signed, err := wire.UnmarshalSigned(sv.Signed)
	if err != nil {
		return items.Version{}, false
	}
	ver, err := items.UnmarshalVersion(signed.Body)
	return ver, err == nil
}

// ---- requests and grants ----

// checkEnvelopes checks a reason's envelopes (R40a): none without a
// reason, and each addressed to a current member (count, size and unique
// recipients are checked by the decoder). The server cannot read them.
func (s *Server) checkEnvelopes(what string, reasonC []byte, envs []items.Envelope) *proto.Error {
	if len(reasonC) == 0 && len(envs) > 0 {
		return proto.Errf(proto.CodeMalformed, "%s: reason envelopes without a reason", what)
	}
	for _, e := range envs {
		if _, ok := s.cur.Members[e.To]; !ok {
			return proto.Errf(proto.CodeRefused, "%s: a reason envelope for someone who is not a member", what)
		}
	}
	return nil
}

func (s *Server) postRequest(ss *session, body []byte, now time.Time) *proto.Error {
	b, err := proto.UnmarshalReasoned(body, proto.MaxBodyPostRequest, items.MaxEnvelopes)
	if err != nil {
		return malformed("request", err)
	}
	sr, err := wire.UnmarshalSigned(b.Signed)
	if err != nil {
		return malformed("request", err)
	}
	req, err := items.VerifyRequest(s.cur, sr)
	if errors.Is(err, items.ErrNotInGroup) {
		return itemErr(err, false) // CodeNotMember (PF3-8)
	}
	if err != nil {
		return proto.Errf(proto.CodeRefused, "request: %v", err)
	}
	if req.Requester != ss.id {
		return proto.Errf(proto.CodeRefused, "request: not the requester")
	}
	if perr := s.checkEnvelopes("request", req.ReasonC, b.Envelopes); perr != nil {
		return perr
	}
	ver, ok := s.currentVersion(req.ItemID)
	if !ok || !s.inScope(ss.id, ver.Scope) {
		return proto.Errf(proto.CodeNotFound, "request: no such item")
	}
	// A decoy's request is alerted as soon as it names the item, before
	// any check that could refuse it (C2): however it is then answered.
	// The checks before this one do not depend on the item.
	s.noteDecoy(ss.id, req.ItemID, "request", now)
	// A group request names a live group (VerifyRequest) of the item's
	// scope, for a tier that has group grants (P3-1, P3-6).
	if req.Group != ([16]byte{}) {
		if grp, ok := s.cur.Group(req.Group); !ok || grp.Scope != ver.Scope {
			return proto.Errf(proto.CodeRefused, "request: the group is not of the item's scope")
		}
		if _, err := items.GroupKeyClass(ver.Tier); err != nil {
			return itemErr(err, false)
		}
	}
	// Rules 1 and 4 count the verified request before any capacity
	// refusal: a burst while the admins' mailboxes are full is still seen.
	// A repeat of the same request (id and digest) is counted once, and a
	// repeat of a stored one is no request after its own denials
	// (noteRequest).
	stored, _, serr := s.st.Request(req.RequestID)
	repeat := serr == nil && bytes.Equal(stored, b.Signed)
	s.noteRequest(ss.id, ver.Scope, req.ItemID, req.RequestID, sha256.Sum256(b.Signed), repeat, now)
	// At most maxHeldRequests of one member's requests wait in one
	// admin's mailbox (M4), and a full mailbox takes no request. The
	// admins who can take it are found before anything is stored or
	// recorded: a request none can take is refused and leaves no record.
	var to [][32]byte
	for id := range s.scopeAdmins(ver.Scope) {
		if s.st.HeldFrom(id, ss.id) >= s.maxHeldRequests || s.maxMailbox > 0 && s.st.MailCount(id) >= s.maxMailbox ||
			deliverFail != nil && deliverFail(id) {
			continue
		}
		to = append(to, id)
	}
	if len(to) == 0 {
		return proto.Errf(proto.CodeFull, "request: no admin mailbox accepted it (full, or too many of yours waiting)")
	}
	// The request is kept with every envelope (PendingLife, or until its
	// grant completes): a grant's first approval must name it, and
	// GetGrant shows it (P2-10).
	var envs wire.Enc
	items.EncodeEnvelopes(&envs, b.Envelopes)
	added, err := s.st.PutRequest(req.RequestID, b.Signed, envs.Out(), now.Unix())
	if err != nil {
		switch {
		case errors.Is(err, store.ErrExists):
			return proto.Errf(proto.CodeConflict, "request: request id in use")
		case errors.Is(err, store.ErrMemberRequests):
			return proto.Errf(proto.CodeFull, "request: you have %d requests waiting already; wait for them to be handled or expire", store.MaxRequestsPerMember)
		case errors.Is(err, store.ErrFull):
			return proto.Errf(proto.CodeFull, "request: too many requests waiting")
		}
		return internal("request", err)
	}
	// A newly stored request is recorded before any admin is sent it; a
	// repeat of a stored one is not recorded again. A request whose record
	// fails is not kept.
	if added {
		if _, perr := s.record(chain.Record{Kind: chain.KindRequest, Actor: ss.id, Subject: ss.id, Scope: ver.Scope, Item: req.ItemID,
			V: ver.V, Digest: sha256.Sum256(b.Signed), Body: recordBody(b.Signed)}); perr != nil {
			_ = s.st.DropRequest(req.RequestID)
			return perr
		}
	}
	delivered := 0
	for _, id := range to {
		// Each admin gets the request and only their own envelope.
		mail := proto.Reasoned{Signed: b.Signed, Envelopes: items.EnvelopeFor(b.Envelopes, id)}.Marshal()
		if _, err := s.st.DeliverFrom(id, ss.id, proto.MailRequest, mail, s.maxMailbox, false); err == nil {
			delivered++
		}
	}
	if delivered == 0 {
		// No admin holds it (a mailbox write failed): it is not kept (it
		// would take one of the member's stored requests for nothing). A
		// request stored by an earlier post of the same bytes stays.
		// Every refusal but I/O was checked before the record, so only
		// when every DeliverFrom fails on I/O does the request's record
		// stay with no request behind it (a stray record, accepted).
		if added {
			if err := s.st.DropRequest(req.RequestID); err != nil {
				return internal("request", err)
			}
		}
		return proto.Errf(proto.CodeFull, "request: no admin mailbox accepted it (full, or too many of yours waiting)")
	}
	return nil
}

// postApproval stores one admin's approval of a grant (P2-5, P2-10). The
// grant is pending until it holds the approvals it needs; the approval
// that completes it marks it complete and sends the grantee one MailGrant.
// The steps, after decoding:
//
//   - a repeat of a stored approval (same bytes) succeeds and re-runs the
//     completion check, so a crash between storing an approval and
//     completing the grant heals (M5); a different approval for a grant
//     that is complete already is refused: no second grant;
//   - a stale pending grant (pendingStale) counts as absent and is dropped;
//   - the tier must take approvals (items.CheckApprovable: CodeStuck);
//   - the approval's epoch must be the version's current complete one
//     (CodeEpochChanged), and the version the item's current one;
//   - a grant's first approval must name a stored request of the grantee
//     for the same item (CodeRefused);
//   - items.ValidPending over the stored approvals and the new one, bound
//     to the stored share definition (items.CheckGrantDef);
//   - for a group approval (groupApprovable): enough admins outside the
//     group (items.CheckGroupApprovable: CodeStuck), the group's current
//     rekey (CodeGroupChanged) and its complete key there
//     (CodeGroupKeyPending; another key: CodeGroupChanged), and the item
//     not a decoy (groupDecoyRefused: CodeNoGrant).
//
// A refused approval is never stored.
func (s *Server) postApproval(ss *session, body []byte, now time.Time) *proto.Error {
	b, err := proto.UnmarshalReasoned(body, proto.MaxBodyPostApproval, items.MaxEnvelopes)
	if err != nil {
		return malformed("approval", err)
	}
	sa, err := wire.UnmarshalSigned(b.Signed)
	if err != nil {
		return malformed("approval", err)
	}
	app, err := items.UnmarshalApproval(sa.Body)
	if err != nil {
		return malformed("approval", err)
	}
	if app.Approver != ss.id {
		return proto.Errf(proto.CodeRefused, "approval: not the approver")
	}
	if perr := s.checkEnvelopes("approval", app.ReasonC, b.Envelopes); perr != nil {
		return perr
	}
	g, err := s.st.Grant(app.GrantID)
	have := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return internal("approval", err)
	}
	if have && s.pendingStale(g, now) {
		if err := s.dropGrant(g.ID); err != nil {
			return internal("approval", err)
		}
		have = false
	}
	if have {
		for _, a := range g.Approvals {
			if bytes.Equal(a.Signed, b.Signed) {
				if g.Complete {
					return nil
				}
				// The heal of a crash between storing an approval and
				// completing, under the gates tick applies.
				if perr := s.readyToComplete(g, now); perr != nil {
					return perr
				}
				return s.completeGrant(g, now)
			}
		}
		if g.Complete {
			return proto.Errf(proto.CodeRefused, "approval: the request is granted already (a complete grant); another grant needs a new request")
		}
	}
	ver, ok := s.currentVersion(app.ItemID)
	if !ok {
		return proto.Errf(proto.CodeNotFound, "approval: no such item")
	}
	if err := items.CheckApprovable(s.cur, ver.Scope, ver.Tier); err != nil {
		return itemErr(err, false)
	}
	epoch, err := s.currentEpoch(ver.ItemID, ver.V)
	if err != nil {
		return internal("approval", err)
	}
	if app.Epoch != epoch {
		return itemErr(fmt.Errorf("%w: the approval names epoch %d, the current one is %d", items.ErrEpochChanged, app.Epoch, epoch), false)
	}
	if ver.V != app.V {
		return proto.Errf(proto.CodeConflict, "approval: the current version is %d", ver.V)
	}
	if app.NotAfter <= now.Unix() {
		return proto.Errf(proto.CodeExpired, "approval: already expired")
	}
	if !have {
		if perr := s.checkRequest(app, ver); perr != nil {
			return perr
		}
	}
	var apps []wire.Signed
	if have {
		if apps, err = signedApprovals(g); err != nil {
			return internal("approval", err)
		}
	}
	apps = append(apps, sa)
	// Every rule but the window's start is independent of time, so a
	// future window is checked at its start.
	at := now
	if app.NotBefore > now.Unix() {
		at = time.Unix(app.NotBefore, 0)
	}
	pg, perr := s.grantOn(ver, apps, at, true, false)
	if perr != nil {
		return perr
	}
	if app.Group != ([16]byte{}) {
		if perr := s.groupApprovable(ver, app, pg.Need); perr != nil {
			return perr
		}
	}
	// Every envelope (the scope's admins' too) is stored with the
	// approval; each reader gets only its own (GetGrant).
	var envs wire.Enc
	items.EncodeEnvelopes(&envs, b.Envelopes)
	meta := store.Grant{ItemID: app.ItemID, RequestID: app.RequestID, Grantee: app.Grantee, Group: app.Group, GroupRekey: app.GroupRekey,
		V: app.V, Epoch: app.Epoch, Scope: ver.Scope, NotAfter: pg.NotAfter, Created: now.Unix()}
	// The store's own refusals are checked first (an approver the grant
	// holds already, a new grant past the pending cap), so the store never
	// refuses an approval that was recorded but on an I/O error.
	for _, a := range apps[:len(apps)-1] {
		if a.Signer == ss.id {
			return proto.Errf(proto.CodeConflict, "approval: this admin approved the grant already")
		}
	}
	if !have && s.st.PendingFull() {
		return proto.Errf(proto.CodeFull, "approval: too many pending grants")
	}
	// The approval is recorded before it is stored, so no stored approval
	// lacks its record (a repeat of a stored one is not recorded again);
	// one whose record fails is refused and not stored. The record body is
	// the signed approval, never the envelopes.
	ai, perr := s.record(chain.Record{Kind: chain.KindApproval, Actor: ss.id, Subject: app.Grantee, Scope: ver.Scope, Item: app.ItemID,
		V: app.V, Grant: app.GrantID, Group: app.Group, Digest: sha256.Sum256(b.Signed), Body: recordBody(b.Signed)})
	if perr != nil {
		return perr
	}
	if _, err := s.st.AddApproval(app.GrantID, meta, store.StoredApproval{Signed: b.Signed, Envelopes: envs.Out()}); err != nil {
		switch {
		case errors.Is(err, store.ErrExists):
			return proto.Errf(proto.CodeConflict, "approval: this admin approved the grant already")
		case errors.Is(err, store.ErrFull):
			return proto.Errf(proto.CodeFull, "approval: too many pending grants")
		}
		return internal("approval", err)
	}
	// Approvers are admins of the scope: what a decoy alerts on is the
	// grantee (F4; a group grant's is its requester), when it is not one.
	// The approval's record is what re-derives it after a crash.
	s.noteDecoyAt(app.Grantee, app.ItemID, "approval", now.Unix(), ai)
	if storeFail != nil && storeFail("approval-stored") {
		return internal("approval", errors.New("injected after the approval was stored"))
	}
	if g, err = s.st.Grant(app.GrantID); err != nil {
		return internal("approval", err)
	}
	return s.completeGrant(g, now)
}

// completeGrant marks a stored pending grant complete if items.ValidGrant
// (bound to the stored definition) accepts its approvals, and tells the
// grantee with one MailGrant. A grant that still lacks approvals is left
// pending (nil). The notice is queued before the grant is marked, so a
// crash cannot leave a complete grant without one; tick drops a queued
// notice whose grant is not complete.
func (s *Server) completeGrant(g store.Grant, now time.Time) *proto.Error {
	if g.Complete {
		return nil
	}
	ver, ok := s.versionBody(g.ItemID, g.V)
	if !ok {
		return proto.Errf(proto.CodeNotFound, "approval: no such version")
	}
	apps, err := signedApprovals(g)
	if err != nil {
		return internal("approval", err)
	}
	first, err := items.UnmarshalApproval(apps[0].Body)
	if err != nil {
		return internal("approval", err)
	}
	at := now
	if first.NotBefore > now.Unix() {
		at = time.Unix(first.NotBefore, 0)
	}
	if perr := s.validGrantOn(ver, apps, at, false); perr != nil {
		if perr.Code == proto.CodePendingGrant {
			return nil // stored; waits for more approvals
		}
		return perr
	}
	// A group grant completes only at the group's current rekey and its
	// complete key there, as its approvals were taken (P3-10).
	if first.Group != ([16]byte{}) {
		if perr := s.groupKeyCurrent(first); perr != nil {
			return perr
		}
		// After the approvals: one posted again by a former admin is
		// refused as for any item (F-6).
		if perr := s.groupDecoyRefused(g.ItemID, first.Group); perr != nil {
			return perr
		}
	}
	// The requester alone is told, a group grant's too (P3-8): members
	// find it with GroupGrants.
	if err := s.st.QueueOut(g.Grantee, proto.MailGrant, g.ID, g.ID[:]); err != nil {
		if errors.Is(err, store.ErrFull) {
			return proto.Errf(proto.CodeFull, "approval: the grantee's notice queue is full")
		}
		return internal("approval", err)
	}
	// The completion is recorded before the grant is marked: one whose
	// record fails stays pending, and tick retries it (completeReady).
	if _, perr := s.record(chain.Record{Kind: chain.KindGrant, Actor: s.nodeID, Subject: g.Grantee, Scope: g.Scope, Item: g.ItemID,
		V: g.V, Grant: g.ID, Group: g.Group}); perr != nil {
		return perr
	}
	if err := s.st.MarkComplete(g.ID); err != nil {
		return internal("approval", err) // the queued notice waits for a retry to complete the grant
	}
	if s.deliver(g.Grantee, proto.MailGrant, g.ID[:]) == nil {
		s.st.DropOut(g.Grantee, proto.MailGrant, g.ID) // else tick retries
	}
	// The request is handled: it no longer takes one of the member's
	// stored requests (else it is pruned after PendingLife).
	_ = s.st.DropRequest(first.RequestID)
	return nil
}

// readyToComplete is the one gate in front of completeGrant for a stored
// pending grant, shared by tick (completeReady) and a repeated approval
// (postApproval): the grant is not stale (pendingStale, and the item's
// current version in the index is the grant's), and the tier takes
// approvals (items.CheckApprovable: CodeStuck). A grant that fails waits.
// A group grant of an item marked a decoy since is refused only by
// completeGrant, once its approvals are valid (F-6).
func (s *Server) readyToComplete(g store.Grant, now time.Time) *proto.Error {
	m := s.idx[g.ItemID]
	if m == nil || m.ver.V != g.V || s.pendingStale(g, now) {
		return proto.Errf(proto.CodeNotFound, "approval: no such grant")
	}
	if err := items.CheckApprovable(s.cur, m.ver.Scope, m.ver.Tier); err != nil {
		return itemErr(err, false)
	}
	return nil
}

// completeReady completes every pending grant that holds the approvals it
// needs already (final review I-2). That happens when the approval that
// completes a grant is stored but the completion does not finish: a crash
// right after AddApproval, or a full notice queue for the grantee
// (completeGrant's CodeFull). A real client cannot heal it by posting
// again: its approver's client refuses its own grant, the other admins'
// clients see it as granted already, and a fresh approval by the same
// admin is a duplicate. So tick and load retry the completion, with the
// checks postApproval applies to a new approval: the grant is not stale
// (pendingStale: the item's current version and complete epoch, within
// its life and NotAfter), the tier takes approvals (items.CheckApprovable:
// a stuck tier's grant waits) and completeGrant checks items.ValidGrant
// bound to the stored definition of the epoch. A grant with fewer
// approvals than max(policy k, the epoch's K) is skipped without reading
// its approvals. Failures are left for the next tick; only internal
// errors are logged.
//
// A grant whose approvals ValidGrant refuses on the current state (an
// approver who is no longer an admin of the scope, the commonest) cannot
// complete until the state changes: ValidGrant depends only on the state,
// the version, the approvals and the time, and the time only through the
// window (a future start is checked at its start; an end that passes
// makes the grant stale, and dropStaleGrants drops it). Such a grant is
// remembered with the log size, its version, share epoch, creation time
// and approval count (s.unready), and not read again until one of them
// changes. A dropped grant's mark goes with it (dropGrant), so one
// re-created under the same id (a re-share drops a stale one) is read
// afresh whatever its fields. A re-admitted approver makes it valid
// again, so it is never dropped for this. Internal errors, a full notice
// queue (CodeFull) and a version that could not be read (CodeNotFound:
// a store read, not ValidGrant) are retried at every tick, and so are a
// group key that is not complete (CodeGroupKeyPending) and a group that
// moved (CodeGroupChanged): a key completes with no log entry (PF3-5).
func (s *Server) completeReady(now time.Time) {
	pending := s.st.PendingGrants()
	live := make(map[[16]byte]bool, len(pending))
	for _, g := range pending {
		live[g.ID] = true
		m := s.idx[g.ItemID]
		if m == nil || s.readyToComplete(g, now) != nil {
			continue
		}
		if s.groupDecoyRefused(g.ItemID, g.Group) != nil {
			continue // not marked unready: an unmark changes no log size
		}
		if g.Count < max(int(s.cur.Policy(m.ver.Scope, uint8(m.ver.Tier)).K), int(m.def.K)) {
			continue
		}
		mark := s.unreadyMarkOf(g)
		if s.unready[g.ID] == mark {
			continue
		}
		if completeReadHook != nil {
			completeReadHook(g.ID)
		}
		full, err := s.st.Grant(g.ID)
		if err != nil {
			s.logf("grant %x: completion: %v", g.ID[:4], err)
			continue
		}
		perr := s.completeGrant(full, now)
		switch {
		case perr == nil:
			delete(s.unready, g.ID)
		case perr.Code == proto.CodeInternal:
			s.logf("grant %x: completion: %v", g.ID[:4], perr)
		case perr.Code != proto.CodeFull && perr.Code != proto.CodeNotFound &&
			perr.Code != proto.CodeGroupKeyPending && perr.Code != proto.CodeGroupChanged:
			if s.unready == nil {
				s.unready = make(map[[16]byte]unreadyMark)
			}
			s.unready[g.ID] = mark
		}
	}
	for id := range s.unready {
		if !live[id] {
			delete(s.unready, id)
		}
	}
}

// unreadyMark is when completeReady found a pending grant invalid: the
// log size of the state, and the grant's version, share epoch, creation
// time and approval count then, and for a group grant its group's latest
// complete rekey (proto.NoRekey when there is none; 0 for a personal
// grant), which changes with no log entry (PF3-5).
type unreadyMark struct {
	seq, v  uint64
	epoch   uint32
	gkey    uint32
	created int64
	count   int
}

func (s *Server) unreadyMarkOf(g store.Grant) unreadyMark {
	var gkey uint32
	if g.Group != ([16]byte{}) {
		gkey = proto.NoRekey
		if rec, err := s.st.LatestGroupKey(g.Group); err == nil {
			gkey = rec.Rekey
		}
	}
	return unreadyMark{seq: s.cur.Seq, v: g.V, epoch: g.Epoch, gkey: gkey, created: g.Created, count: g.Count}
}

// dropGrant drops a grant from the store and forgets its unready mark
// (s.mu held): a grant later stored under the same id is read afresh.
func (s *Server) dropGrant(id [16]byte) error {
	delete(s.unready, id)
	return s.st.DropGrant(id)
}

// completeReadHook, when set, is called each time completeReady reads a
// pending grant's approvals (tests count the reads).
var completeReadHook func(id [16]byte)

// checkRequest checks the request a grant's first approval answers: stored
// (PostRequest), still a valid request on the current state, by the
// grantee, with the approval's request id and item (P2-10). The request's
// group is the approval's (GrantIDFor does not bind it), and a group
// request's requester is a member of the group now (VerifyRequest:
// CodeNotMember) and its group of ver's scope (P3-6).
func (s *Server) checkRequest(app items.Approval, ver items.Version) *proto.Error {
	signed, _, err := s.st.Request(app.RequestID)
	if errors.Is(err, store.ErrNotFound) {
		return proto.Errf(proto.CodeRefused, "approval: no such request (the member must request again)")
	}
	if err != nil {
		return internal("approval", err)
	}
	sr, err := wire.UnmarshalSigned(signed)
	if err != nil {
		return internal("approval", err)
	}
	req, err := items.VerifyRequest(s.cur, sr)
	if errors.Is(err, items.ErrNotInGroup) {
		return itemErr(fmt.Errorf("approval: the request: %w", err), false) // CodeNotMember (PF3-8)
	}
	if err != nil {
		return proto.Errf(proto.CodeRefused, "approval: the request: %v", err)
	}
	if req.Requester != app.Grantee || req.RequestID != app.RequestID || req.ItemID != app.ItemID {
		return proto.Errf(proto.CodeRefused, "approval: the request is not the grantee's request for this item")
	}
	if req.Group != app.Group {
		return proto.Errf(proto.CodeRefused, "approval: the approval's group is not the request's")
	}
	if req.Group != ([16]byte{}) {
		if grp, ok := s.cur.Group(req.Group); !ok || grp.Scope != ver.Scope {
			return proto.Errf(proto.CodeRefused, "approval: the request's group is not of the item's scope")
		}
	}
	return nil
}

// getGrant serves a grant: a complete one to its grantee (for a group
// grant, to every current member of the group in its scope: holdsGrant),
// and a pending or complete one to the admins of its scope. Its request
// and approvals carry only the caller's envelope. Anyone else, and a stale
// pending grant, get CodeNotFound. A group grant whose group's latest
// complete rekey is above the grant's comes with its re-wraps at that
// rekey (RewrapRekey).
func (s *Server) getGrant(ss *session, body []byte, now time.Time) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalGrantID(body)
	if err != nil {
		return nil, malformed("get grant", err)
	}
	notFound := proto.Errf(proto.CodeNotFound, "get grant: no such grant")
	g, err := s.st.Grant(r.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound
	}
	if err != nil {
		return nil, internal("get grant", err)
	}
	if s.pendingStale(g, now) || !(s.isAdminOf(ss.id, g.Scope) || (g.Complete && s.holdsGrant(ss.id, g))) {
		return nil, notFound
	}
	apps, err := signedApprovals(g)
	if err != nil {
		return nil, internal("get grant", err)
	}
	first, err := items.UnmarshalApproval(apps[0].Body)
	if err != nil {
		return nil, internal("get grant", err)
	}
	// Need is set by the K of the grant's epoch's stored def (the
	// approvals' K if it is not on record); Senders is the frozen senders
	// of the grant's epoch (P2-17, PF-4).
	k := first.K
	if defB, err := s.st.EpochDef(g.ItemID, g.V, g.Epoch); err == nil {
		if def, err := items.UnmarshalShareDef(defB); err == nil {
			k = def.K
		}
	}
	v := proto.GrantView{ID: g.ID, Complete: g.Complete, Need: max(s.cur.Policy(g.Scope, uint8(first.Tier)).K, k),
		Senders: s.st.Senders(g.ItemID, g.V, g.Epoch)}
	if signed, envs, err := s.st.Request(first.RequestID); err == nil {
		v.Request = proto.Reasoned{Signed: signed, Envelopes: items.EnvelopeFor(decodeEnvelopes(envs), ss.id)}
	}
	for _, a := range g.Approvals {
		v.Approvals = append(v.Approvals, proto.Reasoned{Signed: a.Signed, Envelopes: items.EnvelopeFor(decodeEnvelopes(a.Envelopes), ss.id)})
	}
	if g.Group != ([16]byte{}) {
		if rec, err := s.st.LatestGroupKey(g.Group); err == nil && rec.Rekey > g.GroupRekey {
			rws, err := s.st.Rewraps(g.ID, rec.Rekey)
			switch {
			case err == nil && len(rws) > 0:
				v.RewrapRekey, v.Rewraps = rec.Rekey, rws
			case err != nil && !errors.Is(err, store.ErrNotFound):
				return nil, internal("get grant", err)
			}
		}
	}
	return v.Marshal(), nil
}

// pendingGrants lists the pending grants (summaries, PF-5) of the scopes
// the caller administers, oldest first, at most proto.MaxPendingGrants.
func (s *Server) pendingGrants(ss *session, now time.Time) []byte {
	var out proto.PendingGrantList
	for _, g := range s.st.PendingGrants() {
		if len(out.Grants) == proto.MaxPendingGrants {
			break
		}
		if s.pendingStale(g, now) || !s.isAdminOf(ss.id, g.Scope) {
			continue
		}
		out.Grants = append(out.Grants, proto.PendingGrant{ID: g.ID, RequestID: g.RequestID, ItemID: g.ItemID, V: g.V, Epoch: g.Epoch, Grantee: g.Grantee,
			Approvals: uint8(min(g.Count, 255)), NotAfter: g.NotAfter, Group: g.Group})
	}
	// The oldest are kept; the list is sent in grant id order (canonical).
	slices.SortFunc(out.Grants, func(a, b proto.PendingGrant) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	return out.Marshal()
}

// dropStaleGrants drops the pending grants that can no longer complete
// (pendingStale) and the requests older than PendingLife. Call with s.mu
// held (tick).
func (s *Server) dropStaleGrants(now time.Time) {
	for _, g := range s.st.PendingGrants() {
		if s.pendingStale(g, now) {
			_ = s.dropGrant(g.ID) // retried at the next tick
		}
	}
	_ = s.st.PruneRequests(now.Add(-PendingLife).Unix()) // retried at the next tick
}

func (s *Server) revoke(ss *session, body []byte) *proto.Error {
	r, err := proto.UnmarshalGrantID(body)
	if err != nil {
		return malformed("revoke", err)
	}
	g, err := s.st.Grant(r.ID)
	if err != nil {
		return proto.Errf(proto.CodeNotFound, "revoke: no such grant")
	}
	// The grantee is the requester, of a group grant too: other members
	// of the group may not revoke it, and a requester who has left the
	// group (or its scope) may not either, as it no longer holds the grant
	// (holdsGrant; final review M-4). The scope's admins always may.
	if (ss.id != g.Grantee || !s.holdsGrant(ss.id, g)) && !s.isAdminOf(ss.id, g.Scope) {
		return proto.Errf(proto.CodeNotAdmin, "revoke: only the scope's admins or the grantee while it holds the grant")
	}
	// A pending grant was never announced: revoking it drops it. The drop
	// is recorded as its revocation first; a pending grant gives no
	// access, so one whose record fails is left pending.
	if !g.Complete {
		if _, perr := s.record(revokeRecord(g, ss.id)); perr != nil {
			return perr
		}
		if err := s.dropGrant(r.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return internal("revoke", err)
		}
		return nil
	}
	return s.revokeGrant(g, ss.id)
}

// revokeRecord is the chain record of actor's revocation of g.
func revokeRecord(g store.Grant, actor [32]byte) chain.Record {
	return chain.Record{Kind: chain.KindRevoke, Actor: actor, Subject: g.Grantee, Scope: g.Scope, Item: g.ItemID, V: g.V, Grant: g.ID, Group: g.Group}
}

// revokeGrant revokes the complete grant g and tells its grantee (the
// requester of a group grant) with one MailRevoked. One notice per grant,
// however often it is revoked. It is queued before the revocation is
// stored, so a crash cannot lose it; tick drops a queued notice whose
// grant is not revoked. A grant that is not revoked yet is recorded in the
// chain as revoked by actor (the revoking member, or the server's node id
// for the server's own revocations, F26) before anything is stored: a
// record that cannot be written leaves the grant as it was (a member's
// revoke is answered CodeInternal; the server's revocations, P3-19 and
// orphans, are retried at the next tick). The grant cannot be used
// meanwhile either: a release needs its own record. Revoking a revoked
// grant again records nothing.
//
// The record is written before QueueOut and st.Revoke, so an I/O failure
// in either leaves a stray KindRevoke record while the grant stays live,
// and each retry (the member's, or the server's at every tick while the
// failure lasts) writes another one. That is the I/O-only trade-off of
// recording before the state change: the grant still cannot release W
// meanwhile, because a release needs its own record.
func (s *Server) revokeGrant(g store.Grant, actor [32]byte) *proto.Error {
	if !g.Revoked {
		if _, perr := s.record(revokeRecord(g, actor)); perr != nil {
			return perr
		}
		if err := s.st.QueueOut(g.Grantee, proto.MailRevoked, g.ID, g.ID[:]); err != nil && !errors.Is(err, store.ErrFull) {
			return internal("revoke", err)
		}
	}
	changed, err := s.st.Revoke(g.ID)
	if err != nil {
		return internal("revoke", err)
	}
	if changed && s.deliver(g.Grantee, proto.MailRevoked, g.ID[:]) == nil {
		s.st.DropOut(g.Grantee, proto.MailRevoked, g.ID) // else tick retries
	}
	return nil
}

// fetchW releases W of a grant's version, sealed to the caller (spec
// §6.3): the grantee of a personal grant, or a current member of a group
// grant's group and scope (holdsGrant, PF3-4: the releasing member is
// checked, not the requester). The use count (the group's one counter,
// P3-7), the release, which records the caller, and its chain record are
// written durably before the response exists, so a crash cannot leave an
// unrecorded release.
func (s *Server) fetchW(ss *session, body []byte, now time.Time) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalGrantID(body)
	if err != nil {
		return nil, malformed("fetch", err)
	}
	noGrant := proto.Errf(proto.CodeNoGrant, "fetch: no such grant")
	g, err := s.st.Grant(r.ID)
	if err != nil || !s.holdsGrant(ss.id, g) {
		return nil, noGrant // another member's grant looks like none
	}
	if g.Revoked {
		return nil, proto.Errf(proto.CodeRevoked, "fetch: grant revoked")
	}
	if !g.Complete {
		return nil, proto.Errf(proto.CodePendingGrant, "fetch: the grant has fewer approvals than it needs")
	}
	apps, err := signedApprovals(g)
	if err != nil {
		return nil, internal("fetch", err)
	}
	app, err := items.UnmarshalApproval(apps[0].Body)
	if err != nil || app.Grantee != g.Grantee || app.Group != g.Group || app.GrantID != r.ID {
		return nil, noGrant
	}
	// A grant covers one version: once a newer version is current, W of
	// the old one is no longer released (R41), even inside the window.
	// Checked before the use is counted, so a one-use grant is not spent.
	if cur := s.st.CurrentV(app.ItemID); cur != app.V {
		return nil, proto.Errf(proto.CodeSuperseded, "fetch: version %d is current, the grant covers version %d only", cur, app.V)
	}
	sv, err := s.st.GetVersion(app.ItemID, app.V)
	if err != nil {
		return nil, noGrant
	}
	defer wipe(sv.W)
	signed, err := wire.UnmarshalSigned(sv.Signed)
	if err != nil {
		return nil, internal("fetch", err)
	}
	ver, err := items.UnmarshalVersion(signed.Body)
	if err != nil {
		return nil, internal("fetch", err)
	}
	// An approver who joined the group since ends the grant for everyone
	// (P3-6): said plainly, so the member knows to request again.
	if g.Group != ([16]byte{}) && s.approverInGroup(apps, g.Group) {
		return nil, proto.Errf(proto.CodeNoGrant, "fetch: the grant no longer applies: one of its approvers joined the group; request again")
	}
	if perr := s.validGrantOn(ver, apps, now, g.Complete); perr != nil {
		return nil, perr
	}
	if app.Uses != 0 && g.Uses >= app.Uses { // 0: unlimited within the window (R33)
		return nil, proto.Errf(proto.CodeExhausted, "fetch: no uses left")
	}
	if err := s.st.RecordRelease(r.ID, ss.id, app.V, now); err != nil {
		if errors.Is(err, store.ErrRevoked) {
			return nil, proto.Errf(proto.CodeRevoked, "fetch: grant revoked")
		}
		return nil, internal("fetch", err)
	}
	// The release is in the chain before W is sealed: if the record
	// cannot be written, W is not sent and the use stays counted (fail
	// closed).
	ri, perr := s.record(chain.Record{Kind: chain.KindRelease, Actor: ss.id, Subject: ss.id, Scope: g.Scope, Item: app.ItemID,
		V: app.V, Grant: r.ID, Group: g.Group})
	if perr != nil {
		return nil, perr
	}
	// Rules 2 and 3, and the release history (detect.go); a decoy's
	// release is alerted (P6-13).
	nb, na := grantWindow(apps)
	s.noteRelease(ss.id, g, app.V, nb, na, now)
	// A decoy's release is alerted; ri re-derives it after a crash.
	s.noteDecoyAt(ss.id, app.ItemID, "release", now.Unix(), ri)
	m := s.cur.Members[ss.id] // a member: ValidGrant checked the grantee, holdsGrant a group's
	sealed, err := identity.SealTo(m.Public.Enc, proto.InfoW, sv.W)
	if err != nil {
		return nil, internal("fetch", err)
	}
	return proto.Sealed{N: app.V, Sealed: sealed}.Marshal(), nil
}

// ---- audit, invites, joins, knock key ----

// postAudit records a member's signed audit event in the chain (KindEvent,
// the event as its body, under the item, grant and version it names) and
// stores it (spec §11.1); it answers the record's index (P6-6: the
// client's receipt).
func (s *Server) postAudit(ss *session, body []byte) ([]byte, *proto.Error) {
	b, err := proto.UnmarshalBlob(body, proto.MaxAuditEvent)
	if err != nil {
		return nil, malformed("audit", err)
	}
	ev, err := wire.UnmarshalSigned(b.Data)
	if err != nil {
		return nil, malformed("audit", err)
	}
	if ev.Domain != proto.DomainAudit || ev.Signer != ss.id || ev.Verify(ss.pub) != nil {
		return nil, proto.Errf(proto.CodeRefused, "audit: not an audit event signed by this member")
	}
	// The quota is checked, then the event recorded, then stored: an event
	// whose record fails is not stored, so a retry neither stores it twice
	// nor spends the quota twice.
	full := proto.Errf(proto.CodeFull, "audit: quota reached")
	if !s.st.AuditFits(ss.id, len(b.Data), s.maxAuditBytes) {
		return nil, full
	}
	rec := chain.Record{Kind: chain.KindEvent, Actor: ss.id, Digest: sha256.Sum256(b.Data), Body: recordBody(b.Data)}
	if a, err := proto.UnmarshalAuditEvent(ev.Body); err == nil {
		rec.Item, rec.Grant, rec.V = s.corroborated(ss.id, a)
	}
	i, perr := s.record(rec)
	if perr != nil {
		return nil, perr
	}
	if err := s.st.AppendAudit(ss.id, b.Data, s.maxAuditBytes); err != nil {
		if errors.Is(err, store.ErrFull) {
			return nil, full
		}
		return nil, internal("audit", err)
	}
	return proto.Index{Index: i}.Marshal(), nil
}

// Events indexed by item (T11-7, T12-3, T12-5, T12-6): of one member's
// events on one item version, at most maxItemEvents are indexed under
// the item in any eventWindow (a sliding window: no burst of twice that
// across midnight), and at most maxItemEventsAll in all; the rest are
// indexed under the member only (chainIndex.overCap). Each record still
// names its item, grant and version, so a by-item report holds one
// proven row per page for each member and version past the caps: "K
// further events, in the by-member report" (proto.CappedRow). Each event
// is at most proto.MaxAuditEvent bytes (about 6 KB in a report, with the
// record's header and proof), so one member adds, per version it
// touched (versions are made by admins' edits), at most about 96 KB in
// a day and about 384 KB in all to the item's reports, below
// agent.MaxReportSize (1 114 112 bytes), and one row a page past that.
// Vars for tests.
var (
	maxItemEvents    uint16 = 16
	maxItemEventsAll uint16 = 64
	eventWindow             = 24 * time.Hour
)

// corroborated is the item, grant and version a member's audit event is
// recorded under (T11-1): an event names them on the member's own word,
// so they are kept only when the server can corroborate them: the grant
// it names is of that item and version and the member holds it
// (holdsGrant: its grantee, or a member of its group); or, with no grant
// named or one that does not, the member fetched or requested that
// version (touched). Otherwise all three are zero: the event is read by
// its author and the team admins by member, and a member cannot fill
// another item's reports with its claims. Past the per-version caps an
// event is indexed by member only (chainIndex.overCap): a member cannot
// flood the reports of an item it touched either. Call with s.mu held.
func (s *Server) corroborated(id [32]byte, a proto.AuditEvent) (item, grant [16]byte, v uint64) {
	if a.ItemID == ([16]byte{}) {
		return
	}
	if a.GrantID != ([16]byte{}) {
		if g, err := s.st.Grant(a.GrantID); err == nil && g.ItemID == a.ItemID && g.V == a.V && s.holdsGrant(id, g) {
			return a.ItemID, a.GrantID, a.V
		}
	}
	if s.chainIdx.touched[memberV{id, a.ItemID, a.V}] != 0 {
		return a.ItemID, [16]byte{}, a.V
	}
	return
}

// invite registers a one-time invite token under the inviting admin's
// signed approval (spec §9.2): a team admin, or an admin of the scope it
// names; for at most MaxInviteLife.
func (s *Server) invite(ss *session, body []byte, now time.Time) *proto.Error {
	r, err := proto.UnmarshalInvite(body)
	if err != nil {
		return malformed("invite", err)
	}
	defer wipe(r.Knock)
	sa, err := wire.UnmarshalSigned(r.Approval)
	if err != nil {
		return malformed("invite", err)
	}
	// N1: our own domain, signed by this session's key.
	if sa.Domain != proto.DomainInvite || sa.Signer != ss.id || sa.Verify(ss.pub) != nil {
		return proto.Errf(proto.CodeRefused, "invite: not an invite approval signed by this admin")
	}
	a, err := proto.UnmarshalInviteApproval(sa.Body)
	if err != nil {
		return malformed("invite", err)
	}
	switch {
	case a.TeamID != s.cur.TeamID:
		return proto.Errf(proto.CodeRefused, "invite: for another team")
	case a.Scope != "" && s.cur.Scopes[a.Scope] == nil:
		return proto.Errf(proto.CodeRefused, "invite: no such scope")
	case !s.cur.TeamAdmins[ss.id] && (a.Scope == "" || !s.cur.Scopes[a.Scope][ss.id]):
		return proto.Errf(proto.CodeNotAdmin, "invite: team admins, or admins of the scope invited to, only")
	case a.NotAfter <= now.Unix() || a.NotAfter > now.Add(MaxInviteLife).Unix():
		return proto.Errf(proto.CodeRefused, "invite: expiry must be within %v", MaxInviteLife)
	}
	if s.st.OpenInvites(now) >= MaxOpenInvites || s.st.LiveInviteKnocks(now, InviteKeyLife) >= MaxInviteKnocks {
		return proto.Errf(proto.CodeFull, "invite: too many open invites")
	}
	// Every invite whose knock key is live counts, used ones too: an
	// admin cannot cycle invites through its own joins to hold more keys.
	if s.st.LiveInviteKnocksBy(ss.id, now, InviteKeyLife) >= MaxInvitesPerInviter {
		return proto.Errf(proto.CodeFull, "invite: this admin has %d invites with a live knock key already", MaxInvitesPerInviter)
	}
	if err := s.st.PutInvite(a.TokenHash, a.NotAfter, ss.id, r.Approval, r.Knock, knock.KeyID(r.Knock)); err != nil {
		if errors.Is(err, store.ErrExists) {
			return proto.Errf(proto.CodeConflict, "invite: token in use")
		}
		return internal("invite", err)
	}
	s.publishKeys(now)
	s.refreshView()
	return nil
}

// inviteCancel deletes an invite and its knock key (R37), unused or used
// but not yet admitted, under a signed InviteCancel: by the admin who made
// it, a team admin, or an admin of the scope it names. Cancelling a used
// invite also stops its admission (final review I-2): pending admissions
// of its newcomer are dropped, and appendEntry refuses any later one
// unless the newcomer holds another live invite (R43).
func (s *Server) inviteCancel(ss *session, body []byte, now time.Time) *proto.Error {
	sc, err := wire.UnmarshalSigned(body)
	if err != nil {
		return malformed("invite cancel", err)
	}
	// N1: our own domain, signed by this session's key.
	if sc.Domain != proto.DomainInviteCancel || sc.Signer != ss.id || sc.Verify(ss.pub) != nil {
		return proto.Errf(proto.CodeRefused, "invite cancel: not a cancel request signed by this member")
	}
	c, err := proto.UnmarshalInviteCancel(sc.Body)
	if err != nil {
		return malformed("invite cancel", err)
	}
	if c.TeamID != s.cur.TeamID {
		return proto.Errf(proto.CodeRefused, "invite cancel: for another team")
	}
	rec, err := s.st.Invite(c.TokenHash)
	if errors.Is(err, store.ErrNotFound) {
		return proto.Errf(proto.CodeNotFound, "invite cancel: no such invite")
	}
	if err != nil {
		return internal("invite cancel", err)
	}
	scope := ""
	if sa, err := wire.UnmarshalSigned(rec.Approval); err == nil {
		if a, err := proto.UnmarshalInviteApproval(sa.Body); err == nil {
			scope = a.Scope
		}
	}
	if rec.Inviter != ss.id && !s.cur.TeamAdmins[ss.id] && (scope == "" || !s.cur.Scopes[scope][ss.id]) {
		return proto.Errf(proto.CodeNotAdmin, "invite cancel: the inviting admin, team admins, or admins of the invite's scope only")
	}
	if rec.AdmittedAt != 0 {
		return proto.Errf(proto.CodeRefused, "invite cancel: the newcomer is a member already (remove the member instead)")
	}
	if err := s.st.CancelInvite(c.TokenHash); err != nil {
		return internal("invite cancel", err)
	}
	if rec.Used {
		for _, p := range s.st.Pending() {
			var m teamlog.MemberAdd
			if e, err := teamlog.UnmarshalEntry(p.Entry); err == nil && e.Kind == teamlog.KindMemberAdd &&
				m.Unmarshal(e.Body) == nil && wire.KeyID(m.Member.Sign) == rec.Joiner {
				_ = s.st.DropPending(p.ID) // a leftover is refused by appendEntry anyway (R43)
			}
		}
	}
	s.publishKeys(now)
	s.refreshView()
	return nil
}

// retireInviteKey ends an admitted member's invite key once the member
// reaches the server with another knock key: it holds the team's then
// (fetched over its first member session, N13). Retiring at the fetch
// itself could strand the member if the response were lost. Call with
// s.mu held.
func (s *Server) retireInviteKey(ss *session, now time.Time) {
	if ss.knockID == ([32]byte{}) {
		return
	}
	if done, err := s.st.RetireInviteOf(ss.id, ss.knockID); err == nil && done {
		s.publishKeys(now)
	}
}

func (s *Server) joinRequest(ss *session, body []byte, now time.Time) *proto.Error {
	r, err := proto.UnmarshalJoinRequest(body)
	if err != nil {
		return malformed("join", err)
	}
	pub, err := identity.UnmarshalPublic(r.Public)
	if err != nil || !pub.Valid() {
		return malformed("join", errors.New("bad identity"))
	}
	if wire.KeyID(pub.Sign) != ss.id {
		return proto.Errf(proto.CodeRefused, "join: the identity is not this connection's key")
	}
	h := sha256.Sum256(r.Token[:])
	claim := proto.JoinClaim{TeamID: s.cur.TeamID, TokenHash: h, Public: r.Public, Name: r.Name}.Marshal()
	if (wire.Signed{Alg: wire.AlgEd25519, Signer: ss.id, Domain: proto.DomainJoin, Body: claim, Sig: r.Sig}).Verify(pub.Sign) != nil {
		return proto.Errf(proto.CodeRefused, "join: the request is not signed by the newcomer for this invite")
	}
	switch err := s.st.InviteValid(h, now); {
	case errors.Is(err, store.ErrNotFound):
		return proto.Errf(proto.CodeNotFound, "join: unknown or used invite")
	case errors.Is(err, store.ErrExpired):
		return proto.Errf(proto.CodeExpired, "join: invite expired")
	case err != nil:
		return internal("join", err)
	}
	approval, err := s.st.InviteApproval(h)
	if err != nil {
		return internal("join", err)
	}
	// The admins who can admit get it: the team admins and, for an invite
	// naming a scope, that scope's admins. The invite is used only once at
	// least one of them holds the request (critical mail: never refused at
	// the cap).
	to := maps.Clone(s.cur.TeamAdmins)
	if sa, err := wire.UnmarshalSigned(approval); err == nil {
		if a, err := proto.UnmarshalInviteApproval(sa.Body); err == nil && a.Scope != "" {
			maps.Copy(to, s.cur.Scopes[a.Scope])
		}
	}
	j := proto.Join{Public: r.Public, Name: r.Name, Time: now.Unix(), Invite: approval, Sig: r.Sig}.Marshal()
	// The token is used before any mail goes out (one request per token
	// whatever happens), and given back if no admin received it.
	switch err := s.st.UseInvite(h, now, ss.id); {
	case errors.Is(err, store.ErrNotFound):
		return proto.Errf(proto.CodeNotFound, "join: unknown or used invite")
	case errors.Is(err, store.ErrExpired):
		return proto.Errf(proto.CodeExpired, "join: invite expired")
	case err != nil:
		return internal("join", err)
	}
	delivered := 0
	for id, ok := range to {
		if ok && s.deliver(id, proto.MailJoin, j) == nil {
			delivered++
		}
	}
	if delivered == 0 {
		if err := s.st.UnuseInvite(h); err != nil {
			return internal("join", err)
		}
		return proto.Errf(proto.CodeUnavailable, "join: no admin received it; the invite is still valid, retry")
	}
	s.publishKeys(now)
	s.refreshView()
	return nil
}

func (s *Server) knockKey(ss *session) ([]byte, *proto.Error) {
	k := s.knock[len(s.knock)-1]
	if !s.isMember(ss.id) {
		// A witness: it has no encryption key in the log, so the key goes
		// in the clear inside this TLS session (never to a mailbox). A
		// current witness gets it, and so does an outgoing one until the
		// handover head covering its removal is published (R30: its
		// co-signature is needed, and the removal's rotation must not lock
		// it out and leave the team stuck). After that it is a stranger,
		// refused at TLS.
		if _, ok := s.witnessKeys()[ss.id]; !ok {
			return nil, proto.Errf(proto.CodeRefused, "knock key: not a witness")
		}
		return proto.WitnessKnock{Created: k.Created, Key: k.Key}.Marshal(), nil
	}
	sealed, err := identity.SealTo(s.cur.Members[ss.id].Public.Enc, proto.InfoKnock, k.Key)
	if err != nil {
		return nil, internal("knock key", err)
	}
	return proto.Sealed{N: uint64(k.Created), Sealed: sealed}.Marshal(), nil
}

// mailAck deletes the caller's own mailbox items below the cursor (R27).
func (s *Server) mailAck(ss *session, body []byte) *proto.Error {
	r, err := proto.UnmarshalMailAck(body)
	if err != nil {
		return malformed("mail ack", err)
	}
	if err := s.st.Ack(ss.id, r.UpTo); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return proto.Errf(proto.CodeRefused, "mail ack: past the last item")
		}
		return internal("mail ack", err)
	}
	return nil
}

// alarm takes a witness's signed alarm (spec §9.3: a witness that sees a
// rule broken alarms every team admin) and delivers it, unchanged, to
// every team admin's mailbox as critical mail. The server cannot forge or
// alter it (the witness's signature); it can only withhold it, which the
// witness's own log and exit status cover. At most MaxHeldAlarms per
// witness wait in one admin's mailbox.
func (s *Server) alarm(ss *session, body []byte) *proto.Error {
	b, err := proto.UnmarshalBlob(body, proto.MaxBodyAlarm)
	if err != nil {
		return malformed("alarm", err)
	}
	sig, err := wire.UnmarshalSigned(b.Data)
	if err != nil {
		return malformed("alarm", err)
	}
	key, ok := s.witnessKeys()[ss.id]
	if !ok || sig.Domain != proto.DomainAlarm || sig.Signer != ss.id || sig.Verify(key) != nil {
		return proto.Errf(proto.CodeRefused, "alarm: not an alarm signed by this witness")
	}
	a, err := proto.UnmarshalAlarm(sig.Body)
	if err != nil {
		return malformed("alarm", err)
	}
	if a.TeamID != s.cur.TeamID {
		return proto.Errf(proto.CodeRefused, "alarm: for another team")
	}
	delivered := 0
	for admin := range s.cur.TeamAdmins {
		if s.st.HeldFrom(admin, ss.id) >= MaxHeldAlarms {
			continue
		}
		if _, err := s.st.DeliverFrom(admin, ss.id, proto.MailAlarm, b.Data, s.maxMailbox, true); err != nil {
			return internal("alarm", err)
		}
		delivered++
	}
	if delivered == 0 {
		return proto.Errf(proto.CodeFull, "alarm: this witness's alarms are already waiting")
	}
	return nil
}
