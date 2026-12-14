package server

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"time"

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

// itemErr maps an items error to a protocol error.
func itemErr(err error) *proto.Error {
	code := proto.CodeRefused
	switch {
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
	case errors.Is(err, items.ErrMalformed):
		code = proto.CodeMalformed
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
	return s.appendEntry(e, r.Entry, now)
}

// appendEntry appends e, whose canonical encoding is raw, if teamlog.Apply
// accepts it (AppendLog, and a co-signed pending entry).
func (s *Server) appendEntry(e teamlog.Entry, raw []byte, now time.Time) ([]byte, *proto.Error) {
	if s.cur == nil && e.Kind != teamlog.KindGenesis {
		return nil, proto.Errf(proto.CodeRefused, "append: the first entry must be the genesis")
	}
	// A pending entry whose proposal expired is not appended, whoever
	// gathered its signatures (R1: pending entries live 7 days).
	if p, err := s.st.PendingByID(teamlog.EntryHash(e.Kind, e.Body)); err == nil && !now.Before(pendingExpiry(p)) {
		return nil, proto.Errf(proto.CodeExpired, "append: the proposal expired")
	}
	// R43: a new key is admitted only through a live, used, uncancelled
	// invite, whoever gathered the signatures (propose and co-sign, or a
	// fully signed AppendLog). The genesis's founders are not admissions.
	if s.cur != nil && e.Kind == teamlog.KindMemberAdd {
		if _, perr := s.admissionInvite("append", e, now); perr != nil {
			return nil, perr
		}
	}
	ns, err := teamlog.Apply(s.cur, e)
	if err != nil {
		return nil, proto.Errf(proto.CodeRefused, "append: %v", err)
	}
	if s.cur == nil {
		isLog := false
		for _, n := range ns.Nodes {
			isLog = isLog || (n.Role == teamlog.RoleLog && wire.KeyID(n.Key) == s.nodeID)
		}
		if !isLog {
			return nil, proto.Errf(proto.CodeRefused, "append: the genesis does not list this server's key as the log node")
		}
	}
	// R17: at most one witness change per head span, and none before the
	// first head (whose span starts at genesis).
	var pubEpoch uint64
	if s.pub != nil {
		pubEpoch = s.pub.WitnessEpoch
	}
	if ns.WitnessEpoch > pubEpoch+1 || (s.pub == nil && ns.WitnessEpoch > 0) {
		return nil, proto.Errf(proto.CodeHeadPending, "append: a witness change waits for the next co-signed head")
	}
	idx, err := s.st.AppendLog(e)
	if err != nil {
		return nil, internal("append", err)
	}
	old := s.cur
	s.cur = ns
	if old != nil && ns.WitnessEpoch != old.WitnessEpoch {
		s.hand = ns // the handover head covers exactly this (R31)
	}
	s.leaves = append(s.leaves, merkle.LeafHash(raw))
	// Every pending entry was built on the previous log head (its Header
	// binds Seq and Prev, R7): none can apply any more.
	for _, p := range s.st.Pending() {
		_ = s.st.DropPending(p.ID) // a leftover is stale and refused by Apply
	}
	s.noteMembers(ns)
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
	return proto.Index{Index: idx}.Marshal(), nil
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

func (s *Server) putVersion(ss *session, body []byte, now time.Time) *proto.Error {
	r, err := proto.UnmarshalPutVersion(body)
	if err != nil {
		return malformed("put version", err)
	}
	sv, err := wire.UnmarshalSigned(r.Version)
	if err != nil {
		return malformed("put version", err)
	}
	ver, err := items.UnmarshalVersion(sv.Body)
	if err != nil {
		return malformed("put version", err)
	}
	if ver.Author != ss.id {
		return proto.Errf(proto.CodeRefused, "put version: the author must upload it")
	}
	// N11: the stored current version is prev; creating needs the item id
	// unused in every scope (the store indexes items by id alone).
	var prev *items.Version
	curV := s.st.CurrentV(ver.ItemID)
	if ver.V != curV+1 {
		return proto.Errf(proto.CodeConflict, "put version: the current version is %d", curV)
	}
	if curV > 0 {
		stored, err := s.st.GetVersion(ver.ItemID, curV)
		if err != nil {
			return internal("put version", err)
		}
		wipe(stored.W)
		ps, err := wire.UnmarshalSigned(stored.Signed)
		if err != nil {
			return internal("put version", err)
		}
		pv, err := items.UnmarshalVersion(ps.Body)
		if err != nil {
			return internal("put version", err)
		}
		prev = &pv
	}
	def, err := items.UnmarshalShareDef(r.Def)
	if err != nil {
		return malformed("put version", err)
	}
	shares := make([]wire.Signed, len(r.Shares))
	holders := make(map[[32]byte][]byte, len(r.Shares))
	for i, b := range r.Shares {
		if shares[i], err = wire.UnmarshalSigned(b); err != nil {
			return malformed("put version", err)
		}
		rec, err := items.UnmarshalShareRecord(shares[i].Body)
		if err != nil {
			return malformed("put version", err)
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
			return proto.Errf(proto.CodeAdminSetChanged, "put version: the scope's admin set or policy changed; rebuild the shares")
		}
	}
	var editApps []wire.Signed
	var editGrant *store.Grant
	if r.EditGrant != ([16]byte{}) {
		g, err := s.st.Grant(r.EditGrant)
		if errors.Is(err, store.ErrNotFound) {
			return proto.Errf(proto.CodeNoGrant, "put version: no such grant")
		}
		if err != nil {
			return internal("put version", err)
		}
		switch {
		case g.Revoked:
			return proto.Errf(proto.CodeRevoked, "put version: the edit grant is revoked")
		case g.EditUsed:
			return proto.Errf(proto.CodeNoGrant, "put version: the edit grant was used")
		}
		sa, err := wire.UnmarshalSigned(g.Approval)
		if err != nil {
			return internal("put version", err)
		}
		editApps, editGrant = []wire.Signed{sa}, &g
	}
	acc, err := items.AcceptVersion(s.cur, sv, def, shares, prev, editApps, now)
	if err != nil {
		return itemErr(err)
	}
	// A non-admin's edit grant is also bound to prev's stored share
	// definition (items.CheckGrantDef).
	if editGrant != nil && prev != nil && !s.isAdminOf(ss.id, acc.Scope) {
		if perr := s.validGrantOn(*prev, editApps, now); perr != nil {
			return perr
		}
	}
	if err := items.CheckW(acc, r.W); err != nil {
		return malformed("put version", err)
	}
	// A one-time edit grant is marked used before the version is stored
	// and given back if the store write fails (final review m-3): a crash
	// between the two writes can cost the grantee the edit, never give it
	// a second one.
	marked := false
	if editGrant != nil && !s.isAdminOf(ss.id, acc.Scope) {
		if storeFail != nil && storeFail("mark-edit") {
			return internal("put version", errors.New("injected"))
		}
		if err := s.st.MarkEditUsed(editGrant.ID); err != nil {
			return internal("put version", err)
		}
		marked = true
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
		return proto.Errf(proto.CodeConflict, "put version: the current version moved")
	}
	if err != nil {
		return internal("put version", err)
	}
	return nil
}

// storeFail, when set and true for op, makes a store write of putVersion
// fail (tests): "mark-edit" the edit mark, "put-version" the version write
// before anything is written, "put-version-written" after the version is
// in place.
var storeFail func(op string) bool

func (s *Server) isAdminOf(id [32]byte, scope string) bool { return s.scopeAdmins(scope)[id] }

func (s *Server) getVersion(ss *session, body []byte) ([]byte, *proto.Error) {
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
	return proto.Blob{Data: ver.Signed}.Marshal(), nil
}

// getShare serves the caller's own share record of a version (V 0: the
// current one) in its current complete epoch, with that epoch's def. Any
// other caller, or a version the caller cannot see, gets CodeNotFound.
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
	if !ok || !s.inScope(ss.id, ver.Scope) {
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
// t, bound with items.CheckGrantDef to the stored share definition of
// ver's epoch: the K that sets the number of approvals needed is the
// definition's, never the approvals' claim.
func (s *Server) validGrantOn(ver items.Version, apps []wire.Signed, t time.Time) *proto.Error {
	g, err := items.ValidGrant(s.cur, ver, apps, t)
	if err != nil {
		return itemErr(err)
	}
	sv, err := s.st.GetVersion(ver.ItemID, ver.V)
	if err != nil {
		return proto.Errf(proto.CodeNoGrant, "grant: no such version")
	}
	wipe(sv.W)
	def, err := items.UnmarshalShareDef(sv.Def)
	if err != nil {
		return internal("grant", err)
	}
	if err := items.CheckGrantDef(ver, def, g); err != nil {
		return itemErr(err)
	}
	return nil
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

func (s *Server) postRequest(ss *session, body []byte) *proto.Error {
	b, err := proto.UnmarshalReasoned(body, proto.MaxBodyPostRequest, items.MaxEnvelopes)
	if err != nil {
		return malformed("request", err)
	}
	sr, err := wire.UnmarshalSigned(b.Signed)
	if err != nil {
		return malformed("request", err)
	}
	req, err := items.VerifyRequest(s.cur, sr)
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
	// At most maxHeldRequests of one member's requests wait in one
	// admin's mailbox (M4).
	delivered := 0
	for id := range s.scopeAdmins(ver.Scope) {
		if s.st.HeldFrom(id, ss.id) >= s.maxHeldRequests {
			continue
		}
		if deliverFail == nil || !deliverFail(id) {
			// Each admin gets the request and only their own envelope.
			mail := proto.Reasoned{Signed: b.Signed, Envelopes: items.EnvelopeFor(b.Envelopes, id)}.Marshal()
			if _, err := s.st.DeliverFrom(id, ss.id, proto.MailRequest, mail, s.maxMailbox, false); err == nil {
				delivered++
			}
		}
	}
	if delivered == 0 {
		return proto.Errf(proto.CodeFull, "request: no admin mailbox accepted it (full, or too many of yours waiting)")
	}
	return nil
}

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
	// A retry of a stored approval (same bytes) succeeds: its notice is
	// delivered or queued already (M5).
	if g, err := s.st.Grant(app.GrantID); err == nil {
		if bytes.Equal(g.Approval, b.Signed) {
			return nil
		}
		return proto.Errf(proto.CodeConflict, "approval: grant id in use")
	}
	ver, ok := s.currentVersion(app.ItemID)
	if !ok {
		return proto.Errf(proto.CodeNotFound, "approval: no such item")
	}
	if ver.V != app.V {
		return proto.Errf(proto.CodeConflict, "approval: the current version is %d", ver.V)
	}
	if app.NotAfter <= now.Unix() {
		return proto.Errf(proto.CodeExpired, "approval: already expired")
	}
	// Every rule but the window's start is independent of time, so a
	// future window is checked at its start.
	at := now
	if app.NotBefore > now.Unix() {
		at = time.Unix(app.NotBefore, 0)
	}
	if perr := s.validGrantOn(ver, []wire.Signed{sa}, at); perr != nil {
		return perr
	}
	if s.st.MailCount(app.Grantee) >= s.maxMailbox {
		return proto.Errf(proto.CodeFull, "approval: the grantee's mailbox is full")
	}
	// The notice is queued before the grant is stored, so a crash cannot
	// leave a grant without one; tick drops a queued notice whose grant
	// was never stored.
	// The grantee's notice carries only the grantee's envelope; every
	// envelope (the scope's admins' too) is stored with the grant.
	notice := proto.Reasoned{Signed: b.Signed, Envelopes: items.EnvelopeFor(b.Envelopes, app.Grantee)}.Marshal()
	var envs wire.Enc
	items.EncodeEnvelopes(&envs, b.Envelopes)
	if err := s.st.QueueOut(app.Grantee, proto.MailApproval, app.GrantID, notice); err != nil {
		if errors.Is(err, store.ErrFull) {
			return proto.Errf(proto.CodeFull, "approval: the grantee's notice queue is full")
		}
		return internal("approval", err)
	}
	err = s.st.PutApproval(store.Grant{ID: app.GrantID, ItemID: app.ItemID, Grantee: app.Grantee, Approval: b.Signed, Envelopes: envs.Out()})
	if err != nil {
		s.st.DropOut(app.Grantee, proto.MailApproval, app.GrantID)
		if errors.Is(err, store.ErrExists) {
			return proto.Errf(proto.CodeConflict, "approval: grant id in use")
		}
		return internal("approval", err)
	}
	if s.deliver(app.Grantee, proto.MailApproval, notice) == nil {
		s.st.DropOut(app.Grantee, proto.MailApproval, app.GrantID) // else tick retries
	}
	return nil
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
	sa, err := wire.UnmarshalSigned(g.Approval)
	if err != nil {
		return internal("revoke", err)
	}
	app, err := items.UnmarshalApproval(sa.Body)
	if err != nil {
		return internal("revoke", err)
	}
	if ss.id != app.Grantee && !s.isAdminOf(ss.id, app.Scope) {
		return proto.Errf(proto.CodeNotAdmin, "revoke: only the scope's admins or the grantee")
	}
	// One notice per grant, however often it is revoked. It is queued
	// before the revocation is stored, so a crash cannot lose it; tick
	// drops a queued notice whose grant is not revoked.
	if !g.Revoked {
		if err := s.st.QueueOut(app.Grantee, proto.MailRevoked, r.ID, r.ID[:]); err != nil && !errors.Is(err, store.ErrFull) {
			return internal("revoke", err)
		}
	}
	changed, err := s.st.Revoke(r.ID)
	if err != nil {
		return internal("revoke", err)
	}
	if changed && s.deliver(app.Grantee, proto.MailRevoked, r.ID[:]) == nil {
		s.st.DropOut(app.Grantee, proto.MailRevoked, r.ID) // else tick retries
	}
	return nil
}

// fetchW releases W of a grant's version, sealed to the grantee (spec
// §6.3). The use count and the release are recorded durably before the
// response exists, so a crash cannot leave an unrecorded release.
func (s *Server) fetchW(ss *session, body []byte, now time.Time) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalGrantID(body)
	if err != nil {
		return nil, malformed("fetch", err)
	}
	noGrant := proto.Errf(proto.CodeNoGrant, "fetch: no such grant")
	g, err := s.st.Grant(r.ID)
	if err != nil || g.Grantee != ss.id {
		return nil, noGrant // another member's grant looks like none
	}
	if g.Revoked {
		return nil, proto.Errf(proto.CodeRevoked, "fetch: grant revoked")
	}
	sa, err := wire.UnmarshalSigned(g.Approval)
	if err != nil {
		return nil, internal("fetch", err)
	}
	app, err := items.UnmarshalApproval(sa.Body)
	if err != nil || app.Grantee != ss.id || app.GrantID != r.ID {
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
	if perr := s.validGrantOn(ver, []wire.Signed{sa}, now); perr != nil {
		return nil, perr
	}
	if app.Uses != 0 && g.Uses >= app.Uses { // 0: unlimited within the window (R33)
		return nil, proto.Errf(proto.CodeExhausted, "fetch: no uses left")
	}
	m := s.cur.Members[ss.id] // a member: ValidGrant checked the grantee
	sealed, err := identity.SealTo(m.Public.Enc, proto.InfoW, sv.W)
	if err != nil {
		return nil, internal("fetch", err)
	}
	if err := s.st.RecordRelease(r.ID, ss.id, app.V, now); err != nil {
		if errors.Is(err, store.ErrRevoked) {
			return nil, proto.Errf(proto.CodeRevoked, "fetch: grant revoked")
		}
		return nil, internal("fetch", err)
	}
	return proto.Sealed{N: app.V, Sealed: sealed}.Marshal(), nil
}

// ---- audit, invites, joins, knock key ----

func (s *Server) postAudit(ss *session, body []byte) *proto.Error {
	b, err := proto.UnmarshalBlob(body, proto.MaxAuditEvent)
	if err != nil {
		return malformed("audit", err)
	}
	ev, err := wire.UnmarshalSigned(b.Data)
	if err != nil {
		return malformed("audit", err)
	}
	if ev.Domain != proto.DomainAudit || ev.Signer != ss.id || ev.Verify(ss.pub) != nil {
		return proto.Errf(proto.CodeRefused, "audit: not an audit event signed by this member")
	}
	if err := s.st.AppendAudit(ss.id, b.Data, s.maxAuditBytes); err != nil {
		if errors.Is(err, store.ErrFull) {
			return proto.Errf(proto.CodeFull, "audit: quota reached")
		}
		return internal("audit", err)
	}
	return nil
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
