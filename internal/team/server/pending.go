package server

import (
	"bytes"
	"errors"
	"slices"
	"time"

	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Pending log entries (R1, spec §9.1). An admin proposes an entry signed
// by itself alone; the server keeps it apart from the log for PendingLife;
// other admins co-sign it, one at a time, and the server appends the entry
// with their signatures once teamlog.Apply accepts it (PF3-1: an entry
// whose rule needs more than 2 signers stays pending, collecting them).
// The server decides nothing itself: Apply's rules do, at each co-sign,
// against the state then.
const (
	// PendingLife is how long a proposal waits for its co-signature.
	PendingLife = 7 * 24 * time.Hour
	// MaxPending caps the pending entries; MaxPendingPerProposer one
	// admin's share of them.
	MaxPending            = proto.MaxPendingList
	MaxPendingPerProposer = 8
)

func pendingExpiry(p store.PendingEntry) time.Time {
	return time.Unix(p.Created, 0).Add(PendingLife)
}

// isAdmin reports whether id is a team admin or a scope admin of any scope.
func (s *Server) isAdmin(id [32]byte) bool {
	if s.cur.TeamAdmins[id] {
		return true
	}
	for _, sa := range s.cur.Scopes {
		if sa[id] {
			return true
		}
	}
	return false
}

// livePending returns the pending entries still in their life. Expired
// ones stay stored, as tombstones, until the next append drops every
// pending entry (they are stale then): while the log has not moved, the
// fully signed entry of an expired proposal is refused by appendEntry,
// whether or not anyone listed the pending entries in between. Call with
// s.mu held.
func (s *Server) livePending(now time.Time) (live []store.PendingEntry, stored int) {
	all := s.st.Pending()
	for _, p := range all {
		if now.Before(pendingExpiry(p)) {
			live = append(live, p)
		}
	}
	return live, len(all)
}

// maxPendingStored caps the pending entries kept, tombstones included.
const maxPendingStored = 4 * MaxPending

func (s *Server) propose(ss *session, body []byte, now time.Time) ([]byte, *proto.Error) {
	b, err := proto.UnmarshalBlob(body, proto.MaxPendingEntry)
	if err != nil {
		return nil, malformed("propose", err)
	}
	e, err := teamlog.UnmarshalEntry(b.Data)
	if err != nil {
		return nil, malformed("propose", err)
	}
	if !bytes.Equal(e.Marshal(), b.Data) {
		return nil, malformed("propose", errors.New("entry not in canonical form"))
	}
	if !s.isAdmin(ss.id) {
		return nil, proto.Errf(proto.CodeNotAdmin, "propose: admins only")
	}
	if e.Kind == teamlog.KindGenesis || !e.Kind.Known() {
		return nil, proto.Errf(proto.CodeRefused, "propose: not a kind that can be proposed")
	}
	// A change only security keys could allow (the emergency stop, P6-1)
	// is never kept pending: Apply would refuse it however many sign.
	if err := teamlog.CheckProposal(s.cur, e.Kind, e.Body); errors.Is(err, teamlog.ErrNeedsKeyCheck) {
		return nil, proto.Errf(proto.CodeRefused, "propose: %v", err)
	}
	h, err := teamlog.BodyHeader(e.Body)
	if err != nil {
		return nil, malformed("propose", err)
	}
	switch {
	case h.TeamID != s.cur.TeamID:
		return nil, proto.Errf(proto.CodeRefused, "propose: for another team")
	case h.Proposer != ss.id:
		return nil, proto.Errf(proto.CodeRefused, "propose: the proposer must send it")
	case h.Seq != s.cur.Seq || h.Prev != s.cur.LastHash:
		return nil, proto.Errf(proto.CodeEntryStale, "propose: the log moved; rebuild the entry")
	case len(e.Sigs) != 1 || e.Sigs[0].Signer != ss.id:
		return nil, proto.Errf(proto.CodeRefused, "propose: exactly one signature, the proposer's")
	}
	sig := e.Sigs[0]
	sig.Domain, sig.Body = e.Kind.Domain(), e.Body // implied by the compact form (R14)
	if sig.Verify(ss.pub) != nil {
		return nil, proto.Errf(proto.CodeRefused, "propose: bad signature")
	}
	// An admission of a new key needs its live, used, uncancelled invite
	// (R43), and is proposed within PendingLife of the join request, so it
	// completes while the newcomer's invite key is live (InviteKeyLife).
	if e.Kind == teamlog.KindMemberAdd {
		rec, perr := s.admissionInvite("propose", e, now)
		if perr != nil {
			return nil, perr
		}
		if rec != nil && !now.Before(time.Unix(rec.UsedAt, 0).Add(PendingLife)) {
			return nil, proto.Errf(proto.CodeExpired, "propose: the newcomer's join request is older than %v; a new invite is needed", PendingLife)
		}
	}
	id := teamlog.EntryHash(e.Kind, e.Body)
	all, stored := s.livePending(now)
	mine := 0
	for _, p := range all {
		if p.Proposer == ss.id {
			mine++
		}
	}
	if len(all) >= MaxPending || mine >= MaxPendingPerProposer || stored >= maxPendingStored {
		return nil, proto.Errf(proto.CodeFull, "propose: too many pending entries")
	}
	err = s.st.PutPending(store.PendingEntry{ID: id, Proposer: ss.id, Entry: b.Data, Created: now.Unix()})
	if errors.Is(err, store.ErrExists) {
		return nil, proto.Errf(proto.CodeConflict, "propose: already pending")
	}
	if err != nil {
		return nil, internal("propose", err)
	}
	return proto.Hash{H: id}.Marshal(), nil
}

// admissionInvite checks a KindMemberAdd entry e against ruling R43:
// every admission of a key that is not yet a member comes through a live,
// used, uncancelled invite. It returns that invite's record (nil for an
// existing member joining another scope, or an undecodable body, which
// teamlog.Apply refuses). Call with s.mu held and s.cur set.
func (s *Server) admissionInvite(what string, e teamlog.Entry, now time.Time) (*store.InviteRecord, *proto.Error) {
	var m teamlog.MemberAdd
	if m.Unmarshal(e.Body) != nil {
		return nil, nil
	}
	id := wire.KeyID(m.Member.Sign)
	if _, ok := s.cur.Members[id]; ok {
		return nil, nil
	}
	rec, err := s.st.InviteOf(id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, proto.Errf(proto.CodeRefused, "%s: the newcomer has no used invite (never sent, or cancelled); a new invite is needed", what)
	case err != nil:
		return nil, internal(what, err)
	case rec.AdmittedAt != 0:
		return nil, proto.Errf(proto.CodeRefused, "%s: the newcomer's invite was used for an earlier admission; a new invite is needed", what)
	case !now.Before(time.Unix(rec.UsedAt, 0).Add(InviteKeyLife.BeforeAdmit)):
		return nil, proto.Errf(proto.CodeExpired, "%s: the newcomer's invite lapsed (join request older than %v); a new invite is needed", what, InviteKeyLife.BeforeAdmit)
	}
	return &rec, nil
}

// pending lists the entries still waiting, to admins only. Entries built
// on an earlier log head are dropped when the log moves (appendEntry).
func (s *Server) pending(ss *session, now time.Time) ([]byte, *proto.Error) {
	if !s.isAdmin(ss.id) {
		return nil, proto.Errf(proto.CodeNotAdmin, "pending: admins only")
	}
	var out proto.PendingList
	live, _ := s.livePending(now)
	for _, p := range live {
		if len(out.Entries) >= proto.MaxPendingList {
			break
		}
		out.Entries = append(out.Entries, proto.Pending{Entry: p.Entry, Created: p.Created, Expires: pendingExpiry(p).Unix()})
	}
	return out.Marshal(), nil
}

// coSignEntry adds the caller's signature to a pending entry (PF3-1). If
// teamlog.Apply then accepts it, the entry is appended; if Apply's only
// objection is too few signers (a *teamlog.SigsError) and every other
// rule of the entry passes (teamlog.CheckProposal), the entry is kept
// pending with the new signature and the answer says how many it has of
// how many it needs. Any other refusal is final, as before.
func (s *Server) coSignEntry(ss *session, body []byte, now time.Time) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalCoSignEntry(body)
	if err != nil {
		return nil, malformed("co-sign entry", err)
	}
	p, err := s.st.PendingByID(r.ID)
	if err != nil {
		return nil, proto.Errf(proto.CodeNotFound, "co-sign entry: no such pending entry (expired, or the log moved)")
	}
	if !now.Before(pendingExpiry(p)) { // kept as a tombstone (livePending)
		return nil, proto.Errf(proto.CodeExpired, "co-sign entry: the proposal expired")
	}
	e, err := teamlog.UnmarshalEntry(p.Entry)
	if err != nil {
		return nil, internal("co-sign entry", err)
	}
	sig := wire.Signed{Alg: wire.AlgEd25519, Signer: ss.id, Domain: e.Kind.Domain(), Body: e.Body, Sig: r.Sig}
	switch {
	case ss.id == p.Proposer:
		return nil, proto.Errf(proto.CodeSameSigner, "co-sign entry: the proposer cannot co-sign its own entry")
	case slices.ContainsFunc(e.Sigs, func(x wire.Signed) bool { return x.Signer == ss.id }):
		return nil, proto.Errf(proto.CodeSameSigner, "co-sign entry: you have co-signed this entry already")
	case len(e.Sigs) >= teamlog.MaxSigs:
		return nil, proto.Errf(proto.CodeRefused, "co-sign entry: the entry holds %d signatures, the most an entry can carry, "+
			"and its rule still refuses it", len(e.Sigs))
	case sig.Verify(ss.pub) != nil:
		return nil, proto.Errf(proto.CodeRefused, "co-sign entry: bad signature")
	}
	if h, err := teamlog.BodyHeader(e.Body); err != nil || h.Seq != s.cur.Seq || h.Prev != s.cur.LastHash {
		_ = s.st.DropPending(p.ID)
		return nil, proto.Errf(proto.CodeEntryStale, "co-sign entry: the log moved; propose it again")
	}
	e.Sigs = append(e.Sigs, sig)
	slices.SortFunc(e.Sigs, func(a, b wire.Signed) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
	raw := e.Marshal()
	var se *teamlog.SigsError
	// Deliberate double Apply: this one only tells a shortfall from a final refusal; appendEntry re-runs every gate (R43, witness epoch, reshareGate).
	if _, err := teamlog.Apply(s.cur, e); errors.As(err, &se) && se.Have < se.Need {
		// Too few signers so far, and nothing else wrong with them: the
		// rest of the entry's rules must pass too, or it is refused now
		// rather than collecting signatures it can never use.
		if err := teamlog.CheckProposal(s.cur, e.Kind, e.Body); err != nil {
			return nil, proto.Errf(proto.CodeRefused, "co-sign entry: %v", err)
		}
		if len(raw) > proto.MaxPendingEntry {
			return nil, proto.Errf(proto.CodeRefused, "co-sign entry: the entry with your signature is over %d bytes", proto.MaxPendingEntry)
		}
		if err := s.st.UpdatePending(p.ID, raw); err != nil {
			return nil, internal("co-sign entry", err)
		}
		return proto.CoSignResult{Have: uint8(se.Have), Need: uint8(se.Need)}.Marshal(), nil
	}
	idx, perr := s.appendEntry(e, raw, now)
	if perr != nil {
		return nil, perr
	}
	n := uint8(len(e.Sigs))
	return proto.CoSignResult{Index: idx, Have: n, Need: n}.Marshal(), nil
}

// listItems answers ListItems: the current version of every item in a
// scope the caller is in or administers, by ascending id, with the K of
// the version's epoch 0 from the job index (BornK; 0, unknown, if the
// index lacks the version). A decoy (P6-13) is listed only to the admins
// of its scope, with Decoy set; for anyone else it is left out as an item
// of another scope is, so the flag never reaches a member.
func (s *Server) listItems(ss *session, body []byte) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalListItems(body)
	if err != nil {
		return nil, malformed("list items", err)
	}
	var out proto.ItemList
	for _, id := range s.st.Items() {
		if bytes.Compare(id[:], r.After[:]) <= 0 {
			continue
		}
		ver, ok := s.currentVersion(id)
		if !ok || !s.inScope(ss.id, ver.Scope) {
			continue
		}
		decoy := s.isDecoy(id)
		if decoy && !s.isAdminOf(ss.id, ver.Scope) {
			continue
		}
		if len(out.Items) >= proto.MaxItemList {
			out.More = true
			break
		}
		info := proto.ItemInfo{ItemID: id, Scope: ver.Scope, V: ver.V, Tier: uint8(ver.Tier), Author: ver.Author, Decoy: decoy}
		if m := s.idx[id]; m != nil && m.ver.V == ver.V {
			info.BornK = m.bornK
		}
		out.Items = append(out.Items, info)
	}
	return out.Marshal(), nil
}
