package server

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// ---- groups (plan 3: P3-6 to P3-11, PF3-4, PF3-5) ----
//
// A group grant answers a request a member signed for its group; its
// approvals seal each share to the group key at the group's current
// rekey. The server mails only the requester (P3-8): members list their
// groups' grant ids (TypeGroupGrants), read a grant (GetGrant) and fetch
// W sealed to themselves (FetchW), each checked against the server's
// current state, so a member removed from the group or the scope is
// refused at once, before any re-key.

// GroupGrantsPage is the most ids one GroupGrants response carries. It is
// a variable so that tests can page with fewer; a value above
// proto.MaxGroupGrants counts as proto.MaxGroupGrants, one below 1 as 1.
var GroupGrantsPage = proto.MaxGroupGrants

// GroupKeyLife is how long a re-key attempt may stay incomplete before
// tick abandons it with its wraps and re-wraps (P3-9).
const GroupKeyLife = time.Hour

// groupJobsCap and wrapMissingCap are the most jobs one GroupJobs response
// carries and the most members one wrap job lists (P3-13). They are
// variables so that tests can reach the caps with few groups and members.
var (
	groupJobsCap   = proto.MaxGroupJobs
	wrapMissingCap = proto.MaxWrapBatch
)

// memberOfScope reports whether id is a member of scope (Member.Scopes; an
// admin role alone does not count), as a group member must be (P3-3).
func (s *Server) memberOfScope(id [32]byte, scope string) bool {
	m, ok := s.cur.Members[id]
	return ok && slices.Contains(m.Scopes, scope)
}

// holdsGrant reports whether id may use the grant g now: the grantee of a
// personal grant; for a group grant, a current member of the grant's
// scope and of its live group in s.cur (PF3-4: the requester need not
// still be one, and a removed member is refused at once).
func (s *Server) holdsGrant(id [32]byte, g store.Grant) bool {
	if g.Group == ([16]byte{}) {
		return g.Grantee == id
	}
	return s.memberOfScope(id, g.Scope) && s.cur.InGroup(g.Group, id)
}

// currentGroupKey is the complete key at the group's current Rekey in
// s.cur, with its record: CodeGroupKeyPending when that rekey has no
// complete key yet (P3-10), CodeNoGrant for a group that is not live. The
// record is the one the store froze at that rekey (P3-9); it is decoded
// and bound to the team, group, rekey, class (ClassMember: top is not
// implemented, P3-1) and stored hash, not re-verified: any
// removal of its generator raised the group's Rekey.
func (s *Server) currentGroupKey(group [16]byte) (store.GroupKeyRec, groupkey.Key, *proto.Error) {
	grp, ok := s.cur.Group(group)
	if !ok {
		return store.GroupKeyRec{}, groupkey.Key{}, proto.Errf(proto.CodeNoGrant, "group %x is not a live group", group[:4])
	}
	rec, err := s.st.GroupKey(group, grp.Rekey)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !rec.Complete) {
		return store.GroupKeyRec{}, groupkey.Key{}, proto.Errf(proto.CodeGroupKeyPending,
			"group %x: the key at rekey %d is not complete yet; approve when its members' agents have made it", group[:4], grp.Rekey)
	}
	if err != nil {
		return store.GroupKeyRec{}, groupkey.Key{}, internal("group key", err)
	}
	k, err := s.storedKey(group, rec)
	if err != nil {
		return store.GroupKeyRec{}, groupkey.Key{}, internal("group key", err)
	}
	return rec, k, nil
}

// storedKey decodes rec, the stored key record of group at rec.Rekey, bound
// to the team, group, rekey, class (ClassMember) and stored hash. It is
// not re-verified: putGroupKey ran groupkey.VerifyKey before storing it,
// and any removal of its generator raised the group's Rekey.
func (s *Server) storedKey(group [16]byte, rec store.GroupKeyRec) (groupkey.Key, error) {
	sk, err := wire.UnmarshalSigned(rec.Signed)
	if err != nil {
		return groupkey.Key{}, err
	}
	k, err := groupkey.UnmarshalKey(sk.Body)
	if err != nil || k.TeamID != s.cur.TeamID || k.GroupID != group || k.Rekey != rec.Rekey || k.Class != groupkey.ClassMember || k.Hash() != rec.KeyHash {
		return groupkey.Key{}, errors.New("a stored key that is not the record's")
	}
	return k, nil
}

// groupKeyCurrent checks a group approval against the group now (P3-10):
// its GroupRekey is the group's current one (CodeGroupChanged), which has
// a complete key (CodeGroupKeyPending), whose hash is the approval's
// GroupKeyHash (CodeGroupChanged).
func (s *Server) groupKeyCurrent(app items.Approval) *proto.Error {
	grp, ok := s.cur.Group(app.Group)
	if !ok {
		return proto.Errf(proto.CodeNoGrant, "approval: group %x is not a live group", app.Group[:4])
	}
	if app.GroupRekey != grp.Rekey {
		return proto.Errf(proto.CodeGroupChanged, "approval: the group re-keyed: rekey %d is current, the approval names %d; approve again", grp.Rekey, app.GroupRekey)
	}
	_, k, perr := s.currentGroupKey(app.Group)
	if perr != nil {
		return perr
	}
	if k.Hash() != app.GroupKeyHash {
		return proto.Errf(proto.CodeGroupChanged, "approval: the approval names another key than the group's at rekey %d; approve again", grp.Rekey)
	}
	return nil
}

// groupApprovable is postApproval's group steps for app, a group approval
// of ver that items.ValidPending accepted with the stored approvals, where
// need = max(policy k, the stored epoch def's K) (PF3-6): enough admins of
// the scope outside the group (items.CheckGroupApprovable: CodeStuck), and
// the group's current rekey and complete key (groupKeyCurrent), and last
// the item is not a decoy (groupDecoyRefused).
func (s *Server) groupApprovable(ver items.Version, app items.Approval, need int) *proto.Error {
	if err := items.CheckGroupApprovable(s.cur, ver.Scope, ver.Tier, app.Group, need); err != nil {
		return itemErr(err, false)
	}
	if perr := s.groupKeyCurrent(app); perr != nil {
		return perr
	}
	return s.groupDecoyRefused(app.ItemID, app.Group)
}

// groupDecoyRefused refuses a grant of a decoy to a group (final review
// M4): every key job of the group would fetch the decoy, a false alert
// for each member that ran one, and the group's grant list would show
// its members an item their lists leave out. The refusal is the plain
// one of an approval that makes no valid grant and does not name the
// decoy. A caller meets it only after its approvals were found valid on
// the current state (postApproval, completeGrant), so only an admin of
// the item's scope, who may list its decoys, can meet it (F-6); the requester is
// told nothing, as of any approval refused. Call with s.mu held.
func (s *Server) groupDecoyRefused(item, group [16]byte) *proto.Error {
	if group == ([16]byte{}) || !s.isDecoy(item) {
		return nil
	}
	return itemErr(items.ErrNoGrant, false)
}

// groupGrants lists the ids of the complete, unrevoked, unexpired grants
// on the current version of their item to the caller's live groups,
// ascending after r.After, at most GroupGrantsPage, with More when ids
// remain (P3-8).
func (s *Server) groupGrants(ss *session, body []byte, now time.Time) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalGroupGrantsReq(body)
	if err != nil {
		return nil, malformed("group grants", err)
	}
	limit := min(max(GroupGrantsPage, 1), proto.MaxGroupGrants)
	mine := make(map[[16]byte]bool)
	for _, gid := range s.cur.GroupsOf(ss.id) {
		if grp, ok := s.cur.Group(gid); ok && s.memberOfScope(ss.id, grp.Scope) {
			mine[gid] = true
		}
	}
	// One pass over the grants above After, ascending (revoked ones
	// included: filtered here); it stops once one id past the page shows
	// that more remain.
	var out proto.GroupGrantList
	for _, g := range s.st.GroupGrantsIn(mine, r.After) {
		if g.Revoked || !g.Complete || now.Unix() >= g.NotAfter || s.st.CurrentV(g.ItemID) != g.V {
			continue
		}
		if len(out.IDs) == limit {
			out.More = true
			break
		}
		out.IDs = append(out.IDs, g.ID)
	}
	return out.Marshal(), nil
}

// getGroupKey serves a group's key record at r.Rekey (proto.LatestRekey:
// the latest complete one), complete or an attempt, to the group's current
// members and to the admins of its scope; a member also gets its own wrap
// of it, if stored. Anyone else, a group that is not live and a rekey with
// no key get CodeNotFound.
func (s *Server) getGroupKey(ss *session, body []byte) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalGroupKeyReq(body)
	if err != nil {
		return nil, malformed("get group key", err)
	}
	notFound := proto.Errf(proto.CodeNotFound, "get group key: no such key")
	grp, ok := s.cur.Group(r.Group)
	if !ok {
		return nil, notFound
	}
	member := grp.Members[ss.id] && s.memberOfScope(ss.id, grp.Scope)
	if !member && !s.isAdminOf(ss.id, grp.Scope) {
		return nil, notFound
	}
	var rec store.GroupKeyRec
	if r.Rekey == proto.LatestRekey {
		rec, err = s.st.LatestGroupKey(r.Group)
	} else {
		rec, err = s.st.GroupKey(r.Group, r.Rekey)
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound
	}
	if err != nil {
		return nil, internal("get group key", err)
	}
	v := proto.GroupKeyView{Key: rec.Signed, Complete: rec.Complete}
	if member {
		w, err := s.st.GroupWrap(r.Group, rec.Rekey, ss.id)
		switch {
		case err == nil:
			v.Wrap = w
		case !errors.Is(err, store.ErrNotFound):
			return nil, internal("get group key", err)
		}
	}
	return v.Marshal(), nil
}

// approverInGroup reports whether any of apps' approvers is a member of
// the live group now (P3-6: such a grant no longer applies). An approval
// that does not decode counts as no approver here: ValidGrant refuses it.
func (s *Server) approverInGroup(apps []wire.Signed, group [16]byte) bool {
	for _, sa := range apps {
		if a, err := items.UnmarshalApproval(sa.Body); err == nil && s.cur.InGroup(group, a.Approver) {
			return true
		}
	}
	return false
}

// ---- re-key and wrap jobs (P3-4, P3-9, P3-19) ----
//
// A group's key is made by one of its members' agents: the first
// PutGroupKey at the group's current rekey freezes its generator and key
// hash (the store keeps one attempt per rekey). The generator wraps it to
// every member and re-wraps the shares of every grant that needs it; the
// key completes when both are done (checkGroupKeyDone), and the store then
// drops the older rekeys. Members holding the complete key wrap it to
// newcomers. An attempt older than GroupKeyLife, or whose rekey is no
// longer the group's, is abandoned at tick.
//
// Every wrap stored at a rekey was checked against a current member at
// that rekey (VerifyWrap), and every removal from a group raises its Rekey
// (P3-5): so at the group's current rekey, the wrapped members are current
// members, and a wrap count equal to the member count means every member
// is wrapped.

// refusedErr is a job upload the rules refuse. The groupkey and items
// errors are reported as CodeRefused, not mapped (itemErr): the uploader
// is a member's agent, and the refusal is the same whatever the cause.
func refusedErr(what string, err error) *proto.Error {
	return proto.Errf(proto.CodeRefused, "%s: %v", what, err)
}

// liveGroupGrant reports whether g, a stored grant's metadata, is complete,
// unrevoked, unexpired and of its item's current version, as groupGrants
// lists it.
func (s *Server) liveGroupGrant(g store.Grant, now time.Time) bool {
	return g.Complete && !g.Revoked && now.Unix() < g.NotAfter && s.st.CurrentV(g.ItemID) == g.V
}

// rewrapGrant is the one rule for "this grant's shares are moved to a new
// key" (P3-9), shared by putRewraps and, through needsRewrap, by
// checkGroupKeyDone and the key job eligibility: g (stored, with its approvals) is a live group grant
// (liveGroupGrant) that the server would release W for now, as fetchW
// checks it: ValidGrant bound to the stored definition (at its start, if
// that is ahead) and no approver in the group. It returns the validated
// grant, which VerifyRewrap needs. A grant that fails can never be
// re-wrapped by an honest client, so it never holds a re-key back; it is
// revoked when the key completes (revokeOrphans, T7-1).
func (s *Server) rewrapGrant(g store.Grant, now time.Time) (items.Grant, *proto.Error) {
	if g.Group == ([16]byte{}) || !s.liveGroupGrant(g, now) {
		return items.Grant{}, proto.Errf(proto.CodeNoGrant, "re-wrap: not a live group grant")
	}
	ver, ok := s.versionBody(g.ItemID, g.V)
	if !ok {
		return items.Grant{}, proto.Errf(proto.CodeNoGrant, "re-wrap: no such version")
	}
	apps, err := signedApprovals(g)
	if err != nil {
		return items.Grant{}, internal("re-wrap", err)
	}
	first, err := items.UnmarshalApproval(apps[0].Body)
	if err != nil {
		return items.Grant{}, internal("re-wrap", err)
	}
	at := now
	if first.NotBefore > now.Unix() {
		at = time.Unix(first.NotBefore, 0)
	}
	ig, perr := s.grantOn(ver, apps, at, false, true)
	if perr != nil {
		return items.Grant{}, perr
	}
	if s.approverInGroup(apps, g.Group) {
		return items.Grant{}, proto.Errf(proto.CodeNoGrant, "re-wrap: an approver joined the group")
	}
	return ig, nil
}

// rekeyState is the server's memory of one group's re-key at a rekey
// (s.rekeys), rebuilt from the store whenever it is missing (a restart,
// a new rekey):
//   - todo is the set of grants that still need their re-wraps there (nil:
//     not computed yet). It is computed by a full scan (rewrapTodo) when
//     every member is wrapped, at each tick, and once more before the key
//     completes; each stored re-wrap list only removes its grant, so an
//     upload costs no scan (T7-2);
//   - verdict caches rewrapGrant's answer per grant for the log size seq:
//     a grant's validity changes only with the state (or with its expiry,
//     which liveGroupGrant checks), so a dead grant is verified once per
//     log entry, not once per check;
//   - abandoned holds when each generator's attempt at rekey was abandoned
//     (T7-4): it waits one GroupKeyLife after that. It is memory only: a
//     restart forgets it, which only shortens the wait;
//   - offered is when a key job from the latest complete key was first
//     offered at rekey with no attempt stored since (zero: none), and
//     fresh is set once that lasted GroupKeyLife (final review I-1): the
//     key job then makes a fresh key with no re-wraps (From NoRekey), and
//     the grants it cannot carry are revoked when it completes
//     (revokeOrphans). Memory only: a restart forgets both, which
//     restarts the wait (still bounded by GroupKeyLife after it);
//   - listed holds the From of the key job last listed to each member at
//     rekey (review M1): a generator's own attempt is resumed from the
//     From it was handed, so a job handed out from the latest complete
//     key just before the fallback still re-wraps. Memory only: after a
//     restart the resume's From is the latest complete key, or NoRekey
//     once the fallback fired (fellBack).
type rekeyState struct {
	rekey     uint32
	todo      map[[16]byte]bool
	seq       uint64
	verdict   map[[16]byte]bool
	abandoned map[[32]byte]time.Time
	offered   time.Time
	fresh     bool
	listed    map[[32]byte]uint32
}

// rekeyFor is group's rekeyState at rekey, reset when it was another's.
func (s *Server) rekeyFor(group [16]byte, rekey uint32) *rekeyState {
	if s.rekeys == nil {
		s.rekeys = make(map[[16]byte]*rekeyState)
	}
	rs := s.rekeys[group]
	if rs == nil || rs.rekey != rekey {
		rs = &rekeyState{rekey: rekey}
		s.rekeys[group] = rs
	}
	return rs
}

// rekeyScanHook, when set, is called at each full scan of a group's grants
// for a re-key (tests count them).
var rekeyScanHook func(group [16]byte)

// openableAt reports whether g's shares can be opened with the group's key
// at latest, the latest complete rekey: g was approved there, or has
// re-wraps there (T7-1). Only such a grant can be re-wrapped to a newer
// key; any other is revoked when the next key completes (revokeOrphans).
func (s *Server) openableAt(g store.Grant, latest uint32) bool {
	return g.GroupRekey == latest || s.st.HasRewraps(g.ID, latest)
}

// needsRewrap reports whether g (metadata) needs re-wraps to rekey: live,
// approved below rekey, openable from latest, accepted by rewrapGrant
// (cached in rs per log size). It reads the grant's approvals only for a
// verdict not cached.
func (s *Server) needsRewrap(rs *rekeyState, g store.Grant, rekey, latest uint32, now time.Time) (bool, error) {
	if g.GroupRekey >= rekey || !s.liveGroupGrant(g, now) || !s.openableAt(g, latest) {
		return false, nil
	}
	if rs.seq != s.cur.Seq || rs.verdict == nil {
		rs.seq, rs.verdict = s.cur.Seq, make(map[[16]byte]bool)
	}
	if ok, known := rs.verdict[g.ID]; known {
		return ok, nil
	}
	full, err := s.st.Grant(g.ID)
	if err != nil {
		return false, err
	}
	_, perr := s.rewrapGrant(full, now)
	if perr != nil && perr.Code == proto.CodeInternal {
		return false, errors.New(perr.Msg)
	}
	rs.verdict[g.ID] = perr == nil
	return perr == nil, nil
}

// rewrapTodo is the full scan: the grants of group that need re-wraps to
// rekey and have none stored there (HasRewraps: no file read). With
// first, it stops at the first one (keyJobFrom).
func (s *Server) rewrapTodo(rs *rekeyState, group [16]byte, rekey uint32, now time.Time, first bool) (map[[16]byte]bool, error) {
	todo := make(map[[16]byte]bool)
	if rs.fresh {
		return todo, nil // a fresh key re-wraps nothing (I-1)
	}
	if rekeyScanHook != nil {
		rekeyScanHook(group)
	}
	latest, err := s.st.LatestGroupKey(group)
	if errors.Is(err, store.ErrNotFound) {
		return todo, nil // no complete key: no grant was ever approved
	}
	if err != nil {
		return nil, err
	}
	for _, g := range s.st.GroupGrants(group) {
		if s.st.HasRewraps(g.ID, rekey) {
			continue
		}
		need, err := s.needsRewrap(rs, g, rekey, latest.Rekey, now)
		if err != nil {
			return nil, err
		}
		if need {
			todo[g.ID] = true
			if first {
				break
			}
		}
	}
	return todo, nil
}

// anyHolder reports whether a current member of grp holds a wrap of the
// group's key at rekey; it stops at the first one.
func (s *Server) anyHolder(grp teamlog.Group, rekey uint32) bool {
	for m := range grp.Members {
		if s.st.HasGroupWrap(grp.ID, rekey, m) {
			return true
		}
	}
	return false
}

// keyJobFrom is P3-9's rule for who may make grp's key at its current
// rekey, which has no key stored. A member of grp in its scope may:
//   - when there is no complete key, when no current member holds a wrap
//     of the latest complete one (P3-19: tick revoked the grants), or when
//     no grant needs a re-wrap: any member;
//   - otherwise only a member holding a wrap of the latest complete key.
//
// From is that latest complete rekey when the caller holds it, else
// NoRekey (it has nothing to open). T7-4: for one GroupKeyLife after its
// attempt at this rekey was abandoned, a member may not try again while
// another member that may, and is not itself waiting, exists; after that
// window, or with nobody else, it may.
//
// I-1: a key job from the latest complete key that stays offered for
// GroupKeyLife with no attempt stored (every holder fails to open its
// wrap, e.g. junk wraps by a generator since removed) falls back: any
// member may make a fresh key from NoRekey (fallBack).
func (s *Server) keyJobFrom(grp teamlog.Group, id [32]byte, now time.Time) (from uint32, ok bool) {
	if !grp.Members[id] || !s.memberOfScope(id, grp.Scope) {
		return 0, false
	}
	anyone, holds := false, false
	var l uint32
	latest, err := s.st.LatestGroupKey(grp.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		anyone = true
	case err != nil || latest.Rekey >= grp.Rekey:
		return 0, false
	case !s.anyHolder(grp, latest.Rekey):
		anyone = true
	case s.fallBack(grp, latest.Rekey, now):
		anyone = true
	default:
		l, holds = latest.Rekey, s.st.HasGroupWrap(grp.ID, latest.Rekey, id)
		if !holds || s.waiting(grp.ID, grp.Rekey, id, now) { // the scan only when it decides
			todo, err := s.rewrapTodo(s.rekeyFor(grp.ID, grp.Rekey), grp.ID, grp.Rekey, now, true)
			if err != nil {
				return 0, false
			}
			anyone = len(todo) == 0
		}
	}
	if !anyone && !holds {
		return 0, false
	}
	if s.waiting(grp.ID, grp.Rekey, id, now) {
		for m := range grp.Members {
			if m != id && !s.waiting(grp.ID, grp.Rekey, m, now) && s.memberOfScope(m, grp.Scope) && (anyone || s.st.HasGroupWrap(grp.ID, l, m)) {
				return 0, false
			}
		}
	}
	if holds {
		if rs := s.rekeyFor(grp.ID, grp.Rekey); rs.offered.IsZero() {
			rs.offered = now
		}
		return l, true
	}
	return proto.NoRekey, true
}

// fallBack reports whether grp's key job at its current rekey has fallen
// back to a fresh key (I-1): a job from latest, the latest complete
// rekey, was first offered GroupKeyLife ago or more and no attempt was
// stored since. It records the fallback once, in the server log. A first
// offer in the future (the clock went back) restarts the wait.
func (s *Server) fallBack(grp teamlog.Group, latest uint32, now time.Time) bool {
	rs := s.rekeyFor(grp.ID, grp.Rekey)
	if rs.fresh {
		return true
	}
	if rs.offered.IsZero() {
		return false
	}
	if now.Before(rs.offered) {
		rs.offered = now
		return false
	}
	if now.Before(rs.offered.Add(GroupKeyLife)) {
		return false
	}
	rs.fresh, rs.todo = true, nil
	s.logf("group %x: rekey %d: no member stored a key from rekey %d within %s of the first offer; the key job falls back to a fresh key, "+
		"and the grants it cannot carry are revoked when it completes", grp.ID[:4], grp.Rekey, latest, GroupKeyLife)
	return true
}

// fellBack reports whether group's key job at rekey has fallen back to a
// fresh key (I-1), without creating its rekeyState.
func (s *Server) fellBack(group [16]byte, rekey uint32) bool {
	rs := s.rekeys[group]
	return rs != nil && rs.rekey == rekey && rs.fresh
}

// listedFrom is the From of the key job last listed to id for group at
// rekey (ok false: none remembered), without creating its rekeyState.
func (s *Server) listedFrom(group [16]byte, rekey uint32, id [32]byte) (uint32, bool) {
	rs := s.rekeys[group]
	if rs == nil || rs.rekey != rekey {
		return 0, false
	}
	from, ok := rs.listed[id]
	return from, ok
}

// waiting reports whether id's attempt at group's rekey was abandoned less
// than GroupKeyLife ago (T7-4).
func (s *Server) waiting(group [16]byte, rekey uint32, id [32]byte, now time.Time) bool {
	rs := s.rekeys[group]
	if rs == nil || rs.rekey != rekey {
		return false
	}
	at, ok := rs.abandoned[id]
	return ok && !now.Before(at) && now.Before(at.Add(GroupKeyLife))
}

// groupJobs lists the caller's jobs (P3-4, P3-9), in group id order, at
// most proto.MaxGroupJobs:
//   - a key job for a group whose current rekey has no key stored, when
//     keyJobFrom allows the caller (an attempt, live or about to be
//     abandoned, blocks the rekey: PutGroupKey would be CodeConflict);
//   - a wrap job for a group whose key at the current rekey is complete,
//     or the caller's own attempt, when the caller holds a wrap of it and
//     members lack one: Missing lists at most proto.MaxWrapBatch of them,
//     ascending. From is the latest complete rekey below the current one,
//     or NoRekey when there is none or the key job fell back to a fresh
//     key at this rekey (I-1, follow-up A1: a fresh key re-wraps nothing,
//     so its resume has nothing to open at the old key). For the caller's
//     own attempt it is the From of the key job last listed to it at this
//     rekey, when remembered (review M1).
func (s *Server) groupJobs(ss *session, now time.Time) ([]byte, *proto.Error) {
	var out proto.GroupJobList
	for _, gid := range s.cur.GroupsOf(ss.id) {
		if len(out.Jobs) >= min(groupJobsCap, proto.MaxGroupJobs) {
			break
		}
		grp, ok := s.cur.Group(gid)
		if !ok || !s.memberOfScope(ss.id, grp.Scope) {
			continue
		}
		rec, err := s.st.GroupKey(gid, grp.Rekey)
		if errors.Is(err, store.ErrNotFound) {
			if from, ok := s.keyJobFrom(grp, ss.id, now); ok {
				out.Jobs = append(out.Jobs, proto.GroupJob{Kind: proto.GroupJobKey, Group: gid, Rekey: grp.Rekey, From: from})
				rs := s.rekeyFor(gid, grp.Rekey)
				if rs.listed == nil {
					rs.listed = make(map[[32]byte]uint32)
				}
				rs.listed[ss.id] = from
			}
			continue
		}
		if err != nil {
			return nil, internal("group jobs", err)
		}
		if !rec.Complete && rec.Generator != ss.id {
			continue
		}
		if !s.st.HasGroupWrap(gid, grp.Rekey, ss.id) || s.st.GroupWrapCount(gid, grp.Rekey) >= len(grp.Members) {
			continue
		}
		j := proto.GroupJob{Kind: proto.GroupJobWrap, Group: gid, Rekey: grp.Rekey, From: proto.NoRekey}
		if from, ok := s.listedFrom(gid, grp.Rekey, ss.id); ok && !rec.Complete {
			j.From = from // the generator's own attempt: the From it was handed (M1)
		} else if l, err := s.st.LatestGroupKey(gid); err == nil && l.Rekey < grp.Rekey && !s.fellBack(gid, grp.Rekey) {
			j.From = l.Rekey
		}
		for _, m := range s.cur.GroupMembers(gid) {
			if !s.st.HasGroupWrap(gid, grp.Rekey, m) {
				j.Missing = append(j.Missing, m)
				if len(j.Missing) >= min(wrapMissingCap, proto.MaxWrapBatch) {
					break
				}
			}
		}
		if len(j.Missing) > 0 {
			out.Jobs = append(out.Jobs, j)
		}
	}
	return out.Marshal(), nil
}

// putGroupKey stores the caller's signed key (P3-4, P3-9): it passes
// groupkey.VerifyKey on the current state (its signer, the Generator, is
// a current member of the live group), the Generator is the caller, it is
// at the group's current rekey (CodeGroupChanged below it), no key is
// stored there (CodeConflict: the first one is frozen) and keyJobFrom
// allows the caller. Its age starts now.
func (s *Server) putGroupKey(ss *session, body []byte, now time.Time) *proto.Error {
	b, err := proto.UnmarshalBlob(body, groupkey.MaxSignedKey)
	if err != nil {
		return malformed("put group key", err)
	}
	sk, err := wire.UnmarshalSigned(b.Data)
	if err != nil {
		return malformed("put group key", err)
	}
	if !bytes.Equal(sk.Marshal(), b.Data) {
		return malformed("put group key", errors.New("key not in canonical form"))
	}
	k, err := groupkey.VerifyKey(s.cur, sk)
	if err != nil {
		return refusedErr("put group key", err)
	}
	if k.Generator != ss.id {
		return proto.Errf(proto.CodeRefused, "put group key: the key is another member's")
	}
	grp, ok := s.cur.Group(k.GroupID)
	if !ok {
		return proto.Errf(proto.CodeRefused, "put group key: not a live group")
	}
	if k.Rekey != grp.Rekey {
		return proto.Errf(proto.CodeGroupChanged, "put group key: the group is at rekey %d, the key at %d", grp.Rekey, k.Rekey)
	}
	switch _, err := s.st.GroupKey(k.GroupID, k.Rekey); {
	case err == nil:
		return proto.Errf(proto.CodeConflict, "put group key: rekey %d has a key already", k.Rekey)
	case !errors.Is(err, store.ErrNotFound):
		return internal("put group key", err)
	}
	if _, ok := s.keyJobFrom(grp, ss.id, now); !ok {
		return proto.Errf(proto.CodeRefused, "put group key: only a member holding the group's latest key may re-key it")
	}
	// The store's other refusal, a rekey below the latest complete key,
	// is checked first, so a recorded key is stored but on an I/O error.
	if latest, err := s.st.LatestGroupKey(k.GroupID); err == nil && k.Rekey < latest.Rekey {
		return proto.Errf(proto.CodeConflict, "put group key: rekey %d is below the complete rekey %d", k.Rekey, latest.Rekey)
	}
	// Recorded before it is stored: a key whose record fails is refused.
	if _, perr := s.record(chain.Record{Kind: chain.KindGroupKey, Actor: ss.id, Scope: grp.Scope, Group: k.GroupID,
		Digest: sha256.Sum256(b.Data)}); perr != nil {
		return perr
	}
	rec := store.GroupKeyRec{Rekey: k.Rekey, KeyHash: k.Hash(), Signed: b.Data, Generator: ss.id, Started: now.Unix()}
	switch err := s.st.PutGroupKey(k.GroupID, rec); {
	case errors.Is(err, store.ErrExists), errors.Is(err, store.ErrConflict):
		return proto.Errf(proto.CodeConflict, "put group key: rekey %d has a key already", k.Rekey)
	case err != nil:
		return internal("put group key", err)
	}
	// An attempt is stored: the I-1 wait for one restarts after it.
	s.rekeyFor(k.GroupID, k.Rekey).offered = time.Time{}
	return nil
}

// putGroupWraps stores a batch of wraps of the group's key at its current
// rekey (CodeGroupChanged for another; CodeNotFound with no key). The
// caller is the frozen generator while the key is incomplete, and a member
// holding a wrap of it once it is complete. Every wrap passes
// groupkey.VerifyWrap against the stored key on the current state (its
// member a current member), is the caller's (Wrapper) and names a member
// once in the batch; one refused wrap refuses the batch. A member wrapped
// already keeps its first wrap. Then the key may complete.
func (s *Server) putGroupWraps(ss *session, body []byte, now time.Time) *proto.Error {
	r, err := proto.UnmarshalWrapList(body)
	if err != nil {
		return malformed("put wraps", err)
	}
	grp, ok := s.cur.Group(r.Group)
	if !ok {
		return proto.Errf(proto.CodeRefused, "put wraps: not a live group")
	}
	rec, err := s.st.GroupKey(r.Group, r.Rekey)
	if errors.Is(err, store.ErrNotFound) {
		return proto.Errf(proto.CodeNotFound, "put wraps: no key at rekey %d", r.Rekey)
	}
	if err != nil {
		return internal("put wraps", err)
	}
	if r.Rekey != grp.Rekey {
		return proto.Errf(proto.CodeGroupChanged, "put wraps: the group is at rekey %d, the wraps at %d", grp.Rekey, r.Rekey)
	}
	if !rec.Complete && rec.Generator != ss.id {
		return proto.Errf(proto.CodeRefused, "put wraps: the key is being made by another member")
	}
	if rec.Complete && !s.st.HasGroupWrap(r.Group, r.Rekey, ss.id) {
		return proto.Errf(proto.CodeRefused, "put wraps: only a member holding the key may wrap it")
	}
	k, err := s.storedKey(r.Group, rec)
	if err != nil {
		return internal("put wraps", err)
	}
	wraps := make(map[[32]byte][]byte, len(r.Wraps))
	for _, b := range r.Wraps {
		sw, err := wire.UnmarshalSigned(b)
		if err != nil {
			return malformed("put wraps", err)
		}
		if !bytes.Equal(sw.Marshal(), b) {
			return malformed("put wraps", errors.New("wrap not in canonical form"))
		}
		w, err := groupkey.VerifyWrap(s.cur, k, sw)
		if err != nil {
			return refusedErr("put wraps", err)
		}
		if w.Wrapper != ss.id {
			return proto.Errf(proto.CodeRefused, "put wraps: a wrap by another member")
		}
		if _, dup := wraps[w.Member]; dup {
			return proto.Errf(proto.CodeRefused, "put wraps: two wraps for one member")
		}
		wraps[w.Member] = b
	}
	replay := true
	for m := range wraps {
		replay = replay && s.st.HasGroupWrap(r.Group, r.Rekey, m)
	}
	if replay {
		return proto.Errf(proto.CodeConflict, "put wraps: every member in the batch is wrapped already")
	}
	// Recorded before they are stored: wraps whose record fails are
	// refused.
	if _, perr := s.record(chain.Record{Kind: chain.KindWraps, Actor: ss.id, Scope: grp.Scope, Group: r.Group,
		Digest: sha256.Sum256(body)}); perr != nil {
		return perr
	}
	// A failure after the batch file's rename leaves it stored and indexed
	// (added > 0): the client retries, and tick checks the completion.
	added, err := s.st.PutGroupWraps(r.Group, r.Rekey, rec.KeyHash, wraps)
	if err != nil {
		return internal("put wraps", err)
	}
	if added == 0 { // a replay: no completion check (T7-2)
		return proto.Errf(proto.CodeConflict, "put wraps: every member in the batch is wrapped already")
	}
	if !rec.Complete {
		s.checkGroupKeyDone(r.Group, r.Rekey, now)
	}
	return nil
}

// putRewraps stores one grant's re-wraps to its group's key attempt at
// r.Rekey: the caller is that attempt's frozen generator (so the grant is
// of its group), the rekey is the group's current one, the grant was
// approved below it and rewrapGrant accepts it, and there is exactly one
// re-wrap per approval, each passing items.VerifyRewrap on the current
// state and made by the caller. They are stored in approval order, once
// per grant and rekey (CodeConflict). Then the key may complete.
func (s *Server) putRewraps(ss *session, body []byte, now time.Time) *proto.Error {
	r, err := proto.UnmarshalRewrapList(body)
	if err != nil {
		return malformed("put re-wraps", err)
	}
	g, err := s.st.Grant(r.Grant)
	if errors.Is(err, store.ErrNotFound) {
		return proto.Errf(proto.CodeNotFound, "put re-wraps: no such grant")
	}
	if err != nil {
		return internal("put re-wraps", err)
	}
	grp, ok := s.cur.Group(g.Group)
	if g.Group == ([16]byte{}) || !ok {
		return proto.Errf(proto.CodeRefused, "put re-wraps: not a grant of a live group")
	}
	rec, err := s.st.GroupKey(g.Group, r.Rekey)
	if errors.Is(err, store.ErrNotFound) {
		return proto.Errf(proto.CodeRefused, "put re-wraps: the grant's group has no key attempt at rekey %d", r.Rekey)
	}
	if err != nil {
		return internal("put re-wraps", err)
	}
	if rec.Complete || rec.Generator != ss.id {
		return proto.Errf(proto.CodeRefused, "put re-wraps: only the generator of the group's key attempt may re-wrap")
	}
	if r.Rekey != grp.Rekey {
		return proto.Errf(proto.CodeGroupChanged, "put re-wraps: the group is at rekey %d, the re-wraps at %d", grp.Rekey, r.Rekey)
	}
	if g.GroupRekey >= r.Rekey {
		return proto.Errf(proto.CodeRefused, "put re-wraps: the grant was approved at rekey %d", g.GroupRekey)
	}
	if s.st.HasRewraps(g.ID, r.Rekey) {
		return proto.Errf(proto.CodeConflict, "put re-wraps: the grant's re-wraps at rekey %d are stored already", r.Rekey)
	}
	// Only a grant that opens with the latest complete key can be moved
	// (T7-1): any other is revoked when this key completes.
	if latest, err := s.st.LatestGroupKey(g.Group); err != nil || !s.openableAt(g, latest.Rekey) {
		return proto.Errf(proto.CodeRefused, "put re-wraps: the grant does not open with the group's latest complete key")
	}
	ig, perr := s.rewrapGrant(g, now)
	if perr != nil {
		if perr.Code == proto.CodeInternal {
			return perr
		}
		return proto.Errf(proto.CodeRefused, "put re-wraps: %s", perr.Msg)
	}
	k, err := s.storedKey(g.Group, rec)
	if err != nil {
		return internal("put re-wraps", err)
	}
	if len(r.Rewraps) != len(ig.Approvals) {
		return proto.Errf(proto.CodeRefused, "put re-wraps: %d re-wraps for %d approvals", len(r.Rewraps), len(ig.Approvals))
	}
	by := make(map[[32]byte][]byte, len(r.Rewraps))
	for _, b := range r.Rewraps {
		sr, err := wire.UnmarshalSigned(b)
		if err != nil {
			return malformed("put re-wraps", err)
		}
		if !bytes.Equal(sr.Marshal(), b) {
			return malformed("put re-wraps", errors.New("re-wrap not in canonical form"))
		}
		rw, err := items.VerifyRewrap(s.cur, ig, k, sr)
		if err != nil {
			return refusedErr("put re-wraps", err)
		}
		if rw.Rewrapper != ss.id {
			return proto.Errf(proto.CodeRefused, "put re-wraps: a re-wrap by another member")
		}
		if _, dup := by[rw.Approver]; dup {
			return proto.Errf(proto.CodeRefused, "put re-wraps: two re-wraps of one approval")
		}
		by[rw.Approver] = b
	}
	ordered := make([][]byte, 0, len(ig.Approvals))
	for _, a := range ig.Approvals {
		ordered = append(ordered, by[a.Approver]) // one per approval: counted and distinct above
	}
	// Recorded before they are stored: re-wraps whose record fails are
	// refused.
	if _, perr := s.record(chain.Record{Kind: chain.KindRewraps, Actor: ss.id, Scope: grp.Scope, Item: g.ItemID,
		V: g.V, Grant: g.ID, Group: g.Group, Digest: sha256.Sum256(body)}); perr != nil {
		return perr
	}
	switch err := s.st.PutRewraps(g.ID, r.Rekey, ordered); {
	case errors.Is(err, store.ErrExists):
		return proto.Errf(proto.CodeConflict, "put re-wraps: the grant's re-wraps at rekey %d are stored already", r.Rekey)
	case err != nil:
		return internal("put re-wraps", err)
	}
	if rs := s.rekeys[g.Group]; rs != nil && rs.rekey == r.Rekey && rs.todo != nil {
		delete(rs.todo, g.ID)
	}
	s.checkGroupKeyDone(g.Group, r.Rekey, now)
	return nil
}

// checkGroupKeyDone completes group's key attempt at rekey when P3-9's
// two conditions hold: rekey is the group's current one and every current
// member holds a wrap of it, and no grant still needs its re-wraps there.
// It is cheap while they do not (T7-2): the wrap count against the member
// count, then the remembered todo set (rekeyState), computed by one full
// scan the first time the wraps are complete. When the set is empty, the
// members are checked one by one and the grants scanned afresh before the
// key completes. Then the store drops the older rekeys' keys, wraps and
// re-wraps, and the grants left behind are revoked (revokeOrphans). A
// store failure is logged and retried at tick.
func (s *Server) checkGroupKeyDone(group [16]byte, rekey uint32, now time.Time) {
	grp, ok := s.cur.Group(group)
	if !ok || grp.Rekey != rekey {
		return
	}
	rec, err := s.st.GroupKey(group, rekey)
	if err != nil || rec.Complete {
		return
	}
	if s.st.GroupWrapCount(group, rekey) < len(grp.Members) {
		return
	}
	rs := s.rekeyFor(group, rekey)
	if rs.todo == nil {
		if rs.todo, err = s.rewrapTodo(rs, group, rekey, now, false); err != nil {
			s.logf("group %x: key completion: %v", group[:4], err)
			return
		}
	}
	if len(rs.todo) > 0 {
		return
	}
	for m := range grp.Members {
		if !s.st.HasGroupWrap(group, rekey, m) {
			return
		}
	}
	if rs.todo, err = s.rewrapTodo(rs, group, rekey, now, false); err != nil || len(rs.todo) > 0 {
		if err != nil {
			s.logf("group %x: key completion: %v", group[:4], err)
		}
		return
	}
	// Marked before the store's complete mark: a failure after it is
	// retried at tick (retryOrphans).
	s.markOrphans(group, rekey)
	if err := s.st.CompleteGroupKey(group, rekey); err != nil {
		s.logf("group %x: key completion: %v", group[:4], err)
		return
	}
	delete(s.rekeys, group)
	if s.revokeOrphans(group, rekey, now) {
		delete(s.orphans, group)
	}
}

// markOrphans records that group's grants left behind by its key at rekey
// are to be revoked (revokeOrphans); retryOrphans runs it until it
// succeeds. load marks every group whose current rekey has a complete key,
// so a crash between the complete mark and the revocations loses nothing.
func (s *Server) markOrphans(group [16]byte, rekey uint32) {
	if s.orphans == nil {
		s.orphans = make(map[[16]byte]uint32)
	}
	s.orphans[group] = rekey
}

// retryOrphans runs a marked revokeOrphans for grp (tick): once the key at
// the marked rekey is complete and still the group's, until it succeeds. A
// mark for a rekey that is no longer the group's is dropped; one whose key
// is not complete yet waits (checkGroupKeyDone marks it again).
func (s *Server) retryOrphans(grp teamlog.Group, now time.Time) {
	rekey, ok := s.orphans[grp.ID]
	if !ok {
		return
	}
	if rekey != grp.Rekey {
		delete(s.orphans, grp.ID)
		return
	}
	if rec, err := s.st.GroupKey(grp.ID, rekey); err != nil || !rec.Complete {
		return
	}
	if s.revokeOrphans(grp.ID, rekey, now) {
		delete(s.orphans, grp.ID)
	}
}

// revokeOrphans revokes, once group's key at rekey is complete, every
// grant of the group that can no longer be opened (T7-1): one neither
// approved at rekey nor re-wrapped to it (CompleteGroupKey dropped the
// older keys and re-wraps). revokeGrant mails each requester. A grant that
// expired or whose version was superseded is left as it is: it can never
// work again either way. So a grant that was dead during the re-key (an
// approver in the group) cannot come back once that approver leaves.
func (s *Server) revokeOrphans(group [16]byte, rekey uint32, now time.Time) (ok bool) {
	ok = true
	for _, g := range s.st.GroupGrants(group) {
		if g.Revoked || g.GroupRekey == rekey || s.st.HasRewraps(g.ID, rekey) ||
			now.Unix() >= g.NotAfter || s.st.CurrentV(g.ItemID) != g.V {
			continue
		}
		if perr := s.revokeGrant(g, s.nodeID); perr != nil {
			s.logf("group %x: revoke orphaned grant %x: %v", group[:4], g.ID[:4], perr)
			ok = false
		}
	}
	return ok
}

// tickGroups runs the group key timers and checks (tick, and after each
// entry that changes a group's members or deletes one), for each group
// with a stored key:
//   - a deleted group: its pending grants are dropped (s.dropGrant,
//     PF3-5), then its keys, wraps and re-wraps (store.DropGroup);
//   - an attempt whose rekey is no longer the group's, older than
//     GroupKeyLife from its stored start, or started in the future (the
//     clock went back, T7-5), is abandoned; its generator is remembered
//     (T7-4);
//   - P3-19: when the current rekey has no complete key and no current
//     member holds a wrap of the latest complete one, nobody can re-wrap:
//     the group's live grants are revoked (revokeGrant mails each
//     requester), and keyJobFrom offers the key job from NoRekey;
//   - the todo set is recomputed (grants that expired or died since),
//     checkGroupKeyDone retries a completion, and retryOrphans a marked
//     revocation of the grants a completed key left behind.
//
// Failures are logged and retried at the next tick.
func (s *Server) tickGroups(now time.Time) {
	if s.cur == nil {
		return
	}
	byGroup := make(map[[16]byte][]store.GroupKeyRec)
	var order [][16]byte
	for _, ref := range s.st.GroupKeys() {
		if _, seen := byGroup[ref.Group]; !seen {
			order = append(order, ref.Group)
		}
		byGroup[ref.Group] = append(byGroup[ref.Group], ref.Rec)
	}
	var pending []store.Grant // read once, for the deleted groups
	for _, gid := range order {
		grp, live := s.cur.Group(gid)
		if !live {
			delete(s.rekeys, gid)
			delete(s.orphans, gid)
			if pending == nil {
				pending = s.st.PendingGrants()
			}
			dropped := true
			for _, g := range pending {
				if g.Group == gid {
					if err := s.dropGrant(g.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
						s.logf("group %x: drop pending grant %x: %v", gid[:4], g.ID[:4], err)
						dropped = false
					}
				}
			}
			if dropped {
				if err := s.st.DropGroup(gid); err != nil {
					s.logf("group %x: drop: %v", gid[:4], err)
				}
			}
			continue
		}
		for _, rec := range byGroup[gid] {
			started := time.Unix(rec.Started, 0)
			if rec.Complete || (rec.Rekey == grp.Rekey && !now.Before(started) && now.Before(started.Add(GroupKeyLife))) {
				continue
			}
			if err := s.st.AbandonGroupKey(gid, rec.Rekey); err != nil {
				s.logf("group %x: abandon rekey %d: %v", gid[:4], rec.Rekey, err)
				continue
			}
			if rec.Rekey == grp.Rekey {
				rs := s.rekeyFor(gid, rec.Rekey)
				rs.todo = nil
				if rs.abandoned == nil {
					rs.abandoned = make(map[[32]byte]time.Time)
				}
				rs.abandoned[rec.Generator] = now
			}
		}
		if latest, err := s.st.LatestGroupKey(gid); err == nil && latest.Rekey < grp.Rekey && !s.anyHolder(grp, latest.Rekey) {
			for _, g := range s.st.GroupGrants(gid) {
				if g.Revoked || now.Unix() >= g.NotAfter {
					continue
				}
				if perr := s.revokeGrant(g, s.nodeID); perr != nil {
					s.logf("group %x: revoke orphaned grant %x: %v", gid[:4], g.ID[:4], perr)
				}
			}
		}
		if rs := s.rekeys[gid]; rs != nil {
			rs.todo = nil
		}
		s.checkGroupKeyDone(gid, grp.Rekey, now)
		s.retryOrphans(grp, now)
	}
}

// ---- bad-wrap reports (P6-15) ----

// reportBad takes a member's report of a wrap or re-wraps that did not
// open for it (TypeReportBad: a Blob of a proto.BadReport signed by the
// session's member). The server cannot open a wrap, so it cannot judge
// the report: it checks only that the reporter is a current member of
// the report's live group, that the report is no newer than the group's
// re-key count, that a reported grant is one of that group's, and that
// each signer made some of the reported bytes (badSigners, review I2): a
// reporter cannot name a member who had no part in them. Then it
// records the report (KindBadReport, the signed report as its body) and
// raises bad-wrap to the admins of the scope (the group's, or the
// grant's) but those the report names (review I1; the team admins when
// none of the scope's is left, and none: recorded only): Subject the
// reporter, its note naming the reporter and the signers, and saying
// blame is not established, for a report may be false (Review Focus 5).
// The alert's cooldown key is the (reporter, item, version) of a
// re-wrap, or the (reporter, group, re-key count) of a wrap (raiseKeyed),
// so a member cannot flood alerts with repeats; nor records (review I4):
// a report is recorded only when its key's cooldown lets its alert be
// raised, and never twice by its (reporter, digest) (badSeen). When its
// rule's key share is full (no cooldown key for it, alertNoKey), the
// first report under each key is recorded all the same (badNoKey), so an
// accepted report always leaves a record; a repeat under that key, its
// note worded otherwise, is not (review m-a). A report not recorded is
// still answered with success and raised all the same (counted in its
// key's Suppressed within the cooldown, alerted after it, or counted in
// its rule's overflow). It never abandons an attempt and changes no
// access.
//
// A report naming a grant names its item: noteDecoy runs as soon as the
// grant is found, before any check that could refuse.
func (s *Server) reportBad(ss *session, body []byte, now time.Time) *proto.Error {
	b, err := proto.UnmarshalBlob(body, proto.MaxBodyBadReport)
	if err != nil {
		return malformed("bad report", err)
	}
	sd, err := wire.UnmarshalSigned(b.Data)
	if err != nil {
		return malformed("bad report", err)
	}
	m, ok := s.cur.Members[ss.id]
	if !ok || sd.Signer != ss.id {
		return proto.Errf(proto.CodeRefused, "bad report: not signed by this member")
	}
	r, err := proto.VerifyBadReport(s.cur.TeamID, sd, m.Public.Sign)
	if err != nil {
		return malformed("bad report", err)
	}
	grp, ok := s.cur.Group(r.Group)
	if !ok || !grp.Members[ss.id] {
		return proto.Errf(proto.CodeRefused, "bad report: not a member of the group")
	}
	// The record names the grant's item and version; the cooldown key
	// (key) is the version, or for a wrap the re-key count.
	scope, item, v, key := grp.Scope, [16]byte{}, uint64(0), uint64(r.Rekey)
	if r.What == proto.BadRewrap {
		g, err := s.st.Grant(r.Grant)
		if errors.Is(err, store.ErrNotFound) || err == nil && g.Group != r.Group {
			return proto.Errf(proto.CodeNotFound, "bad report: no such grant of the group")
		}
		if err != nil {
			return internal("bad report", err)
		}
		s.noteDecoy(ss.id, g.ItemID, "bad re-wrap report", now)
		scope, item, v, key = g.Scope, g.ItemID, g.V, g.V
	}
	if r.Rekey > grp.Rekey {
		return proto.Errf(proto.CodeRefused, "bad report: rekey %d, the group is at %d", r.Rekey, grp.Rekey)
	}
	made, perr := s.badSigners(ss.id, r)
	if perr != nil {
		return perr
	}
	for _, sg := range r.Signers {
		if !made[sg] {
			return proto.Errf(proto.CodeRefused, "bad report: signer %x made none of the reported bytes", sg[:4])
		}
	}
	digest := sha256.Sum256(b.Data)
	seen := badSeenKey{ss.id, digest}
	a := proto.Alert{Rule: proto.RuleBadWrap, Scope: scope, Subject: ss.id, Item: item, Grant: r.Grant, Group: r.Group,
		Count: 1, Note: badReportNote(ss.id, r.Signers)}
	src := uint64(len(s.chainLeaves))
	ak := keyOf(a, key)
	fate := s.alertFateOf(a, now, key)
	if !s.badSeen[seen] && (fate == alertSigns || fate == alertNoKey && !s.badNoKey[ak]) {
		if _, perr := s.record(chain.Record{Kind: chain.KindBadReport, Actor: ss.id, Scope: scope, Item: item, V: v,
			Grant: r.Grant, Group: r.Group, Digest: digest, Body: recordBody(b.Data)}); perr != nil {
			return perr
		}
		if s.badSeen == nil || len(s.badSeen) >= maxBadSeen {
			s.badSeen = make(map[badSeenKey]bool)
		}
		s.badSeen[seen] = true
		if fate == alertNoKey {
			if s.badNoKey == nil || len(s.badNoKey) >= maxBadSeen {
				s.badNoKey = make(map[alertKey]bool)
			}
			s.badNoKey[ak] = true
		}
	}
	s.raiseKeyed(a, true, src, key, r.Signers)
	return nil
}

// badSeenKey is a recorded bad-wrap report: its reporter and the digest
// of its signed bytes (Ed25519 signs a repeat to the same bytes).
type badSeenKey struct {
	reporter [32]byte
	digest   [32]byte
}

// maxBadSeen bounds badSeen and badNoKey.
const maxBadSeen = 4096

// badSigners is who made the bytes report r (by reporter) is about, as
// the server stored them (review I2):
//   - a wrap: the generator of the group's key at r.Rekey and the wrapper
//     of the reporter's own wrap of it (refused when either is not
//     stored: the reporter holds no such wrap);
//   - re-wraps: the grant's approvers, the author of its version (who
//     made the commitment the shares failed), and the re-wrappers of its
//     re-wraps stored at r.Rekey (none when it was approved there).
//
// Call with s.mu held.
func (s *Server) badSigners(reporter [32]byte, r proto.BadReport) (map[[32]byte]bool, *proto.Error) {
	made := make(map[[32]byte]bool)
	signerOf := func(b []byte) ([]byte, bool) {
		sd, err := wire.UnmarshalSigned(b)
		return sd.Body, err == nil
	}
	if r.What == proto.BadWrap {
		k, err := s.st.GroupKey(r.Group, r.Rekey)
		if errors.Is(err, store.ErrNotFound) {
			return nil, proto.Errf(proto.CodeNotFound, "bad report: no key of the group at rekey %d", r.Rekey)
		}
		if err != nil {
			return nil, internal("bad report", err)
		}
		made[k.Generator] = true
		wb, err := s.st.GroupWrap(r.Group, r.Rekey, reporter)
		if errors.Is(err, store.ErrNotFound) {
			return nil, proto.Errf(proto.CodeRefused, "bad report: the reporter holds no wrap of the key at rekey %d", r.Rekey)
		}
		if err != nil {
			return nil, internal("bad report", err)
		}
		if body, ok := signerOf(wb); ok {
			if w, err := groupkey.UnmarshalWrap(body); err == nil {
				made[w.Wrapper] = true
			}
		}
		return made, nil
	}
	g, err := s.st.Grant(r.Grant)
	if err != nil {
		return nil, internal("bad report", err)
	}
	for _, sa := range g.Approvals {
		if body, ok := signerOf(sa.Signed); ok {
			if a, err := items.UnmarshalApproval(body); err == nil {
				made[a.Approver] = true
			}
		}
	}
	ver, err := s.st.GetVersion(g.ItemID, g.V)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, internal("bad report", err)
	}
	if err == nil {
		if sv, err := wire.UnmarshalSigned(ver.Signed); err == nil {
			made[sv.Signer] = true // the author: the stored version was checked signed by it
		}
	}
	rws, err := s.st.Rewraps(g.ID, r.Rekey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, internal("bad report", err)
	}
	for _, b := range rws {
		if body, ok := signerOf(b); ok {
			if rw, err := items.UnmarshalRewrap(body); err == nil {
				made[rw.Rewrapper] = true
			}
		}
	}
	return made, nil
}

// badReportNote is "reported by <reporter>; signers <ids>; blame not
// established", each id its first 4 bytes in hex; signers that do not
// fit proto.MaxAlertNote are counted ("and N more").
func badReportNote(reporter [32]byte, signers [][32]byte) string {
	head, tail := fmt.Sprintf("reported by %x; signers ", reporter[:4]), "; blame not established"
	var ids []string
	for i, sg := range signers {
		id := fmt.Sprintf("%x", sg[:4])
		more := ""
		if left := len(signers) - i - 1; left > 0 {
			more = fmt.Sprintf(", and %d more", left)
		}
		if len(head)+len(strings.Join(append(ids, id), ", "))+len(more)+len(tail) > proto.MaxAlertNote {
			return head + strings.Join(ids, ", ") + fmt.Sprintf(", and %d more", len(signers)-i) + tail
		}
		ids = append(ids, id)
	}
	return head + strings.Join(ids, ", ") + tail
}

// badReportNames reports whether the KindBadReport record body b (the
// signed report) names id as a signer: such a record is never shown to
// id (canRead), as an alert is never shown to its subject. A body that
// does not decode names no one.
func badReportNames(b []byte, id [32]byte) bool {
	sd, err := wire.UnmarshalSigned(b)
	if err != nil {
		return false
	}
	r, err := proto.UnmarshalBadReport(sd.Body)
	return err == nil && slices.Contains(r.Signers, id)
}
