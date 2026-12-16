package server

import (
	"errors"
	"slices"
	"time"

	"coffer/internal/team/groupkey"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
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
	sk, err := wire.UnmarshalSigned(rec.Signed)
	if err != nil {
		return store.GroupKeyRec{}, groupkey.Key{}, internal("group key", err)
	}
	k, err := groupkey.UnmarshalKey(sk.Body)
	if err != nil || k.TeamID != s.cur.TeamID || k.GroupID != group || k.Rekey != grp.Rekey || k.Class != groupkey.ClassMember || k.Hash() != rec.KeyHash {
		return store.GroupKeyRec{}, groupkey.Key{}, internal("group key", errors.New("a stored key that is not the record's"))
	}
	return rec, k, nil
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
// the group's current rekey and complete key (groupKeyCurrent).
func (s *Server) groupApprovable(ver items.Version, app items.Approval, need int) *proto.Error {
	if err := items.CheckGroupApprovable(s.cur, ver.Scope, ver.Tier, app.Group, need); err != nil {
		return itemErr(err, false)
	}
	return s.groupKeyCurrent(app)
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
