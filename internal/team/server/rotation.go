package server

import (
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/flagset"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Rotation lists (P6-16, spec §9.4). At each log entry that takes a key
// out of the team, an admin role, a group or a scope, the server flags
// the item versions that key could open, before it appends the entry
// (appendEntry): over-flagging is safe, a missed flag is not. An admin
// re-versions a flagged item with `coffer team edit` (the server has no
// plaintext); a newer version resolves its flags. Decoys are flagged and
// listed as any other item: the lists go to the admins of the scope, who
// know its decoys.

// flagID is what makes two flags of one batch the same.
type flagID struct {
	item   [16]byte
	v      uint64
	member [32]byte
	reason uint8
}

// removalFlags computes the flags of the entry that takes the state from
// old to ns (P6-16), at now, from memory only (no release file is read):
//   - a key that left the team: each version released to it within
//     RotationWindow (s.rot) is flagged FlagReleased, FlagAdminReleased
//     if it was an admin of the version's scope (or a team admin) when
//     it was released (s.roles at the release's log size); when the
//     history does not cover the release (one read back at load, or
//     compacted away), if it held an admin role on old or any the
//     history covers (an admin loses its roles before it can be
//     removed); a key that left a scope (and stayed in the team): the
//     same, for the versions of that scope;
//   - a key that lost the admin role of a scope (left the team, demoted,
//     or the scope deleted): each current version of that scope whose
//     epoch-0 K is 1 (the job index's bornK: every admin of its time
//     held a_v) is flagged FlagAdminK1. A scope deleted takes the role
//     from each of its admins, team admins included, so each is flagged
//     for each such version: over-flagging, accepted (review minor 3):
//     the versions are listed once per admin, and one new version
//     resolves them all;
//   - a key that left a group (removed from it, the group deleted, or
//     with its scope or the team): each version of a complete grant to
//     the group whose [created, notAfter] overlaps RotationWindow (the
//     store's grant index), whether or not the key fetched it, is
//     flagged FlagGroupGrant.
//
// A flag repeated is kept once (its latest time). The result is sorted
// (chain.CompareFlags). Call with s.mu held.
func (s *Server) removalFlags(old, ns *teamlog.State, now time.Time) []chain.Flag {
	if old == nil || ns == nil {
		return nil
	}
	from, t := now.Add(-RotationWindow).Unix(), now.Unix()
	set := make(map[flagID]chain.Flag)
	add := func(f chain.Flag) {
		k := flagID{f.Item, f.V, f.Member, f.Reason}
		if cur, ok := set[k]; !ok || f.Time > cur.Time {
			set[k] = f
		}
	}
	for id, m := range old.Members {
		nm, still := ns.Members[id]
		var lost map[string]bool // scopes left, while in the team
		if still {
			for _, sc := range m.Scopes {
				if !slices.Contains(nm.Scopes, sc) {
					if lost == nil {
						lost = make(map[string]bool)
					}
					lost[sc] = true
				}
			}
			if lost == nil {
				continue
			}
		}
		everAdmin := wasAdmin(old, id) || s.roles.HeldAdmin(id) // the label when the history does not cover a release
		for k, r := range s.rot[id] {
			if r.Time < from || still && !lost[r.Scope] {
				continue
			}
			admin := everAdmin
			if r.Seq != 0 && s.roles.Covers(r.Seq) {
				admin = s.roles.ScopeAdminAt(r.Scope, id, r.Seq)
			}
			reason := chain.FlagReleased
			if admin {
				reason = chain.FlagAdminReleased
			}
			add(chain.Flag{Item: k.Item, V: k.V, Scope: r.Scope, Reason: reason, Member: id, Time: r.Time})
		}
	}
	for id := range old.Members {
		lost := lostAdminScopes(old, ns, id)
		if len(lost) == 0 {
			continue
		}
		for sc := range lost {
			for item := range s.idxScope[sc] { // the scope's items only (M2)
				if j := s.idx[item]; j != nil && j.bornK == 1 {
					add(chain.Flag{Item: item, V: j.ver.V, Scope: j.ver.Scope, Reason: chain.FlagAdminK1, Member: id, Time: t})
				}
			}
		}
	}
	left := make(map[[16]byte][][32]byte) // group → the keys that left it
	for gid, g := range old.Groups {
		if g.Deleted {
			continue
		}
		ng, live := ns.Group(gid)
		for m := range g.Members {
			if !live || !ng.Members[m] {
				left[gid] = append(left[gid], m)
			}
		}
	}
	for gid, ms := range left {
		for _, g := range s.st.GroupGrants(gid) { // the group's complete grants only (M2)
			if g.Created > t || g.NotAfter != 0 && g.NotAfter < from {
				continue
			}
			for _, m := range ms {
				add(chain.Flag{Item: g.ItemID, V: g.V, Scope: g.Scope, Reason: chain.FlagGroupGrant, Member: m, Time: t})
			}
		}
	}
	out := make([]chain.Flag, 0, len(set))
	for _, f := range set {
		out = append(out, f)
	}
	slices.SortFunc(out, chain.CompareFlags)
	return out
}

// wasAdmin reports whether id is a team admin or an admin of any scope on
// st.
func wasAdmin(st *teamlog.State, id [32]byte) bool {
	if st.TeamAdmins[id] {
		return true
	}
	for _, as := range st.Scopes {
		if as[id] {
			return true
		}
	}
	return false
}

// lostAdminScopes is the scopes id administers on old (a team admin:
// every scope) and not on ns, nil when none.
func lostAdminScopes(old, ns *teamlog.State, id [32]byte) map[string]bool {
	if !wasAdmin(old, id) {
		return nil
	}
	var lost map[string]bool
	for sc := range old.Scopes {
		if slices.Contains(old.ScopeAdmins(sc), id) && !slices.Contains(ns.ScopeAdmins(sc), id) {
			if lost == nil {
				lost = make(map[string]bool)
			}
			lost[sc] = true
		}
	}
	return lost
}

// storeFlags stores the flags of an entry not yet appended (appendEntry)
// and records them in one KindFlag record (its body the flags, U32 n ‖ n
// × Bytes(flag); none when over chain.MaxBody, the record keeping their
// digest), for the team admins (scope ""). A failure refuses the entry
// (CodeInternal); flags stored for an entry that is then not appended
// are harmless over-flags. Call with s.mu held.
func (s *Server) storeFlags(fs []chain.Flag) *proto.Error {
	if len(fs) == 0 {
		return nil
	}
	if storeFail != nil && storeFail("flags") {
		return internal("append: rotation flags", errors.New("injected"))
	}
	if err := s.st.AddFlags(fs, s.now().Unix()); err != nil {
		return internal("append: rotation flags", err)
	}
	var e wire.Enc
	e.U32(uint32(len(fs)))
	for _, f := range fs {
		e.Bytes(f.Marshal())
	}
	body := e.Out()
	if _, perr := s.record(chain.Record{Kind: chain.KindFlag, Actor: s.nodeID, Digest: sha256.Sum256(body), Body: recordBody(body)}); perr != nil {
		return perr
	}
	return nil
}

// rotateList answers TypeRotateList (P6-16): the flags of the scopes the
// caller administers (a team admin: every scope, a deleted one included),
// of r.Scope only when it is set, each with its item's current version;
// without All only those not resolved. With Released, every (item,
// version, member) released within RotationWindow (s.rotIdx), Reason 0.
// Sorted by scope, item, version, member and reason; the page starts
// strictly after r.After's key and holds at most proto.MaxRotateList.
//
// A caller who administers none of the scopes gets the empty page at
// once, the same bytes as an admin with nothing to list, before any
// index is read (review I2). A page costs O(page + log n): the store's
// FlagPage, or flagset.Page over s.rotIdx, plus the releases past the
// window that the hourly prune has not yet taken (one hour's at most).
func (s *Server) rotateList(ss *session, body []byte, now time.Time) ([]byte, *proto.Error) {
	r, err := proto.UnmarshalRotateListReq(body)
	if err != nil {
		return nil, malformed("rotate list", err)
	}
	var scopes []string // nil: every scope (a team admin)
	switch {
	case !s.cur.TeamAdmins[ss.id]:
		for sc := range s.cur.Scopes {
			if (r.Scope == "" || sc == r.Scope) && s.isAdminOf(ss.id, sc) {
				scopes = append(scopes, sc)
			}
		}
		if len(scopes) == 0 {
			return proto.RotateList{}.Marshal(), nil
		}
	case r.Scope != "":
		scopes = []string{r.Scope}
	}
	s.rotPages++
	var out proto.RotateList
	if r.Released {
		from := now.Add(-RotationWindow).Unix()
		fs, more := flagset.Page(s.rotIdx, scopes, r.After, proto.MaxRotateList, func(f chain.Flag) bool { return f.Time >= from }, &s.rotSteps)
		for _, f := range fs {
			out.Flags = append(out.Flags, proto.FlagView{Flag: f, Current: s.st.CurrentV(f.Item)})
		}
		out.More = more
	} else {
		out.Flags, out.More = s.st.FlagPage(scopes, r.After, r.All, proto.MaxRotateList)
	}
	return out.Marshal(), nil
}
