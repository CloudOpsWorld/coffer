package teamlog

import (
	"bytes"
	"maps"
	"math"
	"slices"
	"strings"
)

// ---- groups (spec §6.2, §9.1; P3-3, P3-5, P3-11, P3-17, P3-20) ----

// Group is a named set of members of one scope. A deleted group stays in
// State.Groups as a tombstone (Deleted, no members) so its id is never used
// again. Rekey counts the entries that took at least one member out of the
// group (P3-5).
//
// Members is shared between a State and its clones (P3-17): it is never
// written in place. A change replaces it with a changed copy.
type Group struct {
	ID      [16]byte
	Scope   string
	Name    string
	Members map[[32]byte]bool
	Rekey   uint32
	Deleted bool
}

// Group returns the live group id.
func (st *State) Group(id [16]byte) (Group, bool) {
	g, ok := st.Groups[id]
	if !ok || g.Deleted {
		return Group{}, false
	}
	return g, true
}

// GroupByName returns the live group of scope whose name equals name
// case-insensitively (fold).
func (st *State) GroupByName(scope, name string) (Group, bool) {
	f := fold(name)
	for _, g := range st.Groups {
		if !g.Deleted && g.Scope == scope && fold(g.Name) == f {
			return g, true
		}
	}
	return Group{}, false
}

// InGroup reports whether key is a member of the live group id.
func (st *State) InGroup(id [16]byte, key [32]byte) bool {
	g, ok := st.Group(id)
	return ok && g.Members[key]
}

// GroupMembers is the members of the live group id, sorted by key id; nil
// for no such group.
func (st *State) GroupMembers(id [16]byte) [][32]byte {
	g, ok := st.Group(id)
	if !ok || len(g.Members) == 0 {
		return nil
	}
	out := slices.Collect(maps.Keys(g.Members))
	slices.SortFunc(out, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// GroupsOf is the live groups key is a member of, sorted by id.
func (st *State) GroupsOf(key [32]byte) [][16]byte {
	var out [][16]byte
	for id, g := range st.Groups {
		if !g.Deleted && g.Members[key] {
			out = append(out, id)
		}
	}
	slices.SortFunc(out, func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// ScopeGroups is the live groups of scope, sorted by name.
func (st *State) ScopeGroups(scope string) []Group {
	var out []Group
	for _, g := range st.Groups {
		if !g.Deleted && g.Scope == scope {
			out = append(out, g)
		}
	}
	slices.SortFunc(out, func(a, b Group) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// inScope reports whether key is a member of scope (Member.Scopes; an admin
// role alone does not count).
func (st *State) inScope(key [32]byte, scope string) bool {
	m, ok := st.Members[key]
	return ok && slices.Contains(m.Scopes, scope)
}

// groupMembersNeed is the distinct admin signatures a GroupMembers entry
// needs (P3-20): 2, or for an entry with any addition the highest k of the
// scope's standard and sensitive policies when that is more. An added
// member receives every live grant of the group, so adding must take as
// many admins as approving.
func (st *State) groupMembersNeed(scope string, adds bool) int {
	need := 2
	if adds {
		for _, tier := range openTiers {
			need = max(need, int(st.Policy(scope, tier).K))
		}
	}
	return need
}

// liveGroup finds the live group id for a rule.
func (st *State) liveGroup(id [16]byte, what string) (Group, error) {
	g, ok := st.Group(id)
	if !ok {
		return Group{}, rule("%s: no group %x", what, id)
	}
	return g, nil
}

// groupCreate: 2 distinct admins of the scope; a non-zero id never used
// before (tombstones included); a valid name unique among the scope's live
// groups under fold.
func (st *State) groupCreate(e Entry) error {
	var b GroupCreate
	if err := openBody(st, e, &b, "group create"); err != nil {
		return err
	}
	if _, ok := st.Scopes[b.Scope]; !ok {
		return rule("group create: no scope %q", b.Scope)
	}
	if err := st.sigs(e, st.scopeAdminKeys(b.Scope), b.Proposer, 2, "group create"); err != nil {
		return err
	}
	if b.GroupID == ([16]byte{}) {
		return rule("group create: zero group id")
	}
	if _, used := st.Groups[b.GroupID]; used {
		return rule("group create: group id %x is already used", b.GroupID)
	}
	if !validText(b.Name) {
		return rule("group create: bad name")
	}
	if g, taken := st.GroupByName(b.Scope, b.Name); taken {
		return rule("group create: scope %q has a group %q (names compare case-insensitively)", b.Scope, g.Name)
	}
	st.Groups[b.GroupID] = Group{ID: b.GroupID, Scope: b.Scope, Name: b.Name, Members: map[[32]byte]bool{}}
	return nil
}

// groupDelete: 2 distinct admins of the group's scope. The group may have
// members (P3-11); it becomes a tombstone with none.
func (st *State) groupDelete(e Entry) error {
	var b GroupDelete
	if err := openBody(st, e, &b, "group delete"); err != nil {
		return err
	}
	g, err := st.liveGroup(b.GroupID, "group delete")
	if err != nil {
		return err
	}
	if err := st.sigs(e, st.scopeAdminKeys(g.Scope), b.Proposer, 2, "group delete"); err != nil {
		return err
	}
	g.Deleted = true
	g.Members = nil
	st.Groups[b.GroupID] = g
	return nil
}

// groupMembers: the admins of the group's scope, as many as
// groupMembersNeed says (P3-20); refused outright when that is more than
// an entry can carry (MaxSigs). The lists are disjoint and not both
// empty; every added key is a member of the scope and not yet in the
// group; every removed key is in it. Any removal raises Rekey by 1 (P3-5).
func (st *State) groupMembers(e Entry) error {
	var b GroupMembers
	if err := openBody(st, e, &b, "group members"); err != nil {
		return err
	}
	g, err := st.liveGroup(b.GroupID, "group members")
	if err != nil {
		return err
	}
	need := st.groupMembersNeed(g.Scope, len(b.Add) > 0)
	if need > MaxSigs {
		return rule("group members: adding to a group of scope %q needs %d signatures, more than %d", g.Scope, need, MaxSigs)
	}
	if err := st.sigs(e, st.scopeAdminKeys(g.Scope), b.Proposer, need, "group members"); err != nil {
		return err
	}
	if len(b.Add) == 0 && len(b.Remove) == 0 {
		return rule("group members: no change")
	}
	// Both lists are strictly ascending (the decoder checks), so a merge
	// finds a key in both.
	for i, j := 0, 0; i < len(b.Add) && j < len(b.Remove); {
		switch c := bytes.Compare(b.Add[i][:], b.Remove[j][:]); {
		case c == 0:
			return rule("group members: a key is both added and removed")
		case c < 0:
			i++
		default:
			j++
		}
	}
	for _, k := range b.Add {
		if !st.inScope(k, g.Scope) {
			return rule("group members: %x is not a member of scope %q", k, g.Scope)
		}
		if g.Members[k] {
			return rule("group members: %x is already in the group", k)
		}
	}
	for _, k := range b.Remove {
		if !g.Members[k] {
			return rule("group members: %x is not in the group", k)
		}
	}
	if len(b.Remove) > 0 && rekeyExhausted(g) {
		return rule("group members: %s", errRekeyExhausted)
	}
	ms := maps.Clone(g.Members) // copy on write (P3-17)
	if ms == nil {
		ms = make(map[[32]byte]bool, len(b.Add))
	}
	for _, k := range b.Add {
		ms[k] = true
	}
	for _, k := range b.Remove {
		delete(ms, k)
	}
	g.Members = ms
	if len(b.Remove) > 0 {
		g.Rekey++
	}
	st.Groups[b.GroupID] = g
	return nil
}

// errRekeyExhausted is the refusal of a removal from a group whose Rekey
// cannot rise again (fail closed: a wrapped count would reuse old keys'
// numbers).
const errRekeyExhausted = "re-key count exhausted; delete and re-create the group"

// maxRekey is the highest Rekey a group may reach: MaxUint32 itself is
// the protocol's "latest" and "none" marker (proto.LatestRekey, NoRekey),
// so no key may ever be at that count (M-6).
const maxRekey = math.MaxUint32 - 1

// rekeyExhausted reports whether g's Rekey cannot rise again (fail closed).
func rekeyExhausted(g Group) bool { return g.Rekey >= maxRekey }

// checkLeaveGroups refuses, before memberRemove writes anything, a removal
// that would take key out of a live group of scope whose Rekey is at its
// maximum.
func (st *State) checkLeaveGroups(key [32]byte, scope string) error {
	for _, g := range st.Groups {
		if !g.Deleted && g.Scope == scope && g.Members[key] && rekeyExhausted(g) {
			return rule("member remove: group %q: %s", g.Name, errRekeyExhausted)
		}
	}
	return nil
}

// leaveGroups takes key out of every live group of scope that holds it,
// raising each one's Rekey (P3-5), copying each changed member map (P3-17).
// memberRemove calls it after all of its checks (checkLeaveGroups among
// them).
func (st *State) leaveGroups(key [32]byte, scope string) {
	for id, g := range st.Groups {
		if g.Deleted || g.Scope != scope || !g.Members[key] {
			continue
		}
		g.Members = maps.Clone(g.Members)
		delete(g.Members, key)
		g.Rekey++
		st.Groups[id] = g
	}
}
