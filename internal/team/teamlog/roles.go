package teamlog

import (
	"bytes"
	"crypto/ed25519"
	"maps"
	"slices"
)

// RoleHistory is when each key held each admin role, by log size: a
// setting signed at a log size (proto.Setting.LogSize) is judged on the
// roles its signers held then, so a signer demoted or removed later does
// not undo it. It holds the raw roles only (team admin per key, scope
// admin per scope and key, and each scope's life), one event per change,
// so it grows with the admin changes, not with the members or entries.
//
// It covers the log sizes From to At: Note is fed every state from the
// genesis on (the server's replay and appends, the client's verified
// walk). Past MaxRoleEvents events it is compacted to the roles at its
// latest size, and covers only from there: a size it does not cover is
// judged by no one (Covers false), never guessed.
//
// The zero value covers nothing. Copies share their events; Clip before
// handing a copy to code that Notes into it while the original is read.
type RoleHistory struct {
	from, at uint64
	ev       []roleEvent
	// signers is the log's signer set (nodes, witnesses, quorum) from
	// each log size on where it changed (T11-4: a head is judged by the
	// set at its size, SignersAt). It changes only at node- and
	// witness-set entries, so it stays small; a restart keeps only the
	// set at the new From.
	signers []signerEvent
}

// Signers is the set of keys that sign the log's heads at one log size:
// the nodes (the log role signs) and the witnesses with their quorum.
type Signers struct {
	Nodes     []Node
	Witnesses []ed25519.PublicKey
	Quorum    uint8
}

type signerEvent struct {
	seq uint64
	set Signers
}

func signersOf(st *State) Signers {
	return Signers{Nodes: slices.Clone(st.Nodes), Witnesses: slices.Clone(st.Witnesses), Quorum: st.Quorum}
}

func (a Signers) equal(b Signers) bool {
	return a.Quorum == b.Quorum && slices.EqualFunc(a.Nodes, b.Nodes, func(x, y Node) bool {
		return x.Role == y.Role && x.Addr == y.Addr && x.Key.Equal(y.Key)
	}) && slices.EqualFunc(a.Witnesses, b.Witnesses, func(x, y ed25519.PublicKey) bool { return x.Equal(y) })
}

// SignersAt is the log's signer set at log size n (the state with n
// entries: the set its heads are signed by, CheckHeadSigners); false for
// a size h does not cover.
func (h *RoleHistory) SignersAt(n uint64) (Signers, bool) {
	if !h.Covers(n) {
		return Signers{}, false
	}
	for i := len(h.signers) - 1; i >= 0; i-- {
		if h.signers[i].seq <= n {
			return h.signers[i].set, true
		}
	}
	return Signers{}, false
}

// MaxRoleEvents caps a RoleHistory's events (a var for tests).
var MaxRoleEvents = 1 << 14

type roleKind uint8

const (
	roleTeamAdmin  roleKind = 1 + iota // a team admin (scope "")
	roleScopeAdmin                     // an admin of the scope
	roleScopeLive                      // the scope exists (zero id)
)

type roleKey struct {
	kind  roleKind
	scope string
	id    [32]byte
}

// roleEvent: from log size seq on, key is held (on) or not.
type roleEvent struct {
	key roleKey
	seq uint64
	on  bool
}

// From is the first log size h covers (0: none).
func (h *RoleHistory) From() uint64 { return h.from }

// At is the last log size h covers (0: none).
func (h *RoleHistory) At() uint64 { return h.at }

// Len is the number of events h holds.
func (h *RoleHistory) Len() int { return len(h.ev) }

// Covers reports whether h knows the roles at log size n.
func (h *RoleHistory) Covers(n uint64) bool { return h.from > 0 && h.from <= n && n <= h.at }

// Clip returns a copy of h whose Notes never write into h's events.
func (h RoleHistory) Clip() RoleHistory {
	h.ev = h.ev[:len(h.ev):len(h.ev)]
	h.signers = h.signers[:len(h.signers):len(h.signers)]
	return h
}

// Note records next, the state after one more entry of kind k than prev
// (prev nil: next is the genesis state). A next that does not follow the
// last state noted (a gap, or the first Note of a history started past
// the genesis) restarts h at next: it covers from there.
func (h *RoleHistory) Note(prev, next *State, k Kind) {
	if next == nil {
		return
	}
	switch {
	case prev == nil || h.at == 0 || prev.Seq != h.at || next.Seq != h.at+1:
		h.restart(next)
		return
	case changesRoles(k):
		h.diff(prev, next)
	}
	if set := signersOf(next); !set.equal(h.signers[len(h.signers)-1].set) {
		h.signers = append(h.signers, signerEvent{next.Seq, set})
	}
	h.at = next.Seq
	if len(h.ev) > MaxRoleEvents {
		h.restart(next)
	}
}

// changesRoles reports whether an entry of kind k can change a role or a
// scope's life (a member removal cannot: R8 refuses one for an admin).
func changesRoles(k Kind) bool {
	switch k {
	case KindTeamAdminAdd, KindTeamAdminRemove, KindScopeAdminAdd, KindScopeAdminRemove, KindScopeCreate, KindScopeDelete:
		return true
	}
	return false
}

// restart forgets h and records the roles of st, covering from st.Seq.
func (h *RoleHistory) restart(st *State) {
	h.ev = nil
	h.signers = []signerEvent{{st.Seq, signersOf(st)}}
	h.from, h.at = st.Seq, st.Seq
	for _, id := range sortedIDs(st.TeamAdmins) {
		h.ev = append(h.ev, roleEvent{key: roleKey{kind: roleTeamAdmin, id: id}, seq: st.Seq, on: true})
	}
	for _, s := range slices.Sorted(maps.Keys(st.Scopes)) {
		h.ev = append(h.ev, roleEvent{key: roleKey{kind: roleScopeLive, scope: s}, seq: st.Seq, on: true})
		for _, id := range sortedIDs(st.Scopes[s]) {
			h.ev = append(h.ev, roleEvent{key: roleKey{kind: roleScopeAdmin, scope: s, id: id}, seq: st.Seq, on: true})
		}
	}
}

// diff appends the roles that differ between prev and next, at next.Seq.
func (h *RoleHistory) diff(prev, next *State) {
	set := func(key roleKey, was, is bool) {
		if was != is {
			h.ev = append(h.ev, roleEvent{key: key, seq: next.Seq, on: is})
		}
	}
	for _, id := range sortedIDs(union(prev.TeamAdmins, next.TeamAdmins)) {
		set(roleKey{kind: roleTeamAdmin, id: id}, prev.TeamAdmins[id], next.TeamAdmins[id])
	}
	names := maps.Clone(prev.Scopes)
	maps.Copy(names, next.Scopes)
	for _, s := range slices.Sorted(maps.Keys(names)) {
		pa, wasLive := prev.Scopes[s]
		na, isLive := next.Scopes[s]
		set(roleKey{kind: roleScopeLive, scope: s}, wasLive, isLive)
		for _, id := range sortedIDs(union(pa, na)) {
			set(roleKey{kind: roleScopeAdmin, scope: s, id: id}, pa[id], na[id])
		}
	}
}

func union(a, b map[[32]byte]bool) map[[32]byte]bool {
	out := maps.Clone(a)
	if out == nil {
		out = make(map[[32]byte]bool, len(b))
	}
	maps.Copy(out, b)
	return out
}

func sortedIDs(m map[[32]byte]bool) [][32]byte {
	return slices.SortedFunc(maps.Keys(m), func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
}

// held reports whether key was held at log size n (h covers n).
func (h *RoleHistory) held(key roleKey, n uint64) bool {
	for i := len(h.ev) - 1; i >= 0; i-- {
		if e := h.ev[i]; e.seq <= n && e.key == key {
			return e.on
		}
	}
	return false
}

// HeldAdmin reports whether id held an admin role (team admin, or admin
// of a scope) at any log size h covers.
func (h *RoleHistory) HeldAdmin(id [32]byte) bool {
	for _, e := range h.ev {
		if e.on && e.key.id == id && e.key.kind != roleScopeLive {
			return true
		}
	}
	return false
}

// TeamAdminAt reports whether id was a team admin at log size n; false
// for a size h does not cover.
func (h *RoleHistory) TeamAdminAt(id [32]byte, n uint64) bool {
	return h.Covers(n) && h.held(roleKey{kind: roleTeamAdmin, id: id}, n)
}

// AdminAt reports whether id held an admin role at log size n: a team
// admin, or an admin of a scope that existed then; false for a size h
// does not cover.
func (h *RoleHistory) AdminAt(id [32]byte, n uint64) bool {
	if !h.Covers(n) {
		return false
	}
	if h.held(roleKey{kind: roleTeamAdmin, id: id}, n) {
		return true
	}
	seen := make(map[string]bool)
	for _, e := range h.ev {
		if e.key.kind != roleScopeAdmin || e.key.id != id || seen[e.key.scope] {
			continue
		}
		seen[e.key.scope] = true
		if h.ScopeAdminAt(e.key.scope, id, n) {
			return true
		}
	}
	return false
}

// ScopeAdminAt reports whether id was one of scope's admins at log size n
// (State.ScopeAdmins then: the scope existed, and id was a team admin or
// an admin of the scope; every admin is a member, R8); false for a size
// h does not cover.
func (h *RoleHistory) ScopeAdminAt(scope string, id [32]byte, n uint64) bool {
	if !h.Covers(n) || !h.held(roleKey{kind: roleScopeLive, scope: scope}, n) {
		return false
	}
	return h.held(roleKey{kind: roleTeamAdmin, id: id}, n) || h.held(roleKey{kind: roleScopeAdmin, scope: scope, id: id}, n)
}
