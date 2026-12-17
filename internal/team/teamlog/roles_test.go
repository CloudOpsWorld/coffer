package teamlog

import (
	"crypto/ed25519"
	"slices"
	"testing"
)

// rolesWorld applies a log that grants and takes every admin role, and
// returns the state at each size (index n: the state of size n) with the
// entry kinds.
func rolesWorld(t *testing.T) ([]*State, []Kind, []key) {
	t.Helper()
	w := newWorld(t, 1, 1)
	ks := keys(t, 4)
	A, B, m, c := w.founders[0], w.founders[1], ks[2], ks[3]
	states := []*State{nil}
	kinds := []Kind{0}
	st := w.start(t)
	states, kinds = append(states, st), append(kinds, KindGenesis)
	step := func(e Entry) {
		st = mustApply(t, st, e)
		states, kinds = append(states, st), append(kinds, e.Kind)
	}
	step(scopeCreate(st, "eng", A, A, B))                                                                            // 2
	step(memberAdd(st, m, "m", "eng", A, A, B))                                                                      // 3
	step(scopeAdminAdd(st, m, "eng", A, A, B))                                                                       // 4
	step(teamAdminAdd(st, m, A, A, B))                                                                               // 5
	step(teamAdminRemove(st, A, B, B, m))                                                                            // 6
	step(scopeAdminRemove(st, m, "eng", B, B, m))                                                                    // 7
	step(memberAdd(st, c, "c", "eng", B, B, m))                                                                      // 8
	step(scopeCreate(st, "tmp", B, B, m))                                                                            // 9
	step(scopeAdminAdd(st, c, "tmp", B, B, m))                                                                       // 10: c is in eng only, but admins any scope
	step(scopeAdminRemove(st, c, "tmp", B, B, m))                                                                    // 11
	step(mkEntry(KindScopeDelete, ScopeChange{Header: header(st, B), Scope: "tmp"}.Marshal(), B.id.Sign, m.id.Sign)) // 12
	wit, _, _ := ed25519.GenerateKey(nil)
	step(witnessSet(st, append(slices.Clone(st.Witnesses), wit), 2, B, B, m)) // 13: a witness added, the quorum raised (T11-4)
	step(scopeCreate(st, "eng2", B, B, m))                                    // 14
	return states, kinds, []key{A, B, m, c}
}

// checkRoles compares h's answers at every size in [lo, hi] with the
// state of that size, and checks it answers false outside what it covers.
func checkRoles(t *testing.T, h *RoleHistory, states []*State, ks []key, lo, hi uint64) {
	t.Helper()
	if h.From() != lo || h.At() != hi {
		t.Fatalf("covers %d to %d, want %d to %d", h.From(), h.At(), lo, hi)
	}
	for n := uint64(0); n < uint64(len(states))+1; n++ {
		in := n >= lo && n <= hi
		if h.Covers(n) != in {
			t.Fatalf("Covers(%d) = %v", n, !in)
		}
		for _, k := range ks {
			for _, s := range []string{"eng", "tmp", "none"} {
				want := in && slices.Contains(states[n].ScopeAdmins(s), k.kid())
				if got := h.ScopeAdminAt(s, k.kid(), n); got != want {
					t.Errorf("ScopeAdminAt(%s, %x, %d) = %v, want %v", s, kidShort(k), n, got, want)
				}
			}
			want := in && states[n].TeamAdmins[k.kid()]
			if got := h.TeamAdminAt(k.kid(), n); got != want {
				t.Errorf("TeamAdminAt(%x, %d) = %v, want %v", kidShort(k), n, got, want)
			}
			admin := want
			if in {
				for s := range states[n].Scopes {
					admin = admin || slices.Contains(states[n].ScopeAdmins(s), k.kid())
				}
			}
			if got := h.AdminAt(k.kid(), n); got != admin {
				t.Errorf("AdminAt(%x, %d) = %v, want %v", kidShort(k), n, got, admin)
			}
		}
		set, ok := h.SignersAt(n)
		if ok != in || in && !set.equal(signersOf(states[n])) {
			t.Errorf("SignersAt(%d) = %+v %v, want the state's (%d witnesses, quorum %d)", n, set, ok, len(states[n].Witnesses), states[n].Quorum)
		}
	}
}

// TestRoleHistoryMatchesStates (T6-1): fed every state from the genesis,
// the history answers, at every log size, exactly what that size's state
// says of every key's team-admin and scope-admin role (a scope's life
// included), and nothing for a size past it or before the genesis.
func TestRoleHistoryMatchesStates(t *testing.T) {
	states, kinds, ks := rolesWorld(t)
	var h RoleHistory
	for n := 1; n < len(states); n++ {
		h.Note(states[n-1], states[n], kinds[n])
	}
	checkRoles(t, &h, states, ks, 1, uint64(len(states)-1))
	// Only role changes add events (a member added adds none).
	if h.Len() != 12 { // 2 founders, then 1 per role or scope change (a witness change adds none)
		t.Fatalf("%d events for %d entries", h.Len(), len(states)-1)
	}
}

// TestRoleHistoryRestarts (T6-1): a history started past the genesis, or
// fed a state that does not follow the last one, covers only from there;
// compacted past MaxRoleEvents, it covers from the size it compacted at
// and still answers right there and after.
func TestRoleHistoryRestarts(t *testing.T) {
	states, kinds, ks := rolesWorld(t)
	last := uint64(len(states) - 1)

	var mid RoleHistory
	for n := 5; n < len(states); n++ {
		mid.Note(states[n-1], states[n], kinds[n])
	}
	checkRoles(t, &mid, states, ks, 5, last)

	var gap RoleHistory
	for n := 1; n < len(states); n++ {
		if n == 7 {
			continue // state 7 never noted: 8 restarts it
		}
		gap.Note(states[n-1], states[n], kinds[n])
	}
	checkRoles(t, &gap, states, ks, 8, last)

	old := MaxRoleEvents
	MaxRoleEvents = 4
	defer func() { MaxRoleEvents = old }()
	var capped RoleHistory
	for n := 1; n < len(states); n++ {
		capped.Note(states[n-1], states[n], kinds[n])
		if capped.Len() > MaxRoleEvents && capped.From() != capped.At() {
			t.Fatalf("at %d: %d events", n, capped.Len())
		}
	}
	if capped.From() <= 1 || capped.At() != last {
		t.Fatalf("capped covers %d to %d", capped.From(), capped.At())
	}
	checkRoles(t, &capped, states, ks, capped.From(), last)
}

// TestRoleHistoryClip: a clipped copy noted into never changes the
// original's answers (the client's walk notes into a copy it may drop).
func TestRoleHistoryClip(t *testing.T) {
	states, kinds, ks := rolesWorld(t)
	var h RoleHistory
	for n := 1; n <= 5; n++ {
		h.Note(states[n-1], states[n], kinds[n])
	}
	h.ev = slices.Grow(h.ev, 64) // spare capacity a careless append would write into
	cp := h.Clip()
	for n := 6; n < len(states); n++ {
		cp.Note(states[n-1], states[n], kinds[n])
	}
	checkRoles(t, &h, states, ks, 1, 5)
	checkRoles(t, &cp, states, ks, 1, uint64(len(states)-1))
}

func kidShort(k key) []byte { id := k.kid(); return id[:4] }
