package teamlog

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func policySet(st *State, scope string, tier, k uint8, ceiling uint64, reason bool, p key, signers ...key) Entry {
	b := PolicySet{Header: header(st, p), Scope: scope, Tier: tier, K: k, Ceiling: ceiling, ReasonRequired: reason}
	return mkEntry(KindPolicySet, b.Marshal(), privs(signers)...)
}

// setPolicy applies a policy entry signed by both founders.
func (w *world) setPolicy(t testing.TB, st *State, scope string, tier, k uint8, ceiling uint64, reason bool) *State {
	t.Helper()
	A, B := w.founders[0], w.founders[1]
	return mustApply(t, st, policySet(st, scope, tier, k, ceiling, reason, A, A, B))
}

// opsWorld starts a team with scope "ops" whose scope admins are extra
// members ks[2:2+nScopeAdmins]; the founders are its team admins.
func opsWorld(t testing.TB, nScopeAdmins int) (*world, *State, []key) {
	t.Helper()
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	ks := keys(t, 2+nScopeAdmins+3)
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "ops", A, A, B))
	for i := 0; i < nScopeAdmins; i++ {
		m := ks[2+i]
		st = mustApply(t, st, memberAdd(st, m, "sa"+string(rune('a'+i)), "ops", A, A, B))
		st = mustApply(t, st, scopeAdminAdd(st, m, "ops", A, A, B))
	}
	return w, st, ks
}

func wantErr(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("want %v, got %v", want, err)
	}
}

func TestPolicyDefaults(t *testing.T) {
	_, st, _ := opsWorld(t, 0)
	for _, tier := range []uint8{TierStandard, TierSensitive, TierTop} {
		if got, want := st.Policy("ops", tier), DefaultPolicy(tier); got != want {
			t.Fatalf("tier %d: %+v, want %+v", tier, got, want)
		}
	}
	if (DefaultPolicy(TierStandard) != Policy{K: 1, Ceiling: 0, ReasonRequired: false}) ||
		(DefaultPolicy(TierSensitive) != Policy{K: 1, Ceiling: 604800, ReasonRequired: true}) ||
		(DefaultPolicy(TierTop) != Policy{K: 2, Ceiling: 86400, ReasonRequired: true}) {
		t.Fatal("defaults differ from §6.5")
	}
	if len(st.Policies) != 0 {
		t.Fatal("defaults must not be stored as explicit entries")
	}
}

func TestPolicySetStrengthen(t *testing.T) {
	w, st, _ := opsWorld(t, 1) // 2 team admins + 1 scope admin = 3
	st = w.setPolicy(t, st, "ops", TierSensitive, 2, 604800, true)
	if got := st.Policy("ops", TierSensitive); got != (Policy{K: 2, Ceiling: 604800, ReasonRequired: true}) {
		t.Fatalf("k raise: %+v", got)
	}
	st = w.setPolicy(t, st, "ops", TierSensitive, 2, 86400, true)
	if got := st.Policy("ops", TierSensitive); got != (Policy{K: 2, Ceiling: 86400, ReasonRequired: true}) {
		t.Fatalf("ceiling: %+v", got)
	}
	st = w.setPolicy(t, st, "ops", TierStandard, 1, 0, true)
	if got := st.Policy("ops", TierStandard); got != (Policy{K: 1, Ceiling: 0, ReasonRequired: true}) {
		t.Fatalf("reason on standard: %+v", got)
	}
	// Standard from "until revoked" to a finite ceiling is a strengthening.
	st = w.setPolicy(t, st, "ops", TierStandard, 1, 86400, true)
	if got := st.Policy("ops", TierStandard); got.Ceiling != 86400 {
		t.Fatalf("standard ceiling: %+v", got)
	}
	if got := st.Policy("ops", TierTop); got != DefaultPolicy(TierTop) {
		t.Fatalf("top changed: %+v", got)
	}
}

func TestPolicySetRules(t *testing.T) {
	w, st, ks := opsWorld(t, 1) // N = 3
	A, B, S := w.founders[0], w.founders[1], ks[2]
	for _, c := range []struct {
		name string
		e    Entry
		want error
	}{
		{"one signature", policySet(st, "ops", TierSensitive, 2, 604800, true, A, A), ErrRule},
		{"scope admin signs", policySet(st, "ops", TierSensitive, 2, 604800, true, A, A, S), ErrRule},
		{"unknown scope", policySet(st, "eng", TierSensitive, 2, 604800, true, A, A, B), ErrRule},
		{"top", policySet(st, "ops", TierTop, 2, 3600, true, A, A, B), ErrNotImplemented},
		{"tier 0", policySet(st, "ops", 0, 1, 3600, true, A, A, B), ErrRule},
		{"tier 4", policySet(st, "ops", 4, 1, 3600, true, A, A, B), ErrRule},
		{"k 0", policySet(st, "ops", TierSensitive, 0, 604800, true, A, A, B), ErrRule},
		{"k = N", policySet(st, "ops", TierSensitive, 3, 604800, true, A, A, B), ErrRule},
		{"sensitive ceiling 0", policySet(st, "ops", TierSensitive, 1, 0, true, A, A, B), ErrRule},
		{"ceiling 30 s", policySet(st, "ops", TierSensitive, 1, 30, true, A, A, B), ErrRule},
		{"standard ceiling 30 s", policySet(st, "ops", TierStandard, 1, 30, false, A, A, B), ErrRule},
		{"sensitive 8 days", policySet(st, "ops", TierSensitive, 1, 8*86400, true, A, A, B), ErrRule},
		{"no change", policySet(st, "ops", TierSensitive, 1, 604800, true, A, A, B), ErrRule},
		{"no change standard", policySet(st, "ops", TierStandard, 1, 0, false, A, A, B), ErrRule},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := st.Clone()
			_, err := Apply(st, c.e)
			wantErr(t, err, c.want)
			if c.want == ErrNotImplemented && errors.Is(err, ErrRule) {
				t.Fatal("top must not be reported as a rule violation")
			}
			if !reflect.DeepEqual(st, before) {
				t.Fatal("Apply mutated its input")
			}
		})
	}
	// The limits themselves are accepted.
	st2 := w.setPolicy(t, st, "ops", TierSensitive, 1, MinCeiling, true)
	if st2.Policy("ops", TierSensitive).Ceiling != MinCeiling {
		t.Fatal("min ceiling")
	}
	st2 = w.setPolicy(t, st, "ops", TierStandard, 1, SensitiveMaxCeiling*10, false)
	if st2.Policy("ops", TierStandard).Ceiling != SensitiveMaxCeiling*10 {
		t.Fatal("standard has no upper bound")
	}
	w.setPolicy(t, st, "ops", TierSensitive, 2, SensitiveMaxCeiling, true) // k = N-1
}

func TestPolicySetWeakening(t *testing.T) {
	w, st, _ := opsWorld(t, 2) // N = 4
	A, B := w.founders[0], w.founders[1]
	st = w.setPolicy(t, st, "ops", TierSensitive, 3, 86400, true)
	st = w.setPolicy(t, st, "ops", TierStandard, 1, 86400, true)
	for _, c := range []struct {
		name string
		e    Entry
	}{
		{"lower k", policySet(st, "ops", TierSensitive, 2, 86400, true, A, A, B)},
		{"lengthen ceiling", policySet(st, "ops", TierSensitive, 3, 2*86400, true, A, A, B)},
		{"standard 1 day to 0", policySet(st, "ops", TierStandard, 1, 0, true, A, A, B)},
		{"drop reason on sensitive", policySet(st, "ops", TierSensitive, 3, 86400, false, A, A, B)},
		{"drop reason on standard", policySet(st, "ops", TierStandard, 1, 86400, false, A, A, B)},
		{"weaken one, strengthen another", policySet(st, "ops", TierSensitive, 2, 3600, true, A, A, B)},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := st.Clone()
			ns, err := Apply(st, c.e)
			wantErr(t, err, ErrNeedsKeyCheck)
			if ns != nil || !reflect.DeepEqual(st, before) {
				t.Fatal("state changed")
			}
		})
	}
	// Lowering a default (sensitive's ceiling from 7 days) is a strengthening,
	// but dropping a default requirement is a weakening.
	w0, st0, _ := opsWorld(t, 0)
	A0, B0 := w0.founders[0], w0.founders[1]
	_, err := Apply(st0, policySet(st0, "ops", TierSensitive, 1, 604800, false, A0, A0, B0))
	wantErr(t, err, ErrNeedsKeyCheck)
}

func TestRemovalKeepsK(t *testing.T) {
	// PF-1: 2 team admins + 2 scope admins, sensitive k = 3.
	w, st, ks := opsWorld(t, 2)
	A, B, S1, S2 := w.founders[0], w.founders[1], ks[2], ks[3]
	st = w.setPolicy(t, st, "ops", TierSensitive, 3, 604800, true)

	// 4 → 3 admins: still k, so accepted, and the tier is stuck.
	st = mustApply(t, st, scopeAdminRemove(st, S1, "ops", A, A, B))
	if got := st.Stuck(); !reflect.DeepEqual(got, []StuckTier{{Scope: "ops", Tier: TierSensitive, Admins: 3, K: 3}}) {
		t.Fatalf("stuck: %+v", got)
	}

	// 3 → 2 admins would leave fewer than k: refused, naming scope and tier.
	before := st.Clone()
	_, err := Apply(st, scopeAdminRemove(st, S2, "ops", A, A, B))
	wantRule(t, err)
	if !strings.Contains(err.Error(), `"ops"`) || !strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("error does not name scope and tier: %v", err)
	}
	if !reflect.DeepEqual(st, before) {
		t.Fatal("Apply mutated its input")
	}

	// A team admin removal is checked too. Add a third team admin T (4
	// admins), remove the last scope admin (3 = k, accepted), then removing
	// T would leave 2 < k: refused.
	T := ks[4]
	st = mustApply(t, st, memberAdd(st, T, "ta", "ops", A, A, B))
	st = mustApply(t, st, teamAdminAdd(st, T, A, A, B))
	st = mustApply(t, st, scopeAdminRemove(st, S2, "ops", A, A, B)) // A, B, T = 3
	before = st.Clone()
	_, err = Apply(st, teamAdminRemove(st, T, A, A, B))
	wantRule(t, err)
	if !reflect.DeepEqual(st, before) {
		t.Fatal("Apply mutated its input")
	}
	if !strings.Contains(err.Error(), `"ops"`) || !strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("error does not name scope and tier: %v", err)
	}

	// Removing a team admin when there are 4 team admins and k = 2
	// elsewhere is accepted.
	w2 := newWorld(t, 1, 1)
	A2, B2 := w2.founders[0], w2.founders[1]
	st2 := w2.start(t)
	st2 = mustApply(t, st2, scopeCreate(st2, "eng", A2, A2, B2))
	for i, m := range ks[2:4] {
		st2 = mustApply(t, st2, memberAdd(st2, m, "t"+string(rune('a'+i)), "eng", A2, A2, B2))
		st2 = mustApply(t, st2, teamAdminAdd(st2, m, A2, A2, B2))
	}
	st2 = w2.setPolicy(t, st2, "eng", TierSensitive, 2, 604800, true)
	st2 = mustApply(t, st2, teamAdminRemove(st2, ks[2], A2, A2, B2))
	if len(st2.TeamAdmins) != 3 || len(st2.Stuck()) != 0 {
		t.Fatalf("team admins %d, stuck %+v", len(st2.TeamAdmins), st2.Stuck())
	}
}

// A key that is both a team admin and a scope admin counts once; removing
// one of its roles leaves the scope's admin count unchanged.
func TestRemovalDualRole(t *testing.T) {
	w, st, ks := opsWorld(t, 1)
	A, B, S := w.founders[0], w.founders[1], ks[2]
	st = mustApply(t, st, teamAdminAdd(st, S, A, A, B)) // ops: A, B, S = 3
	st = w.setPolicy(t, st, "ops", TierSensitive, 2, 604800, true)
	st = mustApply(t, st, scopeAdminRemove(st, S, "ops", A, A, B))
	if n := len(st.ScopeAdmins("ops")); n != 3 {
		t.Fatalf("ops admins %d, want 3", n)
	}
	if len(st.Stuck()) != 0 {
		t.Fatalf("stuck: %+v", st.Stuck())
	}
}

func TestStuck(t *testing.T) {
	w, st, ks := opsWorld(t, 2) // 4 admins
	A, B := w.founders[0], w.founders[1]
	st = w.setPolicy(t, st, "ops", TierSensitive, 3, 604800, true)
	if len(st.Stuck()) != 0 || !st.Approvable("ops", TierSensitive) {
		t.Fatal("4 admins, k 3: not stuck")
	}
	st = mustApply(t, st, scopeAdminRemove(st, ks[3], "ops", A, A, B))
	if got := st.Stuck(); !reflect.DeepEqual(got, []StuckTier{{Scope: "ops", Tier: TierSensitive, Admins: 3, K: 3}}) {
		t.Fatalf("stuck: %+v", got)
	}
	if st.Approvable("ops", TierSensitive) {
		t.Fatal("stuck tier approvable")
	}
	// While stuck at k = N, a change to another field is refused, and the
	// error names the existing k as the blocker.
	_, err := Apply(st, policySet(st, "ops", TierSensitive, 3, 3600, true, A, A, B))
	wantRule(t, err)
	if !strings.Contains(err.Error(), "existing k 3") || !strings.Contains(err.Error(), "stuck") {
		t.Fatalf("error does not name the existing k: %v", err)
	}
	// Raising k is refused with the plain message.
	_, err = Apply(st, policySet(st, "ops", TierSensitive, 4, 604800, true, A, A, B))
	wantRule(t, err)
	if strings.Contains(err.Error(), "existing k") {
		t.Fatalf("k raise reported as stuck: %v", err)
	}
	if !st.Approvable("ops", TierStandard) {
		t.Fatal("standard should still be approvable")
	}
	st = mustApply(t, st, scopeAdminAdd(st, ks[3], "ops", A, A, B))
	if len(st.Stuck()) != 0 || !st.Approvable("ops", TierSensitive) {
		t.Fatalf("adding an admin did not clear: %+v", st.Stuck())
	}
	if st.Approvable("eng", TierStandard) || st.Approvable("ops", 0) || st.Approvable("ops", 4) {
		t.Fatal("unknown scope or tier approvable")
	}
}

func TestStuckOrder(t *testing.T) {
	// Every scope with only the 2 founders and k = 1 is approvable; scopes
	// with k raised to N−1 by hand-built policy entries are reported in
	// scope, then tier, order.
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	st := w.start(t)
	for _, s := range []string{"zeta", "alpha"} {
		st = mustApply(t, st, scopeCreate(st, s, A, A, B))
	}
	ns := st.Clone()
	ns.Policies[PolicyKey{"zeta", TierStandard}] = Policy{K: 2}
	ns.Policies[PolicyKey{"alpha", TierSensitive}] = Policy{K: 2, Ceiling: 60, ReasonRequired: true}
	ns.Policies[PolicyKey{"alpha", TierStandard}] = Policy{K: 1, ReasonRequired: true}
	want := []StuckTier{
		{Scope: "alpha", Tier: TierSensitive, Admins: 2, K: 2},
		{Scope: "zeta", Tier: TierStandard, Admins: 2, K: 2},
	}
	if got := ns.Stuck(); !reflect.DeepEqual(got, want) {
		t.Fatalf("stuck: %+v", got)
	}
}

func TestScopeAdmins(t *testing.T) {
	w, st, ks := opsWorld(t, 2)
	A, B := w.founders[0], w.founders[1]
	got := st.ScopeAdmins("ops")
	want := [][32]byte{A.kid(), B.kid(), ks[2].kid(), ks[3].kid()}
	slices.SortFunc(want, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	if !reflect.DeepEqual(got, want) {
		t.Fatal("ScopeAdmins: wrong set or order")
	}
	if st.ScopeAdmins("eng") != nil {
		t.Fatal("unknown scope has admins")
	}
}

// TestScopeDeleteKeepsPolicies (final review I-1, overturning P2-18's
// "deleting a scope drops its policies"): a deleted scope's policies stay
// in the state, so a scope re-created under the same name inherits them
// and can never start looser than the deleted one. Other scopes are not
// touched, and a replay gives the same state.
func TestScopeDeleteKeepsPolicies(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	ks := keys(t, 3)
	st := w.start(t)
	log := []Entry{w.genesisEntry()}
	apply := func(e Entry) {
		t.Helper()
		st = mustApply(t, st, e)
		log = append(log, e)
	}
	apply(scopeCreate(st, "ops", A, A, B))
	apply(scopeCreate(st, "eng", A, A, B))
	apply(memberAdd(st, ks[2], "c", "eng", A, A, B))
	apply(scopeAdminAdd(st, ks[2], "ops", A, A, B))
	apply(policySet(st, "ops", TierSensitive, 2, 3600, true, A, A, B))
	apply(policySet(st, "ops", TierStandard, 1, 0, true, A, A, B))
	apply(policySet(st, "eng", TierStandard, 1, 0, true, A, A, B))
	apply(scopeAdminRemove(st, ks[2], "ops", A, A, B)) // ops: 2 = k, stuck
	apply(mkEntry(KindScopeDelete, ScopeChange{Header: header(st, A), Scope: "ops"}.Marshal(), A.id.Sign, B.id.Sign))
	if _, ok := st.Scopes["ops"]; ok {
		t.Fatal("scope not deleted")
	}
	sens := Policy{K: 2, Ceiling: 3600, ReasonRequired: true}
	if st.Policies[PolicyKey{"ops", TierSensitive}] != sens || st.Policies[PolicyKey{"eng", TierStandard}] != (Policy{K: 1, ReasonRequired: true}) {
		t.Fatalf("policies after the delete: %+v", st.Policies)
	}
	// A deleted scope takes no policy entry and is not reported stuck.
	_, err := Apply(st, policySet(st, "ops", TierSensitive, 2, 60, true, A, A, B))
	wantRule(t, err)
	if len(st.Stuck()) != 0 {
		t.Fatalf("a deleted scope is reported stuck: %+v", st.Stuck())
	}
	apply(scopeCreate(st, "ops", A, A, B))
	if got := st.Policy("ops", TierSensitive); got != sens {
		t.Fatalf("re-created scope's sensitive policy %+v, want %+v", got, sens)
	}
	if got := st.Policy("ops", TierStandard); got != (Policy{K: 1, ReasonRequired: true}) {
		t.Fatalf("re-created scope's standard policy %+v", got)
	}
	if got := st.Stuck(); len(got) != 1 || got[0] != (StuckTier{Scope: "ops", Tier: TierSensitive, Admins: 2, K: 2}) {
		t.Fatalf("re-created scope is not stuck at its inherited k: %+v", got)
	}
	// Weakening the re-created scope is still a weakening.
	_, err = Apply(st, policySet(st, "ops", TierSensitive, 1, 3600, true, A, A, B))
	wantErr(t, err, ErrNeedsKeyCheck)
	r, err := Replay(log)
	if err != nil || !reflect.DeepEqual(r.Policies, st.Policies) {
		t.Fatalf("replay: %v %+v", err, r.Policies)
	}
}

// TestScopeRecreateBelowKRefused: a team admin leaves while scope ops is
// deleted, so re-creating ops with its inherited k = 3 would leave it with
// 2 admins, fewer than k: P2-7 refuses the re-creation.
func TestScopeRecreateBelowKRefused(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	ks := keys(t, 4)
	C, S := ks[2], ks[3]
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "ops", A, A, B))
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	st = mustApply(t, st, memberAdd(st, C, "c", "eng", A, A, B))
	st = mustApply(t, st, teamAdminAdd(st, C, A, A, B))
	st = mustApply(t, st, memberAdd(st, S, "s", "ops", A, A, B))
	st = mustApply(t, st, scopeAdminAdd(st, S, "ops", A, A, B))
	st = w.setPolicy(t, st, "ops", TierSensitive, 3, 3600, true)   // N = 4
	st = mustApply(t, st, scopeAdminRemove(st, S, "ops", A, A, B)) // N = 3 = k
	st = mustApply(t, st, memberRemove(st, S, "ops", A, A, B))
	st = mustApply(t, st, mkEntry(KindScopeDelete, ScopeChange{Header: header(st, A), Scope: "ops"}.Marshal(), A.id.Sign, B.id.Sign))
	st = mustApply(t, st, teamAdminRemove(st, C, A, A, B)) // no scope ops to keep openable
	before := st.Clone()
	_, err := Apply(st, scopeCreate(st, "ops", A, A, B))
	wantRule(t, err)
	if !strings.Contains(err.Error(), "fewer than its k = 3") {
		t.Fatalf("refusal does not name the inherited k: %v", err)
	}
	if !reflect.DeepEqual(st, before) {
		t.Fatal("Apply mutated its input")
	}
	// With the team admin back, the scope can be re-created, at k = 3.
	st = mustApply(t, st, teamAdminAdd(st, C, A, A, B))
	st = mustApply(t, st, scopeCreate(st, "ops", A, A, B))
	if st.Policy("ops", TierSensitive).K != 3 {
		t.Fatal("inherited k lost")
	}
}

func TestClonePolicies(t *testing.T) {
	w, st, _ := opsWorld(t, 1)
	st = w.setPolicy(t, st, "ops", TierSensitive, 2, 3600, true)
	c := st.Clone()
	c.Policies[PolicyKey{"ops", TierSensitive}] = Policy{K: 1, Ceiling: 60}
	c.Policies[PolicyKey{"ops", TierStandard}] = Policy{K: 2}
	if got := st.Policy("ops", TierSensitive); got != (Policy{K: 2, Ceiling: 3600, ReasonRequired: true}) {
		t.Fatalf("original changed: %+v", got)
	}
	if len(st.Policies) != 1 {
		t.Fatal("original gained an entry")
	}
	// A hand-built state with no map clones to an empty, usable map.
	if (&State{}).Clone().Policies == nil {
		t.Fatal("Clone of a nil map must make one")
	}
}

func TestPolicySetEncoding(t *testing.T) {
	p := PolicySet{Header: Header{TeamID: testTeam, Seq: 7}, Scope: "ops", Tier: TierSensitive, K: 2, Ceiling: 3600, ReasonRequired: true}
	b := p.Marshal()
	var q PolicySet
	if err := q.Unmarshal(b); err != nil || q != p {
		t.Fatalf("round trip: %v %+v", err, q)
	}
	// The bool must be 0 or 1.
	bad := bytes.Clone(b)
	bad[len(bad)-1] = 2
	if err := q.Unmarshal(bad); err == nil {
		t.Fatal("reason byte 2 accepted")
	}
	if err := q.Unmarshal(append(bytes.Clone(b), 0)); err == nil {
		t.Fatal("trailing byte accepted")
	}
	if KindPolicySet != 12 || KindPolicySet.String() != "policy-set" || KindPolicySet.Domain() != "teamlog/policy-set" {
		t.Fatal("kind identity")
	}
}

// policySet's final checkOpenable is defence in depth: through Apply on a
// replayed state it cannot fail (step 8 covers the changed tier, and Apply
// keeps every other tier openable). It does refuse a valid entry on a state
// that already breaks P2-7, such as one built by hand.
func TestPolicySetRefusesBrokenState(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "ops", A, A, B))
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	bad := st.Clone()
	bad.Policies[PolicyKey{"eng", TierSensitive}] = Policy{K: 3, Ceiling: 3600, ReasonRequired: true} // 2 admins < k
	before := bad.Clone()
	_, err := Apply(bad, policySet(bad, "ops", TierStandard, 1, 0, true, A, A, B))
	wantRule(t, err)
	if !strings.Contains(err.Error(), `"eng"`) || !strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("error does not name the broken tier: %v", err)
	}
	if !reflect.DeepEqual(bad, before) {
		t.Fatal("Apply mutated its input")
	}
	// The same entry on the sound state is accepted.
	mustApply(t, st, policySet(st, "ops", TierStandard, 1, 0, true, A, A, B))
}
