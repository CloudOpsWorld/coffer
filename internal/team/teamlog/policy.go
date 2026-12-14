package teamlog

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
)

// ---- approval policy (§6.5) ----

// Policy is the approval policy of one (scope, tier): the approving admins
// needed, the grant ceiling in seconds (0 = until revoked) and whether a
// request must give a reason.
type Policy struct {
	K              uint8
	Ceiling        uint64
	ReasonRequired bool
}

// PolicyKey names a (scope, tier).
type PolicyKey struct {
	Scope string
	Tier  uint8
}

// DefaultPolicy is the §6.5 default for tier; the zero Policy for an
// unknown tier.
func DefaultPolicy(tier uint8) Policy {
	switch tier {
	case TierStandard:
		return Policy{K: 1, Ceiling: 0, ReasonRequired: false}
	case TierSensitive:
		return Policy{K: 1, Ceiling: SensitiveMaxCeiling, ReasonRequired: true}
	case TierTop:
		return Policy{K: 2, Ceiling: 24 * 3600, ReasonRequired: true}
	}
	return Policy{}
}

// Policy is the effective policy of (scope, tier): the explicit entry, or
// else the default.
func (st *State) Policy(scope string, tier uint8) Policy {
	if p, ok := st.Policies[PolicyKey{scope, tier}]; ok {
		return p
	}
	return DefaultPolicy(tier)
}

func tierName(tier uint8) string {
	switch tier {
	case TierStandard:
		return "standard"
	case TierSensitive:
		return "sensitive"
	case TierTop:
		return "top"
	}
	return fmt.Sprintf("tier %d", tier)
}

// ScopeAdmins is the admins of scope: its scope admins plus the team
// admins, each a member, once each, sorted by key id. It is nil for a scope
// that does not exist. This is the one definition of a scope's admins (the
// N of §6.5 and the share holders of P2-13).
func (st *State) ScopeAdmins(scope string) [][32]byte {
	as, ok := st.Scopes[scope]
	if !ok {
		return nil
	}
	out := make([][32]byte, 0, len(st.TeamAdmins)+len(as))
	add := func(id [32]byte) {
		if _, member := st.Members[id]; member {
			out = append(out, id)
		}
	}
	for id := range st.TeamAdmins {
		add(id)
	}
	for id := range as {
		if !st.TeamAdmins[id] {
			add(id)
		}
	}
	slices.SortFunc(out, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// openTiers are the tiers whose policies this version enforces.
var openTiers = []uint8{TierStandard, TierSensitive}

// StuckTier is a (scope, tier) that accepts no new approvals: it has fewer
// than K+1 admins (§6.5, P2-7).
type StuckTier struct {
	Scope  string
	Tier   uint8
	Admins int
	K      int
}

// tierCount is a scope's admin count N and a tier's k: the one place the
// §6.5 thresholds are defined, for Stuck, Approvable, checkOpenable and
// policySet.
type tierCount struct{ n, k int }

func (st *State) tierCount(scope string, tier uint8) tierCount {
	return tierCount{n: len(st.ScopeAdmins(scope)), k: int(st.Policy(scope, tier).K)}
}

// approvable: k approvers besides the requester, so at least k+1 admins.
// Below that the tier is stuck.
func (c tierCount) approvable() bool { return c.n >= c.k+1 }

// openable: at least k admins, so existing grants can still be completed
// and the versions re-shared. Apply never lets a tier fall below it (P2-7).
func (c tierCount) openable() bool { return c.n >= c.k }

// Stuck lists every stuck (scope, standard or sensitive) tier, sorted by
// scope and then tier.
func (st *State) Stuck() []StuckTier {
	var out []StuckTier
	for _, s := range slices.Sorted(maps.Keys(st.Scopes)) {
		for _, tier := range openTiers {
			if c := st.tierCount(s, tier); !c.approvable() {
				out = append(out, StuckTier{Scope: s, Tier: tier, Admins: c.n, K: c.k})
			}
		}
	}
	return out
}

// Approvable reports whether (scope, tier) accepts new approvals: the
// scope exists, the tier is standard or sensitive, and the scope has at
// least k+1 admins. Top is never approvable in this version (its policy
// is not implemented, and §6.5 counts only admins with security keys).
func (st *State) Approvable(scope string, tier uint8) bool {
	if _, ok := st.Scopes[scope]; !ok || !slices.Contains(openTiers, tier) {
		return false
	}
	return st.tierCount(scope, tier).approvable()
}

// checkOpenable refuses a state in which any scope's standard or sensitive
// tier has fewer than k admins (P2-7). Rules call it on a copy of st with
// the change made, before writing to st.
func (st *State) checkOpenable(what string) error {
	for _, s := range slices.Sorted(maps.Keys(st.Scopes)) {
		for _, tier := range openTiers {
			if c := st.tierCount(s, tier); !c.openable() {
				return rule("%s: scope %q %s would have %d admins, fewer than its k = %d", what, s, tierName(tier), c.n, c.k)
			}
		}
	}
	return nil
}

// checkPolicyRange checks a policy's fields for tier (P2-18): k ≥ 1; a
// ceiling of 0 (until revoked) only for standard, otherwise at least
// MinCeiling, and for sensitive at most SensitiveMaxCeiling.
func checkPolicyRange(tier uint8, p Policy) error {
	if p.K < 1 {
		return rule("policy set: k must be at least 1")
	}
	switch {
	case p.Ceiling == 0 && tier == TierStandard:
	case p.Ceiling == 0:
		return rule("policy set: only standard may have no ceiling")
	case p.Ceiling < MinCeiling:
		return rule("policy set: ceiling %d s is under %d s", p.Ceiling, MinCeiling)
	case tier == TierSensitive && p.Ceiling > SensitiveMaxCeiling:
		return rule("policy set: sensitive ceiling %d s is over %d s", p.Ceiling, SensitiveMaxCeiling)
	}
	return nil
}

// weakening names the first way next is weaker than cur, or "" if it is
// not weaker in any field. A ceiling of 0 (until revoked) is the longest.
func weakening(cur, next Policy) string {
	ceil := func(c uint64) uint64 {
		if c == 0 {
			return ^uint64(0)
		}
		return c
	}
	switch {
	case next.K < cur.K:
		return fmt.Sprintf("lowering k from %d to %d", cur.K, next.K)
	case ceil(next.Ceiling) > ceil(cur.Ceiling):
		return "lengthening the ceiling"
	case cur.ReasonRequired && !next.ReasonRequired:
		return "dropping the reason requirement"
	}
	return ""
}

// policySet: 2 distinct team admins; standard or sensitive of an existing
// scope; strengthening only (weakening needs security keys, §9.1, which
// this version cannot check); 1 ≤ k ≤ N−1 (P2-4, P2-18).
func (st *State) policySet(e Entry) error {
	var b PolicySet
	if err := openBody(st, e, &b, "policy set"); err != nil {
		return err
	}
	if err := checkSigs(e, st.teamAdminKeys(), b.Proposer, 2, "policy set"); err != nil {
		return err
	}
	if _, ok := st.Scopes[b.Scope]; !ok {
		return rule("policy set: no scope %q", b.Scope)
	}
	switch b.Tier {
	case TierStandard, TierSensitive:
	case TierTop:
		return errf(ErrNotImplemented, "policy set: the top tier")
	default:
		return rule("policy set: unknown tier %d", b.Tier)
	}
	next := Policy{K: b.K, Ceiling: b.Ceiling, ReasonRequired: b.ReasonRequired}
	if err := checkPolicyRange(b.Tier, next); err != nil {
		return err
	}
	cur := st.Policy(b.Scope, b.Tier)
	if w := weakening(cur, next); w != "" {
		return errf(ErrNeedsKeyCheck, "policy set: %s for scope %q %s", w, b.Scope, tierName(b.Tier))
	}
	if next == cur {
		return rule("policy set: no change")
	}
	if c := (tierCount{n: len(st.ScopeAdmins(b.Scope)), k: int(next.K)}); !c.approvable() {
		if next.K == cur.K {
			return rule("policy set: scope %q %s is stuck: its existing k %d needs at least %d admins, has %d; add an admin before changing its other settings",
				b.Scope, tierName(b.Tier), c.k, c.k+1, c.n)
		}
		return rule("policy set: k %d needs at least %d admins of scope %q, has %d", c.k, c.k+1, b.Scope, c.n)
	}
	// Defence in depth: the check above keeps this tier openable, and Apply
	// keeps every other tier so, so this fails only on a state that already
	// breaks P2-7 (one built or decoded by hand).
	key := PolicyKey{b.Scope, b.Tier}
	after := *st
	after.Policies = maps.Clone(st.Policies)
	if after.Policies == nil {
		after.Policies = make(map[PolicyKey]Policy)
	}
	after.Policies[key] = next
	if err := after.checkOpenable("policy set"); err != nil {
		return err
	}
	st.Policies[key] = next // st is not shared: Apply cloned it
	return nil
}
