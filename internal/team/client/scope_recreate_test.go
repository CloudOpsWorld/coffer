package client

import (
	"strings"
	"testing"

	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
)

// TestScopeRecreateKeepsPolicy (final review I-1): scope ops is run by
// four team admins, its sensitive tier is at k = 3 with a 1 hour ceiling,
// and an item is shared at K = 3. Two team admins delete and re-create
// ops (no members, no scope admins: the rule allows it). The re-created
// scope inherits the deleted one's policies, so no re-share job down to
// K = 1 is opened, and no admin's agent sends a sub-share or derives a
// share: nobody ends up holding the item's a_v.
func TestScopeRecreateKeepsPolicy(t *testing.T) {
	tm := newTeam(t)
	tm.scope("eng")
	tm.scope("ops")
	for _, n := range []string{"carol", "dave"} {
		tm.admit(n, "eng")
		key := tm.kid(n)
		tm.govern("alice", "bob", teamlog.KindTeamAdminAdd, func(h teamlog.Header) []byte {
			return teamlog.TeamAdminChange{Header: h, Key: key}.Marshal()
		})
	}
	want := teamlog.Policy{K: 3, Ceiling: 3600, ReasonRequired: true}
	tm.govern("alice", "bob", teamlog.KindPolicySet, func(h teamlog.Header) []byte {
		return teamlog.PolicySet{Header: h, Scope: "ops", Tier: teamlog.TierSensitive, K: want.K, Ceiling: want.Ceiling,
			ReasonRequired: want.ReasonRequired}.Marshal()
	})
	tm.put(items.TierSensitive, "s3cret")
	admins := []string{"alice", "bob", "carol", "dave"}
	taps := map[string]*tap{}
	for _, n := range admins {
		taps[n] = tm.tap(n)
	}
	tm.govern("alice", "bob", teamlog.KindScopeDelete, func(h teamlog.Header) []byte {
		return teamlog.ScopeChange{Header: h, Scope: "ops"}.Marshal()
	})
	st := tm.cl["alice"].State()
	if d := tm.cl["alice"].Describe(st, teamlog.Entry{Kind: teamlog.KindScopeCreate, Body: teamlog.ScopeChange{Scope: "ops"}.Marshal()}); !strings.Contains(d, "its kept approval policies apply") {
		t.Errorf("re-create described as %q", d)
	}
	tm.scope("ops")
	st = tm.cl["alice"].State()
	if d := tm.cl["alice"].Describe(st, teamlog.Entry{Kind: teamlog.KindScopeDelete, Body: teamlog.ScopeChange{Scope: "ops"}.Marshal()}); !strings.Contains(d, "approval policies are kept") {
		t.Errorf("delete described as %q", d)
	}
	tm.reshareAll(admins...)
	for _, n := range admins {
		if got := tm.cl[n].State().Policy("ops", teamlog.TierSensitive); got != want {
			t.Errorf("%s: the re-created scope's sensitive policy is %+v, want %+v", n, got, want)
		}
		if s, d := taps[n].count(proto.TypePostSubShares), taps[n].count(proto.TypePostShare); s != 0 || d != 0 {
			t.Errorf("%s posted %d sub-share lists and %d derived shares after the scope was re-created", n, s, d)
		}
	}
}
