package teamlog

import (
	"reflect"
	"testing"
)

// TestCheckProposal (final review I-3): CheckProposal runs an entry's
// rules as Apply does, before anyone but the proposer has signed (the
// entry is checked unsigned), and refuses exactly what Apply would refuse
// once co-signed: policy weakenings and out-of-range policies, a change
// to a stuck tier's other settings, removals that would leave a tier
// with fewer than k admins, and a proposer who is not eligible. It
// accepts what Apply accepts, and never changes its input.
func TestCheckProposal(t *testing.T) {
	w, st, ks := opsWorld(t, 2) // A, B + scope admins S1, S2: N = 4
	A, B, S1, S2 := w.founders[0], w.founders[1], ks[2], ks[3]
	st = w.setPolicy(t, st, "ops", TierSensitive, 3, 3600, true)
	pol := func(p key, tier, k uint8, ceiling uint64, reason bool) []byte {
		return PolicySet{Header: header(st, p), Scope: "ops", Tier: tier, K: k, Ceiling: ceiling, ReasonRequired: reason}.Marshal()
	}
	sar := func(p, m key) []byte {
		return ScopeAdminChange{Header: header(st, p), Scope: "ops", Key: m.kid()}.Marshal()
	}
	cases := []struct {
		name string
		kind Kind
		body []byte
		want error // nil: accepted
	}{
		{"strengthen", KindPolicySet, pol(A, TierSensitive, 3, 1800, true), nil},
		{"lower k", KindPolicySet, pol(A, TierSensitive, 2, 3600, true), ErrNeedsKeyCheck},
		{"longer ceiling", KindPolicySet, pol(A, TierSensitive, 3, 7200, true), ErrNeedsKeyCheck},
		{"drop reason", KindPolicySet, pol(A, TierSensitive, 3, 3600, false), ErrNeedsKeyCheck},
		{"sensitive until revoked", KindPolicySet, pol(A, TierSensitive, 3, 0, true), ErrRule},
		{"k = N", KindPolicySet, pol(A, TierStandard, 4, 0, false), ErrRule},
		{"ceiling 30 s", KindPolicySet, pol(A, TierStandard, 1, 30, false), ErrRule},
		{"no change", KindPolicySet, pol(A, TierStandard, 1, 0, false), ErrRule},
		{"top", KindPolicySet, pol(A, TierTop, 2, 3600, true), ErrNotImplemented},
		{"scope admin proposes a policy", KindPolicySet, pol(S1, TierStandard, 2, 0, false), ErrRule},
		{"remove a scope admin (4 → 3 = k)", KindScopeAdminRemove, sar(A, S1), nil},
		{"genesis", KindGenesis, w.genesisEntry().Body, ErrRule},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := st.Clone()
			err := CheckProposal(st, c.kind, c.body)
			if c.want == nil && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if c.want != nil {
				wantErr(t, err, c.want)
			}
			if !reflect.DeepEqual(st, before) {
				t.Fatal("CheckProposal mutated its input")
			}
			// Apply, with both founders' signatures, agrees.
			if c.kind != KindGenesis && c.kind != KindScopeAdminRemove {
				_, aerr := Apply(st, mkEntry(c.kind, c.body, A.id.Sign, B.id.Sign))
				if (aerr == nil) != (err == nil) {
					t.Fatalf("CheckProposal %v, Apply %v", err, aerr)
				}
			}
		})
	}
	// 3 admins = k: the tier is stuck. Its other settings cannot change,
	// and removing one more admin would leave fewer than k.
	st = mustApply(t, st, scopeAdminRemove(st, S1, "ops", A, A, B))
	wantRule(t, CheckProposal(st, KindPolicySet, pol(A, TierSensitive, 3, 1800, true)))
	wantRule(t, CheckProposal(st, KindScopeAdminRemove, sar(A, S2)))
	wantRule(t, CheckProposal(st, KindScopeAdminRemove, sar(S2, S2))) // a scope admin may not propose it
	if err := CheckProposal(st, KindScopeAdminAdd, ScopeAdminChange{Header: header(st, B), Scope: "ops", Key: S1.kid()}.Marshal()); err != nil {
		t.Fatalf("restoring the admin: %v", err)
	}
	// An entry built on another log position is refused (header binding).
	stale := PolicySet{Header: Header{TeamID: st.TeamID, Seq: st.Seq - 1, Proposer: A.kid()}, Scope: "ops", Tier: TierStandard, K: 1, Ceiling: 60}
	wantRule(t, CheckProposal(st, KindPolicySet, stale.Marshal()))
	wantRule(t, CheckProposal(nil, KindPolicySet, pol(A, TierStandard, 1, 60, false)))
}
