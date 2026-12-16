package cli

import (
	"strings"
	"testing"

	"coffer/internal/agent"
)

// TestTeamGroupsKeyErrorNoCount (follow-up C1): a group whose key check
// failed shows the error once, without a doubled "not checked", and no
// admin-count warning next to it.
func TestTeamGroupsKeyErrorNoCount(t *testing.T) {
	f := newFakeTeam()
	f.data["team-groups"] = []agent.GroupInfo{
		{ID: "01", Scope: "ops", Name: "capped", Members: []string{"ann"}, Approvers: 0, NeedK: 2,
			KeyError: "not checked: more than 64 groups listed; name a scope"},
		{ID: "02", Scope: "ops", Name: "broken", Members: []string{"bob"}, Approvers: 1, NeedK: 2, KeyError: "refused: bad key"},
	}
	code, out, errOut := teamRun(t, f, true, "groups", "--keys")
	if code != ExitOK {
		t.Fatalf("exit %d %s", code, errOut)
	}
	for _, w := range []string{"key not checked: more than 64 groups listed; name a scope", "key not checked: refused: bad key"} {
		if !strings.Contains(out, w) {
			t.Errorf("groups lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "not checked: not checked") {
		t.Errorf("the key error says \"not checked\" twice:\n%s", out)
	}
	if strings.Contains(out, "fewer than the") {
		t.Errorf("a count warning next to a key error:\n%s", out)
	}
}

// TestTeamGroupNameRules (follow-up C3, C4): `team request --group` takes
// the names `team group create` takes, and refuses the others, the
// empty name included, before any agent call.
func TestTeamGroupNameRules(t *testing.T) {
	for _, name := range []string{"", "a/b", "/", "ops/oncall"} {
		f := withItems(newFakeTeam())
		if code, _, _ := teamRun(t, f, true, "request", "ops/k", "--for", "2h", "--group", name); code != ExitUsage || len(f.calls) != 0 {
			t.Errorf("request --group %q: exit %d, %d calls", name, code, len(f.calls))
		}
		f = newFakeTeam()
		if code, _, _ := teamRun(t, f, true, "group", "create", "ops/"+name); code != ExitUsage || len(f.calls) != 0 {
			t.Errorf("group create ops/%s: exit %d, %d calls", name, code, len(f.calls))
		}
	}
	for _, name := range []string{"oncall", "on call", "On-Call"} {
		f := withItems(newFakeTeam())
		f.data["team-request"] = map[string]string{"request": "r1"}
		if code, _, errOut := teamRun(t, f, true, "request", "ops/k", "--for", "2h", "--group", name); code != ExitOK {
			t.Errorf("request --group %q: exit %d %s", name, code, errOut)
		}
		if c, _ := f.last("team-request"); c.args["group"] != name {
			t.Errorf("request --group %q sent %+v", name, c.args)
		}
	}
}

// TestTeamRequestsLineOrder (follow-up C5): each request prints its lines
// in a fixed order: id, item and duration, requester, group, reason,
// approvals.
func TestTeamRequestsLineOrder(t *testing.T) {
	f := newFakeTeam()
	f.data["team-requests"] = []agent.RequestInfo{
		{ID: "r1", Item: "i1", Name: "k", Requester: "carol", Fingerprint: "fp1", Want: "1h", Reason: "deploy",
			Approvals: 1, Need: 2, Approvers: []string{"alice"}, Group: "ops/oncall"},
		{ID: "r2", Item: "i2", Requester: "dave", Fingerprint: "fp2", Want: "2h"},
	}
	_, out, _ := teamRun(t, f, true, "requests")
	want := []string{
		"r1",
		"    k (item i1) for 1h",
		"    by carol, fingerprint fp1",
		"    group ops/oncall",
		"    reason: deploy",
		"    approved 1/2 by alice; needs 1 more: `coffer team approve r1` adds yours",
		"r2",
		"    (name not known here) (item i2) for 2h",
		"    by dave, fingerprint fp2",
	}
	got := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("requests:\n%s\nwant:\n%s", out, strings.Join(want, "\n"))
	}
}
