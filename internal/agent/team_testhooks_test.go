//go:build testhooks

package agent

import (
	"strings"
	"testing"

	"coffer/internal/audit"
	"coffer/internal/team/client"
)

// TestAgentDroppedChangesAudited: the membership changes past the
// client's cap (MaxPendingChanges, lowered to 0 here) are audited in one
// team-log "applied" line that counts them, once: the next sync does not
// repeat it, and none of them is audited one by one.
func TestAgentDroppedChangesAudited(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	defer client.SetPendingChangesCapForTest(0)()
	applied := func() []string {
		var out []string
		for _, e := range w.env["carol"].events(t) {
			if e.Kind == audit.KindTeamLog && e.Action == "applied" {
				out = append(out, e.Method)
			}
		}
		return out
	}
	before := len(applied())
	w.makeGroup("carol") // syncs carol: one change, past the cap
	w.sync("carol")
	got := applied()[before:]
	if len(got) != 1 || !strings.HasPrefix(got[0], "1 more changes to this member's memberships and roles were applied while the audit failed") {
		t.Fatalf("applied events %q, want the one count line", got)
	}
}

// TestAgentAlertRulesFallback (T6-1): thresholds whose signers' roles at
// their log size this client does not know (a state without that
// history) are shown Unverified; a change is then built on the stricter
// of the high-water mark and the defaults, the prompt says the base is
// not verified, and a second admin who verifies the base signs the same
// bytes.
func TestAgentAlertRulesFallback(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.tighten("alice", "bob", map[string]string{"rule": "request-burst", "n": "10"})
	var info AlertRulesInfo
	w.do("alice", "team-alert-rules", nil, nil, &info) // seq 1: the high-water mark
	w.session("alice").c.ForgetRolesForTest()
	w.do("alice", "team-alert-rules", nil, nil, &info)
	if info.Seq != 1 || !strings.Contains(info.Unverified, "not known on this computer") {
		t.Fatalf("without the role history: %+v", info)
	}
	args := map[string]string{"rule": "late-use", "share": "70"}
	p := w.preview("alice", "team-alert-rules-set", args, nil)
	n := len(p.Details)
	if n < 2 || p.Details[n-1] != "seq: 2" || !strings.HasPrefix(p.Details[n-2], "base: not verified (") ||
		!strings.HasSuffix(p.Details[n-2], "the stricter of the defaults and the last thresholds verified here") {
		t.Fatalf("details %q", p.Details)
	}
	var a, b map[string]any
	w.shown("alice", "team-alert-rules-set", args, nil, p, &a)
	w.sync("bob")
	w.do("bob", "team-alert-rules-set", args, nil, &b)
	if a["applied"] != false || b["applied"] != true || a["body"] != b["body"] {
		t.Fatalf("alice %+v, bob %+v", a, b)
	}
	var got AlertRulesInfo // fresh: omitted fields would keep old values
	w.do("bob", "team-alert-rules", nil, nil, &got)
	if got.Seq != 2 || got.Unverified != "" || got.Rules[0].N != 10 || got.Rules[2].Share != 70 {
		t.Fatalf("applied %+v", got)
	}
}
