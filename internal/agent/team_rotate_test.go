package agent

import (
	"errors"
	"strings"
	"testing"
)

// TestEmergencyStopRefusedBeforePrompt (P6-1): proposing the emergency
// stop, or undoing it, is refused by the log's rules (CheckProposal)
// before any prompt, in a team-preview and in a real run; nothing is
// posted for the other admin.
func TestEmergencyStopRefusedBeforePrompt(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	before := w.prompts("alice")
	for _, change := range []string{"emergency-stop", "emergency-resume"} {
		for _, op := range []string{"team-preview", "team-propose"} {
			a := map[string]string{"change": change}
			if op == "team-preview" {
				a["op"] = "team-propose"
			}
			_, err := w.cl["alice"].Team(op, a, nil, nil)
			if !errors.Is(err, ErrTeam) || !strings.Contains(err.Error(), "security keys") {
				t.Fatalf("%s %s: %v", op, change, err)
			}
		}
	}
	if n := w.prompts("alice") - before; n != 0 {
		t.Fatalf("%d prompts", n)
	}
	w.sync("bob")
	if ps := w.pending("bob"); len(ps) != 0 {
		t.Fatalf("pending %+v", ps)
	}
}

// TestAgentRotateList (P6-16): carol, granted and released an item, is
// removed; alice's team-rotate-list names the item, carol (from the key
// history: name and fingerprint) and the reason, and --released lists the
// release; after a new version the flag is gone, and with all it is
// listed re-versioned. A member who administers nothing gets an empty
// list; one asking for a scope it does not administer is refused; all and
// released together are refused. Nothing prompts.
func TestAgentRotateList(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	w.admit("dave", nil)
	item := w.put("db password", "hunter2")
	w.grant("carol", item, "1h", "")
	w.do("carol", "team-get", map[string]string{"item": item}, nil, nil)
	fp := w.status("carol").Fingerprint
	w.govern("alice", "bob", map[string]string{"change": "member-remove", "member": "carol", "scope": "ops"})
	before := w.prompts("alice")
	var l []RotateFlagInfo
	w.do("alice", "team-rotate-list", nil, nil, &l)
	if len(l) != 1 || l[0].Item != item || l[0].Name != "db password" || l[0].V != 1 || l[0].Scope != "ops" || l[0].Member != "carol" ||
		l[0].Fingerprint == "" || l[0].Fingerprint != fp || l[0].Reason != "released to a removed member" || l[0].Resolved || l[0].Current != 1 {
		t.Fatalf("flags %+v (carol's fingerprint %q)", l, fp)
	}
	var rel []RotateFlagInfo
	w.do("alice", "team-rotate-list", map[string]string{"released": "true", "scope": "ops"}, nil, &rel)
	if len(rel) != 1 || rel[0].Item != item || rel[0].Member != "carol" || rel[0].Reason != "released in the last 90 days" {
		t.Fatalf("released %+v", rel)
	}
	var none []RotateFlagInfo
	w.do("dave", "team-rotate-list", nil, nil, &none)
	if len(none) != 0 {
		t.Fatalf("a plain member's list %+v", none)
	}
	if _, err := w.cl["dave"].Team("team-rotate-list", map[string]string{"scope": "ops"}, nil, nil); err == nil || !strings.Contains(err.Error(), "admin") {
		t.Fatalf("a plain member asking for ops: %v", err)
	}
	if _, err := w.cl["alice"].Team("team-rotate-list", map[string]string{"released": "true", "all": "true"}, nil, nil); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("all and released: %v", err)
	}
	if w.prompts("alice") != before {
		t.Fatal("a rotation list prompted")
	}
	w.do("alice", "team-put", map[string]string{"item": item, "base": "1"}, tcontent("rotated"), nil)
	before = w.prompts("alice")
	w.do("alice", "team-rotate-list", nil, nil, &l)
	if len(l) != 0 {
		t.Fatalf("after the new version: %+v", l)
	}
	w.do("alice", "team-rotate-list", map[string]string{"all": "true"}, nil, &l)
	if len(l) != 1 || !l[0].Resolved || l[0].Current != 2 {
		t.Fatalf("with all: %+v", l)
	}
	if w.prompts("alice") != before {
		t.Fatal("a rotation list prompted")
	}
}
