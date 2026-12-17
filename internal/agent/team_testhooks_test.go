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
