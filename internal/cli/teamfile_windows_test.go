//go:build windows

package cli

import (
	"path/filepath"
	"testing"
)

// A team code file (--out) gets the owner-only, protected DACL of
// store.CreatePrivate, as the recovery key file does (V-CDE-02).
func TestTeamCodeFileOwnerOnlyDACL(t *testing.T) {
	p := filepath.Join(t.TempDir(), "invite.txt")
	f := newFakeTeam()
	f.secrets["team-invite"] = "CODE"
	if code, _, errOut := teamRun(t, f, false, "invite", "--out", p); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	assertOwnerOnlyDACL(t, p)
}
