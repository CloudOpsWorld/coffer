//go:build windows

package cli

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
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
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := tu.User.Sid.String()
	if want := "O:" + me + "D:P(A;;FA;;;" + me + ")"; sd.String() != want {
		t.Fatalf("security descriptor %s, want %s", sd.String(), want)
	}
}
