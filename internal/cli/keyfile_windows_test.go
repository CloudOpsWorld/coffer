//go:build windows

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// V-CDE-02: on Windows the recovery key file gets an explicit owner-only
// DACL (protected: nothing inherited from a shared or synced folder),
// not just the parent directory's inherited ACL.
func TestRecoveryKeyFileOwnerOnlyDACL(t *testing.T) {
	p := filepath.Join(t.TempDir(), "recovery.txt")
	display := []byte("ABCD-EFGH-IJKL")
	if err := writeKeyFile(p, display); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "ABCD-EFGH-IJKL\n" {
		t.Fatalf("content %q %v", b, err)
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
	sddl := sd.String()
	want := "O:" + me + "D:P(A;;FA;;;" + me + ")"
	if sddl != want {
		t.Fatalf("security descriptor %s, want %s", sddl, want)
	}
	if strings.Contains(sddl, ";ID;") {
		t.Fatalf("inherited ACEs: %s", sddl)
	}
	// Exclusive: never an existing file.
	if err := writeKeyFile(p, display); err == nil {
		t.Fatal("overwrote an existing file")
	}
}
