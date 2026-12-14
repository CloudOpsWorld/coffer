//go:build windows

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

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
	assertOwnerOnlyDACL(t, p)
	// Exclusive: never an existing file.
	if err := writeKeyFile(p, display); err == nil {
		t.Fatal("overwrote an existing file")
	}
}

// assertOwnerOnlyDACL fails t unless p's security descriptor is owned by
// the current user and has a protected DACL of exactly one explicit
// full-access allow for that user. Compared as SIDs, not as SDDL text:
// SDDL abbreviates well-known accounts (the built-in Administrator, RID
// 500, prints as "LA"), so the same descriptor has more than one spelling.
func assertOwnerOnlyDACL(t *testing.T, p string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := tu.User.Sid
	sddl := sd.String()
	if owner, _, err := sd.Owner(); err != nil || owner == nil || !owner.Equals(me) {
		t.Fatalf("owner is not the current user %s: %s (%v)", me, sddl, err)
	}
	if ctl, _, err := sd.Control(); err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("DACL not protected (inheritance not blocked): %s (%v)", sddl, err)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		t.Fatalf("DACL is not exactly one ACE: %s (%v)", sddl, err)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	const fileAllAccess = 0x1F01FF // FILE_ALL_ACCESS, "FA"
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERITED_ACE != 0 ||
		ace.Mask != fileAllAccess || !(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(me) {
		t.Fatalf("the ACE is not an explicit full-access allow for the current user %s: %s", me, sddl)
	}
	if strings.Contains(sddl, ";ID;") {
		t.Fatalf("inherited ACEs: %s", sddl)
	}
}
