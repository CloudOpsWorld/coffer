//go:build windows

package store

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// createWithSDDL creates path with the given security descriptor.
func createWithSDDL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	p16, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p16, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	windows.CloseHandle(h)
}

func checkFile(t *testing.T, path string) error {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return CheckPrivate(f)
}

// CheckPrivate accepts a CreatePrivate file and refuses one any other
// SID may access.
func TestCheckPrivate(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok")
	f, err := CreatePrivate(ok)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := checkFile(t, ok); err != nil {
		t.Fatalf("private file refused: %v", err)
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := tu.User.Sid.String()
	for name, sddl := range map[string]string{
		"everyone": "O:" + me + "D:P(A;;FA;;;" + me + ")(A;;FR;;;WD)",
		"nulldacl": "O:" + me,
	} {
		p := filepath.Join(dir, name)
		createWithSDDL(t, p, sddl)
		if err := checkFile(t, p); err == nil {
			t.Fatalf("%s: file open to others accepted", name)
		}
	}
	// A plain file inherits the folder's ACL (SYSTEM, Administrators).
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkFile(t, plain); err == nil {
		t.Fatal("inherited ACL accepted")
	}
}
