//go:build windows

package store

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// CreatePrivate creates the new file path for writing, readable and
// writable by the current user only: its owner is the user and its DACL
// is protected (nothing inherited from the folder, which may be shared or
// synced) with one ACE, full access for the user's SID, the same
// descriptor the agent's pipe gets (ipc.Listen). CREATE_NEW refuses an
// existing file, and FILE_FLAG_OPEN_REPARSE_POINT a planted link (it
// exists, so CREATE_NEW fails rather than following it).
func CreatePrivate(path string) (*os.File, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("store: current user: %w", err)
	}
	sid := tu.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")")
	if err != nil {
		return nil, fmt.Errorf("store: security descriptor: %w", err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p16, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// CheckPrivate checks that the open file f is owned by the current user
// and that its DACL grants access to no one else: every allow ACE is for
// the user (deny ACEs are fine). A null DACL (everyone) is refused. It
// reads the descriptor of the open handle, not of a path, so it checks
// the file actually read.
func CheckPrivate(f *os.File) error {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("store: current user: %w", err)
	}
	me := tu.User.Sid
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: security info: %w", f.Name(), err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(me) {
		return fmt.Errorf("%s is not owned by the current user", f.Name())
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return fmt.Errorf("%s has no DACL (open to everyone)", f.Name())
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return fmt.Errorf("%s: DACL: %w", f.Name(), err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(me) {
				continue
			}
		}
		return fmt.Errorf("%s grants access to others: recreate it with coffer-server init, or restrict its ACL to your user", f.Name())
	}
	return nil
}
