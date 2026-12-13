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
