//go:build windows

package audit

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// openNoFollow opens p read-only. It opens a symlink or other reparse
// point itself, never its target (FILE_FLAG_OPEN_REPARSE_POINT), and
// openSide refuses it by Lstat before the open and by comparing the
// opened file with it after (os.SameFile); no FIFO can sit at a file path.
//
// The handle shares read, write AND delete access. os.Open shares only
// read and write, so while any reader held the log open (a whole-log read
// runs outside the agent's lock and may outlive a lock and a new unlock),
// renaming it (Quarantine, the CLI's move-aside) failed with a sharing
// violation. With delete sharing the rename succeeds and the reader keeps
// reading the file it opened, as on unix.
func openNoFollow(p string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(longPath(p))
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	return os.NewFile(uintptr(h), p), nil
}

// longPath returns p in the \\?\ form if it is an absolute path too long
// for the plain Win32 form (as os does for its own opens; on systems
// without long-path support CreateFile would fail on it).
func longPath(p string) string {
	if len(p) < 248 || !filepath.IsAbs(p) || strings.HasPrefix(p, `\\?\`) {
		return p
	}
	c := filepath.Clean(p)
	if strings.HasPrefix(c, `\\`) { // UNC: \\server\share\...
		return `\\?\UNC\` + c[2:]
	}
	return `\\?\` + c
}

// openAppendNoFollow opens (creating) p for appending; openAppend checks
// it as openSide does.
func openAppendNoFollow(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
}
