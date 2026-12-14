//go:build !windows

package store

import (
	"fmt"
	"os"
	"syscall"
)

// CreatePrivate creates the new file path for writing with mode 0600
// (O_EXCL: never an existing file or a planted link).
func CreatePrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// CheckPrivate checks that the open file f is owned by the current user
// and that group and others have no access (mode 0600 or tighter).
func CheckPrivate(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is not owned by the current user", f.Name())
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is open to others (mode %v): chmod 600 it", f.Name(), fi.Mode().Perm())
	}
	return nil
}
