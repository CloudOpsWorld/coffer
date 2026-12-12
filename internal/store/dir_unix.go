//go:build unix

package store

import (
	"fmt"
	"os"
	"syscall"
)

// checkDir checks the data directory d after MkdirAll (audit finding
// A-13): it must not be a symlink and must be owned by this user; any
// group or other permission is removed (a directory made earlier by the
// user, a dotfile manager or a restore with a wider umask), so no other
// account can plant files (pending-enroll.key, lock symlinks) in it.
func checkDir(d string) error {
	fi, err := os.Lstat(d)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("store: the data directory %s is a symlink; point COFFER_HOME (or the default location) at the real directory", d)
	}
	if !fi.IsDir() {
		return fmt.Errorf("store: the data directory %s is not a directory", d)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("store: the data directory %s belongs to uid %d, not to this user (%d)", d, st.Uid, os.Geteuid())
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(d, 0o700); err != nil {
			return fmt.Errorf("store: the data directory %s is open to other users (%v) and cannot be restricted: %w",
				d, fi.Mode().Perm(), err)
		}
	}
	return nil
}
