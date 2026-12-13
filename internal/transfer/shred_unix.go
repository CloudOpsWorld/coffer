//go:build unix

package transfer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// shredFile zero-fills the regular file at p in place (best effort against
// later recovery of the deleted blocks) and removes it. The file is opened
// with O_NOFOLLOW and checked with fstat on that descriptor, so a symlink
// (or a FIFO, a directory) put at p is never written through: it is only
// removed (audit finding A-12). Nor is a file with a link count above one
// (a hard link, V-AB-03). A missing p gives an error matching
// fs.ErrNotExist.
func shredFile(p string) error {
	f, err := os.OpenFile(p, os.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	switch {
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.EISDIR), errors.Is(err, unix.ENXIO):
		return os.Remove(p) // not a regular file: remove the entry only
	case err != nil:
		if os.IsNotExist(err) {
			return err
		}
		return errors.Join(fmt.Errorf("transfer: overwrite %s: %w", filepath.Base(p), err), removeErr(p))
	}
	var st unix.Stat_t // fstat on the opened descriptor
	if err := unix.Fstat(int(f.Fd()), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		// Not a regular file, or one with other names (a hard link
		// planted at p to the vault file or another file of the user's,
		// V-AB-03): never written through, only the entry is removed.
		f.Close()
		return errors.Join(err, removeErr(p))
	}
	_, werr := f.Write(make([]byte, st.Size))
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		return errors.Join(fmt.Errorf("transfer: overwrite %s: %w", filepath.Base(p), err), removeErr(p))
	}
	return removeErr(p)
}

func removeErr(p string) error {
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
