package audit

import (
	"errors"
	"os"
)

// Every open of the log path and of side logs goes through openSide (to
// read) or openAppend (to write), so a FIFO, device, directory or symlink
// put there is refused instead of blocking the agent, which holds its lock
// while it reads the log (final review FR-2).

var errNotRegular = errors.New("not a regular file")

// openSide opens the log or side log at p for reading only if it is a
// regular file: not a symlink, FIFO, device or other special file, checked
// before and after the open (the same file), so a swap in between is
// refused. The open itself never blocks (O_NONBLOCK on unix). A missing
// file is an os.ErrNotExist error.
func openSide(p string) (*os.File, error) {
	li, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !li.Mode().IsRegular() {
		return nil, errNotRegular
	}
	f, err := openNoFollow(p)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && (!fi.Mode().IsRegular() || !os.SameFile(li, fi)) {
		err = errNotRegular
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// OpenRegular opens the audit log (or a side log) at p for reading, as
// every reader in this package does: only a regular file, never through a
// symlink, never blocking on a FIFO. A missing file is an os.ErrNotExist
// error.
func OpenRegular(p string) (*os.File, error) { return openSide(p) }

// openAppend opens (creating) the log at p for appending, with the same
// checks as openSide: an existing p must be a regular file, and the file
// opened must be it.
func openAppend(p string) (*os.File, error) {
	li, lerr := os.Lstat(p)
	switch {
	case lerr == nil && !li.Mode().IsRegular():
		return nil, errNotRegular
	case lerr != nil && !errors.Is(lerr, os.ErrNotExist):
		return nil, lerr
	}
	f, err := openAppendNoFollow(p)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && (!fi.Mode().IsRegular() || (lerr == nil && !os.SameFile(li, fi))) {
		err = errNotRegular
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
