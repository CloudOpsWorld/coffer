package store

import (
	"errors"
	"fmt"
	"os"
)

// ErrNotRegular: the file at a path that must hold a regular file does not.
var ErrNotRegular = errors.New("not a regular file")

// OpenRegular opens the file at p for reading only if it is a regular file
// (following a symlink to one). The open never blocks: a FIFO, device or
// directory there is refused with ErrNotRegular instead of being waited on
// or read. A missing file is an os.ErrNotExist error.
func OpenRegular(p string) (*os.File, error) {
	f, err := openNonBlocking(p)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s: %w", p, ErrNotRegular)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
