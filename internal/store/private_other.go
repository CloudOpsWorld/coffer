//go:build !windows

package store

import "os"

// CreatePrivate creates the new file path for writing with mode 0600
// (O_EXCL: never an existing file or a planted link).
func CreatePrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}
