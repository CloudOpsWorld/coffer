//go:build windows

package store

import (
	"errors"

	"golang.org/x/sys/windows"
)

// transientRenameErr: another process has the file open for a moment.
func transientRenameErr(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}
