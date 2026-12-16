//go:build windows

package store

import (
	"errors"

	"golang.org/x/sys/windows"
)

// transientOpenErr: the file is being replaced. MoveFileEx's replace (as
// writeAtomic does) opens the target exclusively for a moment, and an open
// in that moment fails so; it is the platform's replace, not a lasting
// condition, and the writer side handles the same errors the same way.
func transientOpenErr(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
}
