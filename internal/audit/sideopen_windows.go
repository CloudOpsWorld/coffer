//go:build windows

package audit

import "os"

// openNoFollow opens p read-only. Windows has no O_NOFOLLOW: openSide
// refuses a symlink or other reparse point by Lstat before the open and
// by comparing the opened file with it after (os.SameFile); no FIFO can
// sit at a file path.
func openNoFollow(p string) (*os.File, error) { return os.Open(p) }
