//go:build !windows

package store

import "os"

var osRename = os.Rename

// transientRenameErr: rename(2) has no transient sharing failures.
func transientRenameErr(error) bool { return false }
