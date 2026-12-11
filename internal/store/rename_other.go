//go:build !windows

package store

// transientRenameErr: rename(2) has no transient sharing failures.
func transientRenameErr(error) bool { return false }
