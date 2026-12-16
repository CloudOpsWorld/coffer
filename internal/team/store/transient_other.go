//go:build !windows

package store

// transientOpenErr: a rename over a file never blocks its readers here.
func transientOpenErr(error) bool { return false }
