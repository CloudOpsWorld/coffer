//go:build !unix

package store

// checkDir: on Windows the data directory's ACL is inherited from
// %APPDATA% (see Dir); nothing is checked here.
func checkDir(string) error { return nil }
