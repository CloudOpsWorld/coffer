//go:build !unix && !windows

package transfer

import "os"

// shredFile removes p (no in-place overwrite on this platform).
func shredFile(p string) error { return os.Remove(p) }
