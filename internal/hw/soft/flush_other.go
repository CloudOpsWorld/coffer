//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package soft

import "os"

// flushTTYInput: not implemented on this OS (best effort: nothing flushed).
func flushTTYInput(*os.File) error { return nil }
