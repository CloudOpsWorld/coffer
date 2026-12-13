//go:build !unix

package store

import "os"

// openNonBlocking opens p read-only (no FIFO can sit at a file path here).
func openNonBlocking(p string) (*os.File, error) { return os.Open(p) }
