//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package soft

import (
	"context"
	"errors"
	"os"
)

// readTTYCancellable: no cancellable terminal read on this OS, and a
// blocked read left behind would take the next prompt's input (V-CDE-01),
// so the terminal prompt is not offered here.
func readTTYCancellable(context.Context, *os.File) ([]byte, error) {
	return nil, errors.New("terminal passphrase prompt not supported on this OS")
}
