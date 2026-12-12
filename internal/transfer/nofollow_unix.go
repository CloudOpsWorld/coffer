//go:build unix

package transfer

import "golang.org/x/sys/unix"

// oNoFollow makes overwrite's open fail on a symlink (A-12).
const oNoFollow = unix.O_NOFOLLOW
