//go:build !unix

package transfer

// oNoFollow: no such open flag here; overwrite's os.SameFile check against
// the pinned Lstat result refuses a swapped file (A-12).
const oNoFollow = 0
