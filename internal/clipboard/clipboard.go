// Package clipboard puts secrets on the system clipboard, kept out of
// clipboard history and cloud sync where the OS allows, and clears them
// again. Used by the CLI (`coffer copy`) and the desktop app.
package clipboard

import (
	"bytes"
	"errors"
	"sync"
	"time"
	"unicode/utf8"

	"coffer/internal/secmem"
)

// Clipboard is the system clipboard.
type Clipboard interface {
	// Write puts secret on the clipboard and returns a token identifying
	// this content (it must not be or contain the secret).
	Write(secret []byte) (token any, err error)
	// Holds reports whether the clipboard still holds the content Write put
	// there (false if anything else was copied since, or on doubt).
	Holds(token any) bool
	// Clear empties the clipboard.
	Clear() error
}

// Availability is implemented by clipboards that may be missing (the
// helper tools on Linux): Available says why the clipboard cannot be used.
type Availability interface{ Available() error }

// System returns the platform clipboard.
func System() Clipboard { return systemClip{} }

// ErrNotText: the value contains a NUL or is not valid UTF-8, which the
// clipboard cannot carry unchanged (audit C-14).
var ErrNotText = errors.New("the value contains a NUL or is not valid UTF-8 text, which the clipboard cannot carry unchanged")

// CopyFor writes secret to c (and wipes secret), then after d clears the
// clipboard if it still holds that content. stop clears at once (if the
// clipboard still holds it) and cancels the timer; later calls do nothing.
// CopyFor never blocks on the timer.
func CopyFor(c Clipboard, secret []byte, d time.Duration) (stop func(), err error) {
	defer secmem.Wipe(secret)
	if bytes.IndexByte(secret, 0) >= 0 || !utf8.Valid(secret) {
		return nil, ErrNotText
	}
	tok, err := c.Write(secret)
	if err != nil {
		return nil, err
	}
	var once sync.Once
	clearIfHeld := func() {
		once.Do(func() {
			if c.Holds(tok) {
				_ = c.Clear()
			}
		})
	}
	t := time.AfterFunc(d, clearIfHeld)
	return func() { t.Stop(); clearIfHeld() }, nil
}
