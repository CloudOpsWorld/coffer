package soft

import (
	"errors"
	"unicode/utf8"

	"coffer/internal/secmem"
)

// maxPassphraseInput bounds one line read at the terminal prompt.
const maxPassphraseInput = 1024

var errPassphraseTooLong = errors.New("passphrase input too long")

// lineBuf collects one line of terminal input into a fixed buffer (no
// reallocation, so no unwiped copies), as term.ReadPassword does: '\b'
// drops the last character, '\r' is ignored, '\n' ends the line.
type lineBuf struct {
	b [maxPassphraseInput]byte
	n int
}

// add appends c; done reports the end of the line.
func (l *lineBuf) add(c byte) (done bool, err error) {
	switch c {
	case '\n':
		return true, nil
	case '\r':
	case '\b':
		if l.n > 0 {
			_, size := utf8.DecodeLastRune(l.b[:l.n])
			l.n -= size
			clear(l.b[l.n : l.n+size])
		}
	default:
		if l.n == len(l.b) {
			return false, errPassphraseTooLong
		}
		l.b[l.n] = c
		l.n++
	}
	return false, nil
}

// take returns a copy of the line (the caller wipes it) and wipes l.
func (l *lineBuf) take() []byte {
	out := make([]byte, l.n)
	copy(out, l.b[:l.n])
	l.wipe()
	return out
}

func (l *lineBuf) wipe() {
	secmem.Wipe(l.b[:])
	l.n = 0
}
