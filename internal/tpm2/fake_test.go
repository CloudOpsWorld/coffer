package tpm2

import (
	"encoding/binary"
	"errors"
	"sync"
)

// fakeTransport records the commands it is sent and answers each one with
// the next canned response (or a TPM_RC_FAILURE once they run out).
type fakeTransport struct {
	mu      sync.Mutex
	sent    [][]byte
	replies [][]byte
	closed  bool
}

func (f *fakeTransport) Send(cmd []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, errors.New("closed")
	}
	f.sent = append(f.sent, append([]byte(nil), cmd...))
	if len(f.replies) == 0 {
		return rcOnly(0x101), nil
	}
	r := f.replies[0]
	f.replies = f.replies[1:]
	return r, nil
}

func (f *fakeTransport) Close() error { f.closed = true; return nil }

// rcOnly builds a 10-byte error response.
func rcOnly(rc uint32) []byte {
	b := []byte{0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[6:], rc)
	return b
}

// okResp builds a success response with optional handles and parameters.
func okResp(sessions bool, handles []uint32, params []byte) []byte {
	var b buf
	tag := uint16(stNoSessions)
	if sessions {
		tag = stSessions
	}
	b.u16(tag)
	b.u32(0)
	b.u32(0)
	for _, h := range handles {
		b.u32(h)
	}
	if sessions {
		b.u32(uint32(len(params)))
	}
	b = append(b, params...)
	if sessions {
		// One password-session response: empty nonce, attrs, empty hmac.
		b.u16(0)
		b.u8(0)
		b.u16(0)
	}
	binary.BigEndian.PutUint32(b[2:6], uint32(len(b)))
	return b
}
