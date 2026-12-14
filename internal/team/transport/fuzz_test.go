package transport

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// FuzzReadFrame feeds hostile bytes to readFrame: it must never panic,
// never return a body over the limit, and on success consume exactly the
// header plus the declared body.
func FuzzReadFrame(f *testing.F) {
	var ok bytes.Buffer
	_ = writeFrame(&ok, 0, make([]byte, 32))
	f.Add(ok.Bytes(), uint32(MaxFrame))
	f.Add(ok.Bytes(), uint32(32))
	f.Add(ok.Bytes(), uint32(31))
	f.Add([]byte{0, 1, 0xff, 0xff, 0xff, 0xff}, uint32(MaxFrame))
	f.Add([]byte{0, 1, 0, 0x10, 0, 1}, uint32(MaxFrame))
	f.Add([]byte{}, uint32(0))
	f.Fuzz(func(t *testing.T, data []byte, max uint32) {
		limit := int(max % (MaxFrame + 2))
		r := bytes.NewReader(data)
		typ, body, err := readFrame(r, limit)
		if err != nil {
			return
		}
		if len(body) > limit || len(body) > MaxFrame {
			t.Fatalf("body %d over limit %d", len(body), limit)
		}
		consumed := len(data) - r.Len()
		if consumed != frameHeader+len(body) {
			t.Fatalf("consumed %d, want %d", consumed, frameHeader+len(body))
		}
		if binary.BigEndian.Uint16(data[0:2]) != typ || !bytes.Equal(data[frameHeader:consumed], body) {
			t.Fatal("decoded frame does not match input")
		}
	})
}
