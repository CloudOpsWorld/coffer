package tpm2

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

type pipeRW struct {
	in  *bytes.Reader
	out bytes.Buffer
}

func (p *pipeRW) Read(b []byte) (int, error)  { return p.in.Read(b) }
func (p *pipeRW) Write(b []byte) (int, error) { return p.out.Write(b) }
func (p *pipeRW) Close() error                { return nil }

func TestStreamTransportFraming(t *testing.T) {
	resp := make([]byte, 14)
	binary.BigEndian.PutUint16(resp, 0x8001)
	binary.BigEndian.PutUint32(resp[2:], 14)
	resp[13] = 7
	trailing := append(bytes.Clone(resp), 0xEE) // the next response's first byte stays unread
	rw := &pipeRW{in: bytes.NewReader(trailing)}
	got, err := NewStreamTransport(rw).Send([]byte{1, 2, 3})
	if err != nil || !bytes.Equal(got, resp) || !bytes.Equal(rw.out.Bytes(), []byte{1, 2, 3}) {
		t.Fatalf("Send = %x, %v (wrote %x)", got, err, rw.out.Bytes())
	}
	if rw.in.Len() != 1 {
		t.Fatalf("read past the response: %d bytes left", rw.in.Len())
	}
	bad := make([]byte, 10)
	binary.BigEndian.PutUint32(bad[2:], maxResponse+1)
	if _, err := NewStreamTransport(&pipeRW{in: bytes.NewReader(bad)}).Send(nil); err == nil {
		t.Fatal("oversized response accepted")
	}
	if _, err := NewStreamTransport(&pipeRW{in: bytes.NewReader(resp[:12])}).Send(nil); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated response: %v", err)
	}
}
