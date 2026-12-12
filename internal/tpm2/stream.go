package tpm2

import (
	"encoding/binary"
	"fmt"
	"io"
)

// NewStreamTransport frames TPM 2.0 commands over a byte stream that the
// caller has already connected (for example a test-hook connection to an
// swtpm data socket; swtpm's raw framing is described in
// swtpm_test_transport.go): each Send writes the command and reads the
// 10-byte response header, then exactly the size it announces (bounded by
// maxResponse). It opens nothing itself, so it adds no network transport
// (R16). Close closes rwc.
func NewStreamTransport(rwc io.ReadWriteCloser) Transport { return streamTransport{rwc} }

type streamTransport struct{ rwc io.ReadWriteCloser }

func (s streamTransport) Send(cmd []byte) ([]byte, error) {
	if _, err := s.rwc.Write(cmd); err != nil {
		return nil, err
	}
	hdr := make([]byte, 10)
	if _, err := io.ReadFull(s.rwc, hdr); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(hdr[2:6])
	if size < 10 || size > maxResponse {
		return nil, fmt.Errorf("tpm2: response size %d out of range", size)
	}
	out := make([]byte, size)
	copy(out, hdr)
	if _, err := io.ReadFull(s.rwc, out[10:]); err != nil {
		return nil, err
	}
	return out, nil
}

func (s streamTransport) Close() error { return s.rwc.Close() }
