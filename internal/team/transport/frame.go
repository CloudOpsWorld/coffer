package transport

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	// MaxFrame is the largest frame body, in bytes (spec §10.3: 1 MiB for
	// control messages).
	MaxFrame = 1 << 20

	// frameHeader is the frame header size: type (uint16) ‖ length
	// (uint32), both big-endian.
	frameHeader = 6
)

// ErrFrameTooLarge is returned for a frame body over the limit. The body
// of an oversized incoming frame is never read.
var ErrFrameTooLarge = errors.New("transport: frame too large")

// readFrame reads one frame from r. The declared length is checked against
// max before any body byte is read or allocated.
func readFrame(r io.Reader, max int) (typ uint16, body []byte, err error) {
	var hdr [frameHeader]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	typ = binary.BigEndian.Uint16(hdr[0:2])
	n := binary.BigEndian.Uint32(hdr[2:6])
	if uint64(n) > uint64(max) || n > MaxFrame {
		return 0, nil, fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, n)
	}
	body = make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return typ, body, nil
}

// writeFrame writes one frame to w in a single Write.
func writeFrame(w io.Writer, typ uint16, body []byte) error {
	if len(body) > MaxFrame {
		return fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, len(body))
	}
	buf := make([]byte, frameHeader+len(body))
	binary.BigEndian.PutUint16(buf[0:2], typ)
	binary.BigEndian.PutUint32(buf[2:6], uint32(len(body)))
	copy(buf[frameHeader:], body)
	_, err := w.Write(buf)
	return err
}

// Conn is an authenticated connection: the knock, TLS 1.3 with both keys
// checked, and the bind exchange have all passed. ReadFrame and WriteFrame
// may be called concurrently with each other; each is serialised with
// itself.
type Conn struct {
	tc      *tls.Conn
	peer    ed25519.PublicKey
	knockID [32]byte // server side: knock.KeyID of the key the peer knocked with

	rmu, wmu  sync.Mutex
	closeOnce sync.Once
	closeErr  error
}

// KnockID is, on a server's connection, knock.KeyID of the key the peer
// knocked with (zero on a client's).
func (c *Conn) KnockID() [32]byte { return c.knockID }

// Peer returns the peer's Ed25519 key (a copy).
func (c *Conn) Peer() ed25519.PublicKey { return append(ed25519.PublicKey(nil), c.peer...) }

// ReadFrame reads the next frame. A body over MaxFrame is refused without
// being read; the connection should then be closed.
func (c *Conn) ReadFrame() (typ uint16, body []byte, err error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	return readFrame(c.tc, MaxFrame)
}

// WriteFrame writes one frame. A body over MaxFrame is refused.
func (c *Conn) WriteFrame(typ uint16, body []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return writeFrame(c.tc, typ, body)
}

// SetDeadline sets the read and write deadline of the connection (the
// zero time clears it). Callers should keep one set: an authenticated
// peer can still stall.
func (c *Conn) SetDeadline(t time.Time) error { return c.tc.SetDeadline(t) }

// RemoteAddr returns the peer's network address.
func (c *Conn) RemoteAddr() net.Addr { return c.tc.RemoteAddr() }

// Close closes the connection. It is safe to call more than once.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() { c.closeErr = c.tc.Close() })
	return c.closeErr
}
