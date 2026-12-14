package transport

import (
	"context"
	"crypto/hmac"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"coffer/internal/team/knock"
)

// DialTimeout bounds the knock, handshake and bind of Dial when ctx has no
// earlier deadline.
const DialTimeout = 15 * time.Second

// countConn counts the bytes read from the server, to tell a silent
// server (ErrNotCoffer) from one that answered and refused (ErrPeer).
type countConn struct {
	net.Conn
	n atomic.Int64
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// Dial connects to a team server at addr: TCP, the knock under knockKey,
// TLS with cfg (from ClientTLS), then the bind exchange. It returns
// ErrNotCoffer if the server never sent a byte and an error wrapping
// ErrPeer if it answered but the connection was refused either way.
//
// A TLS 1.3 client finishes its handshake before the server has checked
// the client's key, so a server refusing us shows up while we wait for
// its bind frame, as an alert or a reset. Both are ErrPeer.
func Dial(ctx context.Context, addr string, cfg *tls.Config, knockKey []byte) (*Conn, error) {
	if cfg == nil {
		return nil, errors.New("transport: nil TLS config")
	}
	pkt, nonce, err := knock.Make(knockKey, time.Now())
	if err != nil {
		return nil, fmt.Errorf("transport: knock: %w", err)
	}
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	cc := &countConn{Conn: raw}
	deadline := time.Now().Add(DialTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	raw.SetDeadline(deadline)
	// Cancelling ctx interrupts any blocked read or write.
	stop := context.AfterFunc(ctx, func() { raw.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	c, err := clientSession(ctx, cc, cfg, pkt, nonce, knockKey)
	if err != nil {
		raw.Close()
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, ctx.Err()
		}
		if errors.Is(err, ErrPeer) {
			return nil, err
		}
		if cc.n.Load() == 0 {
			return nil, fmt.Errorf("%w [%v]", ErrNotCoffer, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrPeer, err)
	}
	if !stop() {
		// ctx ended while finishing: the deadline may have been forced.
		c.Close()
		return nil, ctx.Err()
	}
	raw.SetDeadline(time.Time{})
	return c, nil
}

// clientSession runs the knock, the handshake and the bind exchange.
func clientSession(ctx context.Context, cc *countConn, cfg *tls.Config, pkt [knock.Size]byte, nonce [32]byte, key []byte) (*Conn, error) {
	if _, err := cc.Write(pkt[:]); err != nil {
		return nil, err
	}
	tc := tls.Client(cc, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	cs := tc.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial(bindLabel, nonce[:], 32)
	if err != nil {
		return nil, err
	}
	mine := knock.Bind(key, ekm, knock.ClientToServer)
	if err := writeFrame(tc, 0, mine[:]); err != nil {
		return nil, err
	}
	typ, body, err := readFrame(tc, len(mine))
	if err != nil {
		return nil, fmt.Errorf("%w: no bind from server: %v", ErrPeer, err)
	}
	want := knock.Bind(key, ekm, knock.ServerToClient)
	if typ != 0 || !hmac.Equal(body, want[:]) {
		return nil, fmt.Errorf("%w: bad bind from server", ErrPeer)
	}
	pub, err := peerKey(cs)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPeer, err)
	}
	return &Conn{tc: tc, peer: pub}, nil
}
