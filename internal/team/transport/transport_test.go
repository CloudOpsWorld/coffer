package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/knock"
)

func newKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// allow returns a PeerCheck accepting only want, counting its calls.
func allow(want ed25519.PublicKey, calls *atomic.Int32) PeerCheck {
	return func(pub ed25519.PublicKey) error {
		if calls != nil {
			calls.Add(1)
		}
		if !bytes.Equal(pub, want) {
			return errors.New("not a member")
		}
		return nil
	}
}

type env struct {
	srv, cli   ed25519.PrivateKey
	knockKey   []byte
	kc         *knock.Checker
	l          *Listener
	srvCalls   atomic.Int32
	lastKnock  [knock.Size]byte
	accepted   chan *Conn
	acceptErrs chan error
}

// newEnv starts a listener on loopback with test limits lim (nil: the
// defaults, with the per-source limits raised: every test connects from
// 127.0.0.1). It closes the listener at cleanup.
func newEnv(t *testing.T, lim *limits) *env {
	t.Helper()
	e := &env{srv: newKey(t), cli: newKey(t), knockKey: bytes.Repeat([]byte{0x42}, 32)}
	e.kc = knock.NewChecker(func() [][]byte { return [][]byte{e.knockKey} })
	if lim == nil {
		d := defaultLimits()
		d.perSource = d.maxPending
		d.rate, d.burst = 1e6, 1e6
		lim = &d
	}
	l, err := listen("127.0.0.1:0", ServerTLS(e.srv, allow(pubOf(e.cli), &e.srvCalls)), e.kc, *lim)
	if err != nil {
		t.Fatal(err)
	}
	e.l = l
	t.Cleanup(func() { l.Close() })
	e.accepted = make(chan *Conn, 16)
	e.acceptErrs = make(chan error, 1)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				e.acceptErrs <- err
				return
			}
			e.accepted <- c
		}
	}()
	return e
}

func (e *env) addr() string { return e.l.Addr().String() }

func (e *env) clientCfg() *tls.Config { return ClientTLS(e.cli, allow(pubOf(e.srv), nil)) }

func (e *env) dial(t *testing.T, cfg *tls.Config) (*Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return Dial(ctx, e.addr(), cfg, e.knockKey)
}

// dialRaw dials without Dial's configuration check, to offer the server
// parameters it must refuse.
func (e *env) dialRaw(t *testing.T, cfg *tls.Config) (*Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return dial(ctx, e.addr(), cfg, e.knockKey)
}

// expectAccept waits for the next accepted connection.
func (e *env) expectAccept(t *testing.T) *Conn {
	t.Helper()
	select {
	case c := <-e.accepted:
		t.Cleanup(func() { c.Close() })
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("no connection accepted")
		return nil
	}
}

// expectNoAccept asserts nothing is accepted within d.
func (e *env) expectNoAccept(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case c := <-e.accepted:
		c.Close()
		t.Fatal("a connection was accepted, want none")
	case <-time.After(d):
	}
}

func TestRoundTripFrames(t *testing.T) {
	e := newEnv(t, nil)
	c, err := e.dial(t, e.clientCfg())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()
	s := e.expectAccept(t)

	if !bytes.Equal(c.Peer(), pubOf(e.srv)) || !bytes.Equal(s.Peer(), pubOf(e.cli)) {
		t.Fatal("Peer() keys do not match")
	}
	if err := c.WriteFrame(7, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	typ, body, err := s.ReadFrame()
	if err != nil || typ != 7 || string(body) != "hello" {
		t.Fatalf("server read %d %q %v", typ, body, err)
	}
	big := bytes.Repeat([]byte{0xab}, MaxFrame)
	go func() { _ = s.WriteFrame(65535, big) }()
	typ, body, err = c.ReadFrame()
	if err != nil || typ != 65535 || !bytes.Equal(body, big) {
		t.Fatalf("client read %d len %d %v", typ, len(body), err)
	}
	if err := s.WriteFrame(1, nil); err != nil {
		t.Fatal(err)
	}
	if typ, body, err = c.ReadFrame(); err != nil || typ != 1 || len(body) != 0 {
		t.Fatalf("empty frame: %d %q %v", typ, body, err)
	}
	if err := c.WriteFrame(1, make([]byte, MaxFrame+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("WriteFrame over MaxFrame: %v", err)
	}
	if got := e.srvCalls.Load(); got != 1 {
		t.Fatalf("server PeerCheck called %d times, want 1", got)
	}
}

func TestConfigSettings(t *testing.T) {
	k := newKey(t)
	for name, cfg := range map[string]*tls.Config{
		"server": ServerTLS(k, allow(nil, nil)),
		"client": ClientTLS(k, allow(nil, nil)),
	} {
		if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
			t.Errorf("%s: versions %x..%x", name, cfg.MinVersion, cfg.MaxVersion)
		}
		if len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
			t.Errorf("%s: curves %v", name, cfg.CurvePreferences)
		}
		if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "coffer/1" {
			t.Errorf("%s: ALPN %v", name, cfg.NextProtos)
		}
		if !cfg.SessionTicketsDisabled || cfg.ClientSessionCache != nil {
			t.Errorf("%s: session resumption must be off (it skips VerifyPeerCertificate)", name)
		}
		if cfg.RootCAs != nil || cfg.ClientCAs != nil {
			t.Errorf("%s: CA pools set", name)
		}
		if cfg.VerifyConnection == nil {
			t.Errorf("%s: no VerifyConnection", name)
		}
	}
	s := ServerTLS(k, allow(nil, nil))
	if s.ClientAuth != tls.RequireAnyClientCert || s.VerifyPeerCertificate == nil {
		t.Error("server: client certificates not required and verified")
	}
	if c := ClientTLS(k, allow(nil, nil)); !c.InsecureSkipVerify || c.ServerName != "" {
		t.Error("client: want InsecureSkipVerify (custom key check) and no SNI")
	}
}

func TestRefuseTLS12(t *testing.T) {
	e := newEnv(t, nil)
	cfg := e.clientCfg()
	cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	cfg.CurvePreferences = nil
	if c, err := e.dialRaw(t, cfg); err == nil {
		c.Close()
		t.Fatal("TLS 1.2 client connected")
	}
	e.expectNoAccept(t, 300*time.Millisecond)
}

func TestRefuseClassicalKEX(t *testing.T) {
	e := newEnv(t, nil)
	cfg := e.clientCfg()
	cfg.CurvePreferences = []tls.CurveID{tls.X25519}
	if c, err := e.dialRaw(t, cfg); err == nil {
		c.Close()
		t.Fatal("X25519-only client connected")
	}
	e.expectNoAccept(t, 300*time.Millisecond)
}

func TestRefuseNoALPN(t *testing.T) {
	e := newEnv(t, nil)
	for _, protos := range [][]string{nil, {"h2"}} {
		cfg := e.clientCfg()
		cfg.NextProtos = protos
		cfg.VerifyConnection = nil // let the client side finish, to test the server's check
		if c, err := e.dialRaw(t, cfg); err == nil {
			c.Close()
			t.Fatalf("client with ALPN %v connected", protos)
		}
	}
	e.expectNoAccept(t, 300*time.Millisecond)
}

func TestRefuseUnknownClient(t *testing.T) {
	e := newEnv(t, nil)
	stranger := newKey(t)
	_, err := e.dial(t, ClientTLS(stranger, allow(pubOf(e.srv), nil)))
	if !errors.Is(err, ErrPeer) {
		t.Fatalf("Dial as non-member: %v, want ErrPeer", err)
	}
	if e.srvCalls.Load() == 0 {
		t.Fatal("server PeerCheck not called")
	}
	e.expectNoAccept(t, 300*time.Millisecond)
}

func TestRefuseWrongServerKey(t *testing.T) {
	e := newEnv(t, nil)
	other := newKey(t)
	_, err := e.dial(t, ClientTLS(e.cli, allow(pubOf(other), nil)))
	if !errors.Is(err, ErrPeer) {
		t.Fatalf("Dial to wrong server key: %v, want ErrPeer", err)
	}
	e.expectNoAccept(t, 300*time.Millisecond)
}

func TestNilPeerCheckRefuses(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := e.dial(t, ClientTLS(e.cli, nil)); !errors.Is(err, ErrPeer) {
		t.Fatalf("client with nil PeerCheck: %v, want ErrPeer", err)
	}
	if err := verifyPeer([][]byte{mustCert(t, e.cli)}, nil); !errors.Is(err, ErrPeer) {
		t.Fatalf("verifyPeer with nil check: %v", err)
	}
}

func mustCert(t testing.TB, k ed25519.PrivateKey) []byte {
	t.Helper()
	der, err := identity.SelfCertDER(k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// weakCert returns a certificate whose subject key is the small-order
// point (0, 1) (encoded 01 00..00), signed by another key.
func weakCert(t *testing.T) []byte {
	weak := make(ed25519.PublicKey, ed25519.PublicKeySize)
	weak[0] = 1
	signer := newKey(t)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "weak"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, &x509.Certificate{SerialNumber: big.NewInt(2)}, weak, signer)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestVerifyPeerRefuses(t *testing.T) {
	var calls atomic.Int32
	check := func(ed25519.PublicKey) error { calls.Add(1); return nil }
	good := mustCert(t, newKey(t))
	cases := map[string][][]byte{
		"no certificate":   nil,
		"two certificates": {good, good},
		"garbage":          {[]byte("not a certificate")},
		"weak (small) key": {weakCert(t)},
	}
	for name, raw := range cases {
		if err := verifyPeer(raw, check); !errors.Is(err, ErrPeer) {
			t.Errorf("%s: %v, want ErrPeer", name, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("PeerCheck called %d times for refused certificates", calls.Load())
	}
	if err := verifyPeer([][]byte{good}, check); err != nil || calls.Load() != 1 {
		t.Fatalf("good certificate: %v (calls %d)", err, calls.Load())
	}
	if err := verifyPeer([][]byte{good}, func(ed25519.PublicKey) error { return errors.New("no") }); !errors.Is(err, ErrPeer) {
		t.Fatalf("PeerCheck error: %v, want ErrPeer", err)
	}
}

func TestNotCoffer(t *testing.T) {
	e := newEnv(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := Dial(ctx, e.addr(), e.clientCfg(), bytes.Repeat([]byte{0x99}, 32))
	if !errors.Is(err, ErrNotCoffer) {
		t.Fatalf("Dial with wrong knock key: %v, want ErrNotCoffer", err)
	}
	if !strings.Contains(err.Error(), "clock") || !strings.Contains(err.Error(), "90 seconds") {
		t.Fatalf("ErrNotCoffer text must mention the clock: %q", err)
	}
	if !strings.Contains(err.Error(), "too many connections from this address (rate limited): retry in a few seconds") {
		t.Fatalf("ErrNotCoffer text must name the rate limit (R42): %q", err)
	}
	e.expectNoAccept(t, 200*time.Millisecond)
}

func TestDialContextCancel(t *testing.T) {
	// A listener that never answers: the knock is never read.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = Dial(ctx, ln.Addr().String(), ClientTLS(newKey(t), allow(nil, nil)), bytes.Repeat([]byte{1}, 32))
	if !errors.Is(err, ErrNotCoffer) {
		t.Fatalf("silent server: %v, want ErrNotCoffer", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("Dial ignored the context deadline")
	}
	if _, err := Dial(context.Background(), ln.Addr().String(), nil, nil); err == nil {
		t.Fatal("Dial with nil config succeeded")
	}
}

func TestFrameTooLarge(t *testing.T) {
	var hdr [frameHeader]byte
	binary.BigEndian.PutUint16(hdr[0:2], 3)
	binary.BigEndian.PutUint32(hdr[2:6], MaxFrame+1)
	r := &countReader{r: io.MultiReader(bytes.NewReader(hdr[:]), endless{})}
	if _, _, err := readFrame(r, MaxFrame); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("readFrame: %v, want ErrFrameTooLarge", err)
	}
	if r.n != frameHeader {
		t.Fatalf("read %d bytes, want only the %d-byte header", r.n, frameHeader)
	}
	// The largest frame is accepted.
	var buf bytes.Buffer
	if err := writeFrame(&buf, 3, make([]byte, MaxFrame)); err != nil {
		t.Fatal(err)
	}
	if typ, body, err := readFrame(&buf, MaxFrame); err != nil || typ != 3 || len(body) != MaxFrame {
		t.Fatalf("MaxFrame body: %d %d %v", typ, len(body), err)
	}
	// Truncated body and header are errors.
	buf.Reset()
	_ = writeFrame(&buf, 3, []byte("abcdef"))
	if _, _, err := readFrame(bytes.NewReader(buf.Bytes()[:buf.Len()-1]), MaxFrame); err == nil {
		t.Fatal("truncated body accepted")
	}
	if _, _, err := readFrame(bytes.NewReader(buf.Bytes()[:3]), MaxFrame); err == nil {
		t.Fatal("truncated header accepted")
	}
}

type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0x5a
	}
	return len(p), nil
}

// rawKnock opens a TCP connection to addr and writes data.
func rawKnock(t *testing.T, addr string, data []byte) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if len(data) > 0 {
		if _, err := c.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// session does a manual knock and TLS handshake, and returns the TLS
// connection with the knock nonce, without the bind exchange.
func (e *env) session(t *testing.T) (*tls.Conn, [32]byte) {
	t.Helper()
	pkt, nonce, err := knock.Make(e.knockKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e.lastKnock = pkt
	raw := rawKnock(t, e.addr(), pkt[:])
	tc := tls.Client(raw, e.clientCfg())
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return tc, nonce
}

func ekmOf(t *testing.T, tc *tls.Conn, nonce [32]byte) []byte {
	t.Helper()
	cs := tc.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial(bindLabel, nonce[:], 32)
	if err != nil {
		t.Fatal(err)
	}
	return ekm
}

// expectClosedNoFrame asserts the server closes tc without sending a frame.
func expectClosedNoFrame(t *testing.T, tc *tls.Conn) {
	t.Helper()
	tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	typ, body, err := readFrame(tc, MaxFrame)
	if err == nil {
		t.Fatalf("server sent frame %d (%d bytes), want close", typ, len(body))
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("server did not close the connection")
	}
}

// TestBindFromOtherSession (ruling R2): a valid knock and TLS handshake
// followed by the bind value of a different session is closed right after
// the handshake; no frame is sent and nothing is accepted.
func TestBindFromOtherSession(t *testing.T) {
	e := newEnv(t, nil)

	// Session A completes and records its bind value.
	a, nonceA := e.session(t)
	bindA := knock.Bind(e.knockKey, ekmOf(t, a, nonceA), knock.ClientToServer)
	if err := writeFrame(a, 0, bindA[:]); err != nil {
		t.Fatal(err)
	}
	if typ, body, err := readFrame(a, MaxFrame); err != nil || typ != 0 || len(body) != 32 {
		t.Fatalf("session A bind: %d %d %v", typ, len(body), err)
	}
	e.expectAccept(t)

	// Session B sends A's bind value.
	b, _ := e.session(t)
	if err := writeFrame(b, 0, bindA[:]); err != nil {
		t.Fatal(err)
	}
	expectClosedNoFrame(t, b)

	// Session C sends a bind over its own exporter but another nonce.
	c, nonceC := e.session(t)
	nonceC[0] ^= 1
	bad := knock.Bind(e.knockKey, ekmOf(t, c, nonceC), knock.ClientToServer)
	_ = writeFrame(c, 0, bad[:])
	expectClosedNoFrame(t, c)

	// Session D reflects the server-direction value.
	d, nonceD := e.session(t)
	refl := knock.Bind(e.knockKey, ekmOf(t, d, nonceD), knock.ServerToClient)
	_ = writeFrame(d, 0, refl[:])
	expectClosedNoFrame(t, d)

	// Session E sends a correct value in a frame of the wrong type.
	f, nonceF := e.session(t)
	right := knock.Bind(e.knockKey, ekmOf(t, f, nonceF), knock.ClientToServer)
	_ = writeFrame(f, 1, right[:])
	expectClosedNoFrame(t, f)

	e.expectNoAccept(t, 300*time.Millisecond)
	// The next valid connection is the next one accepted.
	c2, err := e.dial(t, e.clientCfg())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	s := e.expectAccept(t)
	if err := c2.WriteFrame(9, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if typ, _, err := s.ReadFrame(); err != nil || typ != 9 {
		t.Fatalf("after refusals: %d %v", typ, err)
	}
}

// TestServerBindChecked: a server that skips its bind (or sends a wrong
// one) is refused by Dial with ErrPeer.
func TestServerBindChecked(t *testing.T) {
	srv, cli := newKey(t), newKey(t)
	knockKey := bytes.Repeat([]byte{7}, 32)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var pkt [knock.Size]byte
		if _, err := io.ReadFull(c, pkt[:]); err != nil {
			return
		}
		tc := tls.Server(c, ServerTLS(srv, allow(pubOf(cli), nil)))
		if tc.Handshake() != nil {
			return
		}
		if _, _, err := readFrame(tc, 32); err != nil {
			return
		}
		wrong := knock.Bind(knockKey, make([]byte, 32), knock.ServerToClient)
		_ = writeFrame(tc, 0, wrong[:])
		time.Sleep(time.Second)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Dial(ctx, ln.Addr().String(), ClientTLS(cli, allow(pubOf(srv), nil)), knockKey); !errors.Is(err, ErrPeer) {
		t.Fatalf("wrong server bind: %v, want ErrPeer", err)
	}
}

// silentConn opens a connection that sends nothing.
func silentConn(t *testing.T, addr string) net.Conn { return rawKnock(t, addr, nil) }

// expectClosedNow asserts the server closes c (without writing) quickly.
func expectClosedWithin(t *testing.T, c net.Conn, d time.Duration) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(d))
	var b [1]byte
	n, err := c.Read(b[:])
	if n != 0 {
		t.Fatalf("server wrote %d bytes", n)
	}
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("connection not closed within %v: %v", d, err)
	}
}

// expectOpen asserts c is still open (a read times out) after d.
func expectOpen(t *testing.T, c net.Conn, d time.Duration) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(d))
	var b [1]byte
	_, err := c.Read(b[:])
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("connection closed early: %v", err)
	}
}

// TestFloodOneSource: one source holding its per-source share of
// pre-handshake slots cannot starve another source, and Accept keeps
// serving while silent clients hold their slots.
func TestFloodOneSource(t *testing.T) {
	lim := defaultLimits()
	lim.perSource = 2
	lim.maxPending = 8
	lim.rate, lim.burst = 1e6, 1e6
	flood := netip.MustParseAddr("192.0.2.1")
	other := netip.MustParseAddr("198.51.100.7")
	var n atomic.Int32
	lim.source = func(net.Addr) netip.Addr {
		if n.Add(1) <= 6 {
			return flood
		}
		return other
	}
	e := newEnv(t, &lim)
	var cs []net.Conn
	for range 6 {
		cs = append(cs, silentConn(t, e.addr()))
	}
	// Beyond its share, the flooding source is closed at once.
	for _, c := range cs[2:] {
		expectClosedWithin(t, c, time.Second)
	}
	// Another source still gets through while the first two hold slots.
	c, err := e.dial(t, e.clientCfg())
	if err != nil {
		t.Fatalf("second source starved: %v", err)
	}
	c.Close()
	e.expectAccept(t)
	for _, c := range cs[:2] {
		expectOpen(t, c, 100*time.Millisecond)
	}
}

func TestGlobalPendingCap(t *testing.T) {
	lim := defaultLimits()
	lim.perSource = 100
	lim.maxPending = 3
	lim.rate, lim.burst = 1e6, 1e6
	e := newEnv(t, &lim)
	var held []net.Conn
	for range 3 {
		held = append(held, silentConn(t, e.addr()))
	}
	time.Sleep(100 * time.Millisecond)
	extra := silentConn(t, e.addr())
	expectClosedWithin(t, extra, time.Second)
	for _, c := range held {
		c.Close()
	}
	// Slots are released once the held connections end.
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := e.dial(t, e.clientCfg())
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slots not released: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.expectAccept(t)
}

func TestSourceRateLimit(t *testing.T) {
	lim := defaultLimits()
	lim.perSource = 100
	lim.rate, lim.burst = 0.001, 2
	e := newEnv(t, &lim)
	a := silentConn(t, e.addr())
	b := silentConn(t, e.addr())
	time.Sleep(100 * time.Millisecond)
	c := silentConn(t, e.addr())
	expectClosedWithin(t, c, time.Second)
	expectOpen(t, a, 50*time.Millisecond)
	expectOpen(t, b, 50*time.Millisecond)
}

func TestRateLimiter(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	r := newRateLimiter(1, 3, 2) // 1/s, burst 3, at most 2 sources
	a, b, c := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	for i := range 3 {
		if !r.allow(a, t0) {
			t.Fatalf("burst %d refused", i)
		}
	}
	if r.allow(a, t0) {
		t.Fatal("over burst allowed")
	}
	if !r.allow(a, t0.Add(1100*time.Millisecond)) {
		t.Fatal("not refilled after 1 s")
	}
	if r.allow(a, t0.Add(1200*time.Millisecond)) {
		t.Fatal("refilled too fast")
	}
	if !r.allow(b, t0.Add(1200*time.Millisecond)) {
		t.Fatal("second source refused")
	}
	// The table is full of active sources: a new source is not tracked,
	// and not refused (the pending caps still bound it).
	if !r.allow(c, t0.Add(1200*time.Millisecond)) {
		t.Fatal("untracked source refused")
	}
	if len(r.m) > 2 {
		t.Fatalf("table grew to %d entries", len(r.m))
	}
	// Once the others are idle (full again), they are swept for new ones.
	later := t0.Add(time.Hour)
	if !r.allow(c, later) || len(r.m) > 2 {
		t.Fatal("idle sources not swept")
	}
	if _, ok := r.m[c]; !ok {
		t.Fatal("new source not tracked after sweep")
	}
}

func TestSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":            "192.0.2.1",
		"::ffff:192.0.2.1":     "192.0.2.1",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::",
		"2001:db8:1:2::9%eth0": "2001:db8:1:2::",
	} {
		if got := sourceKey(netip.MustParseAddr(in)); got.String() != want {
			t.Errorf("sourceKey(%s) = %s, want %s", in, got, want)
		}
	}
}

// TestCloseNoLeak: Close returns promptly with connections in every
// stage, Accept fails afterwards, and no goroutine is left behind.
func TestCloseNoLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	srv := newKey(t)
	cli := newKey(t)
	knockKey := bytes.Repeat([]byte{5}, 32)
	kc := knock.NewChecker(func() [][]byte { return [][]byte{knockKey} })
	lim := defaultLimits()
	lim.perSource, lim.rate, lim.burst = 100, 1e6, 1e6
	l, err := listen("127.0.0.1:0", ServerTLS(srv, allow(pubOf(cli), nil)), kc, lim)
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	// Silent, half-knock, and post-knock (TLS pending) connections.
	silentConn(t, addr)
	rawKnock(t, addr, make([]byte, 50))
	pkt, _, _ := knock.Make(knockKey, time.Now())
	rawKnock(t, addr, pkt[:])
	// A finished connection nobody accepts.
	done := make(chan *Conn, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := Dial(ctx, addr, ClientTLS(cli, allow(pubOf(srv), nil)), knockKey)
		if err != nil {
			t.Errorf("Dial: %v", err)
		}
		done <- c
	}()
	c := <-done
	time.Sleep(100 * time.Millisecond)

	start := time.Now()
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Close took %v", d)
	}
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if c != nil {
		c.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			t.Fatalf("goroutines: %d before, %d after Close\n%s", before, runtime.NumGoroutine(),
				buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestListenArgs(t *testing.T) {
	kc := knock.NewChecker(func() [][]byte { return nil })
	if _, err := Listen("127.0.0.1:0", nil, kc); err == nil {
		t.Error("nil config accepted")
	}
	if _, err := Listen("127.0.0.1:0", ServerTLS(newKey(t), nil), nil); err == nil {
		t.Error("nil checker accepted")
	}
	l, err := Listen("127.0.0.1:0", ServerTLS(newKey(t), nil), kc)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}

func TestDialAddrLiteralOnly(t *testing.T) {
	var hooked int
	dialHook = func(*net.Dialer, netip.AddrPort) { hooked++ }
	t.Cleanup(func() { dialHook = nil })
	cfg := ClientTLS(newKey(t), allow(nil, nil))
	key := bytes.Repeat([]byte{1}, 32)
	for _, addr := range []string{"localhost:443", "example.com:443", "team.invalid:1", "127.0.0.1",
		":443", "0.0.0.0:1", "[::]:1", "127.0.0.1:0", "224.0.0.1:1", "[::1]", "127.0.0.1:443 ", "http://127.0.0.1:1"} {
		start := time.Now()
		_, err := Dial(context.Background(), addr, cfg, key)
		if !errors.Is(err, ErrAddr) || !strings.Contains(err.Error(), "IP:port only") {
			t.Errorf("Dial(%q): %v, want ErrAddr", addr, err)
		}
		if time.Since(start) > 100*time.Millisecond {
			t.Errorf("Dial(%q) took %v: refused before any network activity?", addr, time.Since(start))
		}
	}
	if hooked != 0 {
		t.Fatalf("the dialer was reached %d times for refused addresses", hooked)
	}
}

// TestDialerDeadline: the connect itself is bounded by DialTimeout even
// when ctx has no deadline, and by ctx's deadline when earlier. (A test
// against a blackhole address would be flaky; the dialer is inspected.)
func TestDialerDeadline(t *testing.T) {
	var got time.Time
	var gotAddr netip.AddrPort
	dialHook = func(d *net.Dialer, ap netip.AddrPort) { got, gotAddr = d.Deadline, ap }
	t.Cleanup(func() { dialHook = nil })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	cfg := ClientTLS(newKey(t), allow(nil, nil))
	key := bytes.Repeat([]byte{1}, 32)
	start := time.Now()
	Dial(context.Background(), ln.Addr().String(), cfg, key)
	if got.IsZero() || got.Before(start) || got.After(start.Add(DialTimeout+time.Second)) {
		t.Fatalf("dialer deadline %v without a ctx deadline, want about now+%v", got, DialTimeout)
	}
	if gotAddr.String() != ln.Addr().String() {
		t.Fatalf("dialed %v, want %v", gotAddr, ln.Addr())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	want, _ := ctx.Deadline()
	Dial(ctx, ln.Addr().String(), cfg, key)
	if !got.Equal(want) {
		t.Fatalf("dialer deadline %v, want the ctx deadline %v", got, want)
	}
}

func TestConfigChecked(t *testing.T) {
	k := newKey(t)
	kc := knock.NewChecker(func() [][]byte { return nil })
	ctx := context.Background()
	key := bytes.Repeat([]byte{1}, 32)
	edits := map[string]func(*tls.Config){
		"TLS 1.2":         func(c *tls.Config) { c.MinVersion = tls.VersionTLS12 },
		"classical group": func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} },
		"extra group":     func(c *tls.Config) { c.CurvePreferences = append(c.CurvePreferences, tls.X25519) },
		"no ALPN":         func(c *tls.Config) { c.NextProtos = nil },
		"session tickets": func(c *tls.Config) { c.SessionTicketsDisabled = false },
		"no key check":    func(c *tls.Config) { c.VerifyConnection = nil },
		"CA pool":         func(c *tls.Config) { c.RootCAs = x509.NewCertPool(); c.ClientCAs = x509.NewCertPool() },
		"no certificate":  func(c *tls.Config) { c.Certificates = nil },
	}
	for name, edit := range edits {
		cc := ClientTLS(k, allow(nil, nil))
		edit(cc)
		if _, err := Dial(ctx, "127.0.0.1:1", cc, key); !errors.Is(err, ErrConfig) {
			t.Errorf("Dial with %s: %v, want ErrConfig", name, err)
		}
		sc := ServerTLS(k, allow(nil, nil))
		edit(sc)
		if l, err := Listen("127.0.0.1:0", sc, kc); !errors.Is(err, ErrConfig) {
			if l != nil {
				l.Close()
			}
			t.Errorf("Listen with %s: %v, want ErrConfig", name, err)
		}
	}
	if _, err := Dial(ctx, "127.0.0.1:1", ServerTLS(k, allow(nil, nil)), key); !errors.Is(err, ErrConfig) {
		t.Errorf("Dial with a server config: %v", err)
	}
	if _, err := Listen("127.0.0.1:0", ClientTLS(k, allow(nil, nil)), kc); !errors.Is(err, ErrConfig) {
		t.Errorf("Listen with a client config: %v", err)
	}
	sc := ServerTLS(k, allow(nil, nil))
	sc.ClientAuth = tls.RequestClientCert
	if _, err := Listen("127.0.0.1:0", sc, kc); !errors.Is(err, ErrConfig) {
		t.Errorf("Listen without required client certificates: %v", err)
	}
	cc := ClientTLS(k, allow(nil, nil))
	cc.ServerName = "server.example"
	if _, err := Dial(ctx, "127.0.0.1:1", cc, key); !errors.Is(err, ErrConfig) {
		t.Errorf("Dial with SNI: %v", err)
	}
	if _, err := Dial(ctx, "127.0.0.1:1", ClientTLS(k, allow(nil, nil)).Clone(), key); errors.Is(err, ErrConfig) {
		t.Errorf("a clone of ClientTLS refused: %v", err)
	}
}

func TestVerifyStateCurve(t *testing.T) {
	cert, err := x509.ParseCertificate(mustCert(t, newKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	cs := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, NegotiatedProtocol: ALPN,
		PeerCertificates: []*x509.Certificate{cert}}
	if err := verifyState(cs); err != nil {
		t.Fatalf("good state: %v", err)
	}
	cs.CurveID = tls.X25519
	if err := verifyState(cs); !errors.Is(err, ErrPeer) {
		t.Fatalf("X25519 key exchange: %v, want ErrPeer", err)
	}
}

// refusal is one OnRefuse call: its stage, and whether the test's own end
// of the connection had seen it closed before the call went on (closed).
type refusal struct {
	src    netip.Addr
	stage  RefuseStage
	closed bool
}

// refuseEnv is newEnv with an OnRefuse that reports each call on calls.
// When gate is set, each call first waits (up to 5 s) for the test to
// send on it, which the test does once its end of the connection read
// EOF: a call made before the close would wait in vain (closed false).
func refuseEnv(t *testing.T, lim limits, gate chan struct{}) (*env, chan refusal) {
	calls := make(chan refusal, 16)
	lim.onRefuse = func(src netip.Addr, stage RefuseStage) {
		r := refusal{src: src, stage: stage, closed: true}
		if gate != nil {
			select {
			case <-gate:
			case <-time.After(5 * time.Second):
				r.closed = false
			}
		}
		calls <- r
	}
	return newEnv(t, &lim), calls
}

// awaitClose reads c until it is closed (EOF or reset), then opens gate.
func awaitClose(t *testing.T, c net.Conn, gate chan struct{}) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := io.Copy(io.Discard, c)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("the server did not close the connection")
	}
	gate <- struct{}{}
}

func wantRefusal(t *testing.T, calls chan refusal, stage RefuseStage) {
	t.Helper()
	select {
	case r := <-calls:
		if r.stage != stage || !r.closed || r.src != netip.MustParseAddr("127.0.0.1") {
			t.Fatalf("OnRefuse %+v, want stage %d after the close, from 127.0.0.1", r, stage)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("no OnRefuse for stage %d", stage)
	}
	select {
	case r := <-calls:
		t.Fatalf("a second OnRefuse: %+v", r)
	case <-time.After(100 * time.Millisecond):
	}
}

// TestOnRefuseAfterClose (P6-12): a refusal is reported while the
// listener is open, and not once it is closed (its Close cut the
// connection short).
func TestOnRefuseAfterClose(t *testing.T) {
	e, calls := refuseEnv(t, defaultLimits(), nil)
	src := netip.MustParseAddr("192.0.2.7")
	e.l.refused(src, RefuseKnock)
	if len(calls) != 1 {
		t.Fatalf("%d reports while open", len(calls))
	}
	<-calls
	e.l.Close()
	e.l.refused(src, RefuseTLS)
	if len(calls) != 0 {
		t.Fatalf("a report after Close: %+v", <-calls)
	}
}

// TestOnRefuseStages (P6-12): a bad knock, a TLS client with an unknown
// key and a bad bind each call OnRefuse once with their stage and the
// source, after the connection is closed. A connection closed by the rate
// limit, and a good one, do not call it.
func TestOnRefuseStages(t *testing.T) {
	lim := defaultLimits()
	lim.perSource, lim.rate, lim.burst = lim.maxPending, 1e6, 1e6
	gate := make(chan struct{}, 1)
	e, calls := refuseEnv(t, lim, gate)

	random := make([]byte, knock.Size)
	rand.Read(random)
	awaitClose(t, rawKnock(t, e.addr(), random), gate)
	wantRefusal(t, calls, RefuseKnock)

	b, _ := e.session(t)
	bad := make([]byte, 32)
	_ = writeFrame(b, 0, bad)
	expectClosedNoFrame(t, b)
	gate <- struct{}{}
	wantRefusal(t, calls, RefuseBind)

	if _, err := e.dial(t, ClientTLS(newKey(t), allow(pubOf(e.srv), nil))); !errors.Is(err, ErrPeer) {
		t.Fatalf("an unknown client: %v", err)
	}
	gate <- struct{}{} // Dial closed its end: the server's linger ends
	wantRefusal(t, calls, RefuseTLS)

	c, err := e.dial(t, e.clientCfg())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	e.expectAccept(t)
	select {
	case r := <-calls:
		t.Fatalf("a good connection called OnRefuse: %+v", r)
	case <-time.After(100 * time.Millisecond):
	}

	rl := defaultLimits()
	rl.perSource, rl.rate, rl.burst = 100, 0.001, 1
	e2, calls2 := refuseEnv(t, rl, nil)
	first := silentConn(t, e2.addr())
	limited := rawKnock(t, e2.addr(), random)
	expectClosedWithin(t, limited, time.Second)
	first.Close()
	select {
	case r := <-calls2:
		t.Fatalf("a rate-limited or silent connection called OnRefuse: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
}
