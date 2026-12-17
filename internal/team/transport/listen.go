package transport

import (
	"crypto/hmac"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"coffer/internal/team/knock"
)

const (
	// KnockDeadline is how long the server waits for the 96 knock bytes.
	KnockDeadline = 3 * time.Second
	// HandshakeDeadline bounds the TLS handshake and the bind exchange
	// after a valid knock.
	HandshakeDeadline = 10 * time.Second

	// MaxPending caps the connections between TCP accept and Accept
	// returning them (knock, handshake, bind, and waiting for Accept) over
	// all sources. Beyond it, new connections are closed at once, silently.
	MaxPending = 256
	// MaxPendingPerSource caps those connections per source (an IPv4
	// address or an IPv6 /64), so one source holding its slots with silent
	// connections cannot take more than this share of MaxPending.
	MaxPendingPerSource = 8
	// SourceRate and SourceBurst are the per-source token bucket for new
	// connections: SourceBurst at once, then SourceRate per second.
	// Connections over the rate are closed at once, silently.
	SourceRate  = 5
	SourceBurst = 20
	// maxRateSources bounds the rate limiter's table. When it is full of
	// sources that are still active, a new source is not rate-limited; the
	// pending caps above still bound it.
	maxRateSources = 4096
	// lingerDeadline bounds the drain after a refusal during TLS, so the
	// peer reads the alert instead of a reset.
	lingerDeadline = time.Second
)

// limits are the Listener's tunables (the constants above; tests change
// them: every test connects from 127.0.0.1).
type limits struct {
	maxPending, perSource int
	rate, burst           float64
	knockDeadline         time.Duration
	handshakeDeadline     time.Duration
	// source maps a remote address to its rate-limit source (tests).
	source func(net.Addr) netip.Addr
	// onRefuse is ListenOptions.OnRefuse (nil: none).
	onRefuse func(src netip.Addr, stage RefuseStage)
}

// RefuseStage is where the listener refused a connection (OnRefuse).
type RefuseStage uint8

const (
	// RefuseKnock: the knock did not check.
	RefuseKnock RefuseStage = 1
	// RefuseTLS: the TLS handshake failed or the peer's key was refused.
	RefuseTLS RefuseStage = 2
	// RefuseBind: the bind exchange after TLS failed.
	RefuseBind RefuseStage = 3
)

func defaultLimits() limits {
	return limits{
		maxPending: MaxPending, perSource: MaxPendingPerSource,
		rate: SourceRate, burst: SourceBurst,
		knockDeadline: KnockDeadline, handshakeDeadline: HandshakeDeadline,
		source: addrSource,
	}
}

// addrSource returns the source bucket of a TCP remote address.
func addrSource(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		return sourceKey(t.AddrPort().Addr())
	}
	return netip.Addr{}
}

// sourceKey maps an address to its bucket: an IPv4 address (IPv4-mapped
// IPv6 unmapped), or the /64 of an IPv6 address, since one IPv6 host
// commonly controls a whole /64 (as package knock does).
func sourceKey(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is6() {
		if p, err := a.WithZone("").Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return a
}

// Listener is a silent team listener. Each TCP connection is handled in
// its own goroutine (at most MaxPending at a time), so slow or silent
// clients never block the accept loop or each other.
type Listener struct {
	ln   net.Listener
	cfg  *tls.Config
	kc   *knock.Checker
	lim  limits
	rate *rateLimiter

	ready chan *Conn
	done  chan struct{}
	once  sync.Once
	err   error
	wg    sync.WaitGroup

	mu        sync.Mutex
	pending   map[net.Conn]struct{}
	perSource map[netip.Addr]int
}

// Listen starts a listener on TCP address addr. cfg must come from
// ServerTLS (ErrConfig otherwise); kc checks the knocks.
func Listen(addr string, cfg *tls.Config, kc *knock.Checker) (*Listener, error) {
	return listen(addr, cfg, kc, defaultLimits())
}

// ListenOptions configures a Listener beyond Listen. Zero rate fields
// keep SourceRate and SourceBurst: test fixtures, whose clients all
// connect from 127.0.0.1 many times a second, raise them; servers keep
// them.
//
// OnRefuse, if not nil, is called once for each connection refused at the
// knock, at TLS (the handshake or the peer check) or at the bind, with its
// source (an IPv4 address, or the /64 of an IPv6 one) and the stage. It
// runs in the connection's goroutine after the connection is closed, so
// it adds no byte to any response and no time to the peer's wait (§10.2);
// it should return quickly. It is not called for connections closed by
// the rate limit or the pending caps, nor for those the listener's Close
// interrupts.
type ListenOptions struct {
	SourceRate, SourceBurst float64
	OnRefuse                func(src netip.Addr, stage RefuseStage)
}

// ListenWith is Listen with o applied.
func ListenWith(addr string, cfg *tls.Config, kc *knock.Checker, o ListenOptions) (*Listener, error) {
	lim := defaultLimits()
	if o.SourceRate > 0 {
		lim.rate = o.SourceRate
	}
	if o.SourceBurst > 0 {
		lim.burst = o.SourceBurst
	}
	lim.onRefuse = o.OnRefuse
	return listen(addr, cfg, kc, lim)
}

func listen(addr string, cfg *tls.Config, kc *knock.Checker, lim limits) (*Listener, error) {
	if err := checkConfig(cfg, true); err != nil {
		return nil, err
	}
	if kc == nil {
		return nil, errors.New("transport: Listen needs a knock checker")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	l := &Listener{
		ln: ln, cfg: cfg, kc: kc, lim: lim,
		rate:      newRateLimiter(lim.rate, lim.burst, maxRateSources),
		ready:     make(chan *Conn),
		done:      make(chan struct{}),
		pending:   make(map[net.Conn]struct{}),
		perSource: make(map[netip.Addr]int),
	}
	l.wg.Add(1)
	go l.loop()
	return l, nil
}

// Addr returns the listening address.
func (l *Listener) Addr() net.Addr { return l.ln.Addr() }

// Accept returns the next connection that passed the knock, TLS and the
// bind exchange. After Close it returns net.ErrClosed.
func (l *Listener) Accept() (*Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops the listener, closes every connection not yet returned by
// Accept, and waits for all its goroutines to end. It is safe to call more
// than once.
func (l *Listener) Close() error {
	l.once.Do(func() {
		close(l.done)
		l.err = l.ln.Close()
		l.mu.Lock()
		for c := range l.pending {
			c.Close()
		}
		l.mu.Unlock()
		l.wg.Wait()
	})
	return l.err
}

func (l *Listener) closed() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}

// loop accepts TCP connections and hands each to its own goroutine after
// the admission checks.
func (l *Listener) loop() {
	defer l.wg.Done()
	backoff := 5 * time.Millisecond
	for {
		c, err := l.ln.Accept()
		if err != nil {
			if l.closed() || errors.Is(err, net.ErrClosed) {
				return
			}
			// Transient (for example out of file descriptors): back off.
			select {
			case <-time.After(backoff):
			case <-l.done:
				return
			}
			backoff = min(2*backoff, time.Second)
			continue
		}
		backoff = 5 * time.Millisecond
		src := l.lim.source(c.RemoteAddr())
		if !l.admit(c, src) {
			c.Close() // nothing written
			continue
		}
		l.wg.Add(1)
		go l.serve(c, src)
	}
}

// admit applies the rate limit and the pending caps, and registers c.
func (l *Listener) admit(c net.Conn, src netip.Addr) bool {
	if !l.rate.allow(src, time.Now()) {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed() || len(l.pending) >= l.lim.maxPending || l.perSource[src] >= l.lim.perSource {
		return false
	}
	l.pending[c] = struct{}{}
	l.perSource[src]++
	return true
}

// release unregisters c.
func (l *Listener) release(c net.Conn, src netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.pending, c)
	if n := l.perSource[src] - 1; n > 0 {
		l.perSource[src] = n
	} else {
		delete(l.perSource, src)
	}
}

// serve runs one connection through the knock, TLS and the bind, then
// hands it to Accept. The connection keeps its pending slot until Accept
// takes it or the listener closes.
func (l *Listener) serve(c net.Conn, src netip.Addr) {
	defer l.wg.Done()
	defer l.release(c, src)
	conn := l.establish(c, src)
	if conn == nil {
		return
	}
	select {
	case l.ready <- conn:
	case <-l.done:
		c.Close()
	}
}

// establish returns nil, with c closed, on any failure. Before TLS it
// closes without writing anything. A refusal at the knock, TLS or the
// bind is reported to OnRefuse once c is closed (refused).
func (l *Listener) establish(c net.Conn, src netip.Addr) *Conn {
	c.SetDeadline(time.Now().Add(l.lim.knockDeadline))
	var pkt [knock.Size]byte
	if _, err := io.ReadFull(c, pkt[:]); err != nil {
		// Silent or short: not a knock to judge, and not reported to
		// OnRefuse: a port scan's connect-and-close and a client that
		// gave up look the same, and neither was refused by a check.
		c.Close()
		return nil
	}
	nonce, key, ok := l.kc.Check(pkt, src)
	if !ok {
		c.Close()
		l.refused(src, RefuseKnock)
		return nil
	}

	c.SetDeadline(time.Now().Add(l.lim.handshakeDeadline))
	tc := tls.Server(c, l.cfg)
	if err := tc.Handshake(); err != nil {
		linger(c)
		l.refused(src, RefuseTLS)
		return nil
	}
	cs := tc.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial(bindLabel, nonce[:], 32)
	if err != nil {
		c.Close()
		l.refused(src, RefuseTLS)
		return nil
	}
	want := knock.Bind(key, ekm, knock.ClientToServer)
	typ, body, err := readFrame(tc, len(want))
	if err != nil || typ != 0 || !hmac.Equal(body, want[:]) {
		c.Close() // the raw conn: no close_notify, nothing written
		l.refused(src, RefuseBind)
		return nil
	}
	mine := knock.Bind(key, ekm, knock.ServerToClient)
	if err := writeFrame(tc, 0, mine[:]); err != nil {
		c.Close()
		return nil
	}
	pub, err := peerKey(cs)
	if err != nil {
		c.Close()
		l.refused(src, RefuseTLS)
		return nil
	}
	c.SetDeadline(time.Time{})
	return &Conn{tc: tc, peer: pub, knockID: knock.KeyID(key)}
}

// refused reports a refusal at stage to OnRefuse, unless there is none or
// the listener is closing (its Close cut the connection short).
func (l *Listener) refused(src netip.Addr, stage RefuseStage) {
	if l.lim.onRefuse != nil && !l.closed() {
		l.lim.onRefuse(src, stage)
	}
}

// linger closes c after a refusal during TLS: it half-closes, then drains
// what the peer sends for up to lingerDeadline, so the peer reads our
// alert rather than a reset (on Windows a reset discards unread data).
// Listener.Close interrupts it by closing c.
func linger(c net.Conn) {
	if t, ok := c.(*net.TCPConn); ok {
		t.CloseWrite()
		c.SetReadDeadline(time.Now().Add(lingerDeadline))
		io.CopyN(io.Discard, c, 1<<16)
	}
	c.Close()
}

// rateLimiter is a per-source token bucket with a bounded table.
type rateLimiter struct {
	mu        sync.Mutex
	rate      float64
	burst     float64
	max       int
	m         map[netip.Addr]*bucket
	lastSweep time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newRateLimiter(rate, burst float64, max int) *rateLimiter {
	return &rateLimiter{rate: rate, burst: burst, max: max, m: make(map[netip.Addr]*bucket)}
}

// allow takes a token for src at time now.
func (r *rateLimiter) allow(src netip.Addr, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.m[src]
	if b == nil {
		if len(r.m) >= r.max {
			r.sweep(now)
		}
		if len(r.m) >= r.max {
			return true // untracked: see maxRateSources
		}
		b = &bucket{tokens: r.burst, last: now}
		r.m[src] = b
	} else if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = min(r.burst, b.tokens+el*r.rate)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// sweep drops sources whose bucket is full again (idle). It runs at most
// once a second, so a full table costs O(max) only that often.
func (r *rateLimiter) sweep(now time.Time) {
	if now.Sub(r.lastSweep) < time.Second && !r.lastSweep.IsZero() {
		return
	}
	r.lastSweep = now
	for k, b := range r.m {
		if b.tokens+now.Sub(b.last).Seconds()*r.rate >= r.burst {
			delete(r.m, k)
		}
	}
}
