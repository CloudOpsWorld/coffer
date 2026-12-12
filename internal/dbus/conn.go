package dbus

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"coffer/internal/hw"
)

// SystemBusSocket is the system bus. It is fixed: DBUS_SYSTEM_BUS_ADDRESS
// is deliberately ignored, so the environment cannot redirect coffer's
// presence and session queries to another peer.
const SystemBusSocket = "/run/dbus/system_bus_socket"

// Bus driver names.
const (
	BusName      = "org.freedesktop.DBus"
	BusPath      = ObjectPath("/org/freedesktop/DBus")
	BusInterface = "org.freedesktop.DBus"
)

// MaxRecvLen caps the messages a Conn decodes (header + body). Larger
// ones are read and discarded without being allocated or decoded, and
// counted (Stats.Skipped); the connection stays up. The spec allows 128
// MiB, but any local process can unicast a message to coffer, and
// coffer's largest legitimate replies are tiny: the system bus ListNames
// (a few hundred names), a logind session GetAll and ListSessions are a
// few KiB; fprintd replies and signals are tens of bytes. 1 MiB leaves
// more than 100x headroom.
const MaxRecvLen = 1 << 20

// DefaultTimeout bounds Call.
const DefaultTimeout = 30 * time.Second

// sigBuffer is the per-subscription signal queue. The reader never blocks
// on a subscriber: when a queue is full, further signals for it are
// dropped (and counted), so a slow consumer cannot stall Call.
const sigBuffer = 64

var (
	// ErrAddress: the bus address is missing or not a unix socket (R16).
	ErrAddress = errors.New("dbus: unsupported bus address (only unix:path= and unix:abstract= are allowed)")
	// ErrClosed: the connection is closed.
	ErrClosed = errors.New("dbus: connection closed")
)

// Error is a D-Bus error reply.
type Error struct {
	Name string
	Body []any
}

// Error's text is the peer's: its name and message are made safe
// (hw.CleanText: no control or bidi characters, at most 256 runes each)
// because the text reaches agent.log and, through error-derived audit
// fields, the audit log.
func (e *Error) Error() string {
	if len(e.Body) > 0 {
		if s, ok := e.Body[0].(string); ok {
			return "dbus: " + hw.CleanText(e.Name) + ": " + hw.CleanText(s)
		}
	}
	return "dbus: " + hw.CleanText(e.Name)
}

// Signal is a received signal. Sender is the unique name the bus daemon
// stamped on it; callers that act on a signal must compare it with the
// unique name owning the service they trust (GetNameOwner): any peer on
// the bus can emit a signal with any path, interface and member.
type Signal struct {
	// Seq is the receive order of the message on its Conn: a signal
	// with a Seq greater than a reply's (CallContextSeq) was received,
	// and so sent by that peer, after the reply.
	Seq       uint64
	Sender    string
	Path      ObjectPath
	Interface string
	Member    string
	Body      []any
}

type subscription struct {
	ch      chan *Signal
	match   string
	rule    matchRule
	dropped uint64
}

// Conn is a connection to a message bus.
type Conn struct {
	rwc     io.ReadWriteCloser
	r       *bufio.Reader
	wmu     sync.Mutex
	mu      sync.Mutex
	serial  uint32
	calls   map[uint32]chan *Message
	subs    []*subscription
	err     error // set once closed
	done    chan struct{}
	name    string
	seq     uint64 // messages received (readLoop only)
	bad     uint64 // well-framed messages dropped as undecodable
	skipped uint64 // frames over maxRecv skipped unread
	maxRecv uint64 // receive cap (MaxRecvLen)
}

// SystemBus connects to the system bus.
func SystemBus() (*Conn, error) {
	return dialUnix(SystemBusSocket)
}

// SessionBus connects to the session bus named by DBUS_SESSION_BUS_ADDRESS.
// Only unix:path= and unix:abstract= entries are accepted; an address with
// any other transport (tcp:, nonce-tcp:, unixexec:, autolaunch:, ...) is
// refused outright, even when a unix entry is also listed.
func SessionBus() (*Conn, error) {
	path, err := parseAddress(os.Getenv("DBUS_SESSION_BUS_ADDRESS"))
	if err != nil {
		return nil, err
	}
	return dialUnix(path)
}

// parseAddress returns the socket path (abstract names as "@name") of the
// first entry of a D-Bus server address. Every entry must be a unix
// path= or abstract= entry (R16: no network transports).
func parseAddress(addr string) (string, error) {
	if addr == "" {
		return "", fmt.Errorf("%w: empty address", ErrAddress)
	}
	var first string
	for _, entry := range strings.Split(addr, ";") {
		if entry == "" {
			continue
		}
		transport, params, ok := strings.Cut(entry, ":")
		if !ok || transport != "unix" {
			return "", fmt.Errorf("%w: transport %q", ErrAddress, transport)
		}
		var path string
		for _, kv := range strings.Split(params, ",") {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				return "", fmt.Errorf("%w: malformed parameter %q", ErrAddress, kv)
			}
			v, err := unescapeAddress(v)
			if err != nil {
				return "", err
			}
			switch k {
			case "path":
				if path != "" || !strings.HasPrefix(v, "/") {
					return "", fmt.Errorf("%w: bad unix path", ErrAddress)
				}
				path = v
			case "abstract":
				if path != "" || v == "" {
					return "", fmt.Errorf("%w: bad unix abstract name", ErrAddress)
				}
				path = "@" + v
			case "guid":
			default:
				// tmpdir=, dir=, runtime= are listen-only; anything else
				// is unknown.
				return "", fmt.Errorf("%w: unix parameter %q", ErrAddress, k)
			}
		}
		if path == "" {
			return "", fmt.Errorf("%w: unix entry without path or abstract", ErrAddress)
		}
		if strings.IndexByte(path, 0) >= 0 {
			return "", fmt.Errorf("%w: NUL in path", ErrAddress)
		}
		if first == "" {
			first = path
		}
	}
	if first == "" {
		return "", fmt.Errorf("%w: no entries", ErrAddress)
	}
	return first, nil
}

// unescapeAddress percent-decodes an address value strictly.
func unescapeAddress(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", fmt.Errorf("%w: malformed escape", ErrAddress)
		}
		hi, ok1 := unhex(s[i+1])
		lo, ok2 := unhex(s[i+2])
		if !ok1 || !ok2 {
			return "", fmt.Errorf("%w: malformed escape", ErrAddress)
		}
		b.WriteByte(hi<<4 | lo)
		i += 2
	}
	return b.String(), nil
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// dialUnix connects to a unix socket ("@name" = abstract) and sets up the
// connection. The network is the literal "unix" (checked by nonet_test).
func dialUnix(path string) (*Conn, error) {
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dbus: connecting to %s: %w", path, err)
	}
	return newConn(c, os.Getuid())
}

// NewConn runs the client handshake (SASL EXTERNAL with the process uid,
// then Hello) over an already-connected stream, such as one end of a
// socketpair to an in-process test bus (package dbustest). Production code
// uses SystemBus and SessionBus.
func NewConn(rwc io.ReadWriteCloser) (*Conn, error) {
	return newConn(rwc, os.Getuid())
}

func newConn(rwc io.ReadWriteCloser, uid int) (*Conn, error) {
	if _, err := authExternal(rwc, uid); err != nil {
		rwc.Close()
		return nil, err
	}
	c := &Conn{
		rwc:     rwc,
		r:       bufio.NewReader(rwc),
		calls:   map[uint32]chan *Message{},
		maxRecv: MaxRecvLen,
		done:    make(chan struct{}),
	}
	go c.readLoop()
	body, err := c.Call(BusName, string(BusPath), BusInterface, "Hello")
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("dbus: Hello: %w", err)
	}
	name, ok := firstString(body)
	if !ok {
		c.Close()
		return nil, fmt.Errorf("%w: Hello returned no name", ErrInvalid)
	}
	c.name = name
	return c, nil
}

func firstString(body []any) (string, bool) {
	if len(body) == 0 {
		return "", false
	}
	s, ok := body[0].(string)
	return s, ok
}

// UniqueName is this connection's unique bus name.
func (c *Conn) UniqueName() string { return c.name }

// Close closes the connection; pending calls fail and subscription
// channels are closed.
func (c *Conn) Close() error {
	c.shutdown(ErrClosed)
	return nil
}

// Done is closed when the connection is closed.
func (c *Conn) Done() <-chan struct{} { return c.done }

func (c *Conn) shutdown(err error) {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	c.err = err
	calls, subs := c.calls, c.subs
	c.calls, c.subs = nil, nil
	c.mu.Unlock()
	c.rwc.Close()
	for _, ch := range calls {
		close(ch)
	}
	for _, s := range subs {
		close(s.ch)
	}
	close(c.done)
}

func (c *Conn) readLoop() {
	for {
		buf, order, hdrLen, err := readFrame(c.r, c.maxRecv)
		if err == errSkipped {
			// Any local process may unicast a large message to coffer;
			// it is skipped unread and uncounted against the connection.
			c.seq++
			c.mu.Lock()
			c.skipped++
			c.mu.Unlock()
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				err = ErrClosed
			}
			c.shutdown(err)
			return
		}
		c.seq++
		m, err := decodeMessage(buf, order, hdrLen)
		if err != nil {
			// The frame was length-delimited, so the stream is still in
			// sync: drop this message instead of the connection (another
			// bus peer could otherwise disconnect coffer with one unicast
			// message the daemon forwards but this client refuses).
			c.mu.Lock()
			c.bad++
			c.mu.Unlock()
			continue
		}
		m.recvSeq = c.seq
		switch m.Type {
		case TypeMethodReturn, TypeError:
			c.mu.Lock()
			ch := c.calls[m.ReplySerial()]
			delete(c.calls, m.ReplySerial())
			c.mu.Unlock()
			if ch != nil {
				ch <- m // buffered (1)
			}
		case TypeSignal:
			sig := &Signal{Seq: m.recvSeq, Sender: m.Sender(), Path: m.Path(), Interface: m.Interface(), Member: m.Member(), Body: m.Body}
			c.mu.Lock()
			for _, s := range c.subs {
				if !s.rule.matches(sig) {
					continue
				}
				select {
				case s.ch <- sig:
				default:
					s.dropped++
				}
			}
			c.mu.Unlock()
		}
		// Method calls addressed to us and unknown types are ignored.
	}
}

func (c *Conn) send(ctx context.Context, m *Message) (uint32, chan *Message, error) {
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return 0, nil, err
	}
	c.serial++
	if c.serial == 0 {
		c.serial = 1
	}
	m.Serial = c.serial
	var ch chan *Message
	if m.Type == TypeMethodCall && m.Flags&FlagNoReplyExpected == 0 {
		ch = make(chan *Message, 1)
		c.calls[m.Serial] = ch
	}
	c.mu.Unlock()
	b, err := m.Marshal()
	if err != nil {
		c.forget(m.Serial)
		return 0, nil, err
	}
	c.wmu.Lock()
	// A bus that stops reading must not hang the caller past ctx.
	dl, hasDL := ctx.Deadline()
	wd, canDL := c.rwc.(interface{ SetWriteDeadline(time.Time) error })
	if hasDL && canDL {
		wd.SetWriteDeadline(dl)
	}
	_, err = c.rwc.Write(b)
	if hasDL && canDL {
		wd.SetWriteDeadline(time.Time{})
	}
	c.wmu.Unlock()
	if err != nil {
		// A failed or partial write leaves the stream unusable.
		c.shutdown(fmt.Errorf("%w: write: %v", ErrClosed, err))
		return 0, nil, c.closedErr()
	}
	return m.Serial, ch, nil
}

func (c *Conn) forget(serial uint32) {
	c.mu.Lock()
	if c.calls != nil {
		delete(c.calls, serial)
	}
	c.mu.Unlock()
}

// Call calls a method with DefaultTimeout and returns the reply body. A
// D-Bus error reply is returned as *Error.
func (c *Conn) Call(dest, path, iface, method string, args ...any) ([]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultTimeout)
	defer cancel()
	return c.CallContext(ctx, dest, path, iface, method, args...)
}

// CallContext is Call bounded by ctx. When dest is a unique name (":1.5")
// or the bus driver, the reply must come from it.
func (c *Conn) CallContext(ctx context.Context, dest, path, iface, method string, args ...any) ([]any, error) {
	body, _, err := c.CallContextSeq(ctx, dest, path, iface, method, args...)
	return body, err
}

// CallContextSeq is CallContext that also returns the receive order of
// the reply (compare Signal.Seq).
func (c *Conn) CallContextSeq(ctx context.Context, dest, path, iface, method string, args ...any) ([]any, uint64, error) {
	m, err := NewMethodCall(dest, ObjectPath(path), iface, method, args...)
	if err != nil {
		return nil, 0, err
	}
	serial, ch, err := c.send(ctx, m)
	if err != nil {
		return nil, 0, err
	}
	select {
	case r, ok := <-ch:
		if !ok {
			return nil, 0, c.closedErr()
		}
		if (strings.HasPrefix(dest, ":") || dest == BusName) && r.Sender() != dest {
			return nil, 0, fmt.Errorf("%w: reply from %q, expected %q", ErrInvalid, r.Sender(), dest)
		}
		if r.Type == TypeError {
			return nil, 0, &Error{Name: r.ErrorName(), Body: r.Body}
		}
		return r.Body, r.recvSeq, nil
	case <-ctx.Done():
		c.forget(serial)
		return nil, 0, ctx.Err()
	}
}

func (c *Conn) closedErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	return ErrClosed
}

// Subscribe registers the match rule with the bus (AddMatch) and returns a
// channel of matching signals. The rule is also applied locally, except a
// well-known sender name, which only the bus can resolve: check
// Signal.Sender. Supported keys: type (must be 'signal'), sender,
// interface, member, path, destination; values in single quotes. The
// channel is closed by Unsubscribe or when the connection closes; signals
// are dropped while it is full (sigBuffer).
func (c *Conn) Subscribe(match string) (<-chan *Signal, error) {
	rule, err := parseMatch(match)
	if err != nil {
		return nil, err
	}
	if _, err := c.Call(BusName, string(BusPath), BusInterface, "AddMatch", match); err != nil {
		return nil, err
	}
	s := &subscription{ch: make(chan *Signal, sigBuffer), match: match, rule: rule}
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return nil, err
	}
	c.subs = append(c.subs, s)
	c.mu.Unlock()
	return s.ch, nil
}

// Unsubscribe removes the subscription that returned ch (RemoveMatch) and
// closes ch.
func (c *Conn) Unsubscribe(ch <-chan *Signal) error {
	c.mu.Lock()
	var s *subscription
	for i, x := range c.subs {
		if x.ch == ch {
			s = x
			c.subs = append(c.subs[:i:i], c.subs[i+1:]...)
			break
		}
	}
	c.mu.Unlock()
	if s == nil {
		return nil
	}
	close(s.ch)
	_, err := c.Call(BusName, string(BusPath), BusInterface, "RemoveMatch", s.match)
	return err
}

// GetNameOwner returns the unique name owning name.
func (c *Conn) GetNameOwner(ctx context.Context, name string) (string, error) {
	body, err := c.CallContext(ctx, BusName, string(BusPath), BusInterface, "GetNameOwner", name)
	if err != nil {
		return "", err
	}
	s, ok := firstString(body)
	if !ok || !strings.HasPrefix(s, ":") {
		return "", fmt.Errorf("%w: GetNameOwner returned %v", ErrInvalid, body)
	}
	return s, nil
}

// matchRule is the locally checked part of a match rule.
type matchRule struct {
	sender, iface, member, dest, arg0 string
	hasArg0                           bool
	path                              ObjectPath
}

func (r matchRule) matches(s *Signal) bool {
	switch {
	// Unique names and the bus driver (which always stamps its own name)
	// are compared here, so look-alike unicast signals from other peers
	// never reach the queue; well-known senders only the bus resolves.
	case (strings.HasPrefix(r.sender, ":") || r.sender == BusName) && s.Sender != r.sender:
	case r.hasArg0 && (len(s.Body) == 0 || s.Body[0] != any(r.arg0)):
	case r.iface != "" && s.Interface != r.iface:
	case r.member != "" && s.Member != r.member:
	case r.path != "" && s.Path != r.path:
	default:
		return true
	}
	return false
}

// parseMatch parses key='value',... (values without apostrophes).
func parseMatch(s string) (matchRule, error) {
	var r matchRule
	bad := func(why string) (matchRule, error) {
		return matchRule{}, fmt.Errorf("dbus: match rule %q: %s", s, why)
	}
	if len(s) > 1024 {
		return bad("too long")
	}
	typ := false
	for s2 := s; s2 != ""; {
		k, rest, ok := strings.Cut(s2, "=")
		if !ok || !strings.HasPrefix(rest, "'") {
			return bad("expected key='value'")
		}
		end := strings.IndexByte(rest[1:], '\'')
		if end < 0 {
			return bad("unterminated value")
		}
		v := rest[1 : 1+end]
		s2 = rest[2+end:]
		if s2 != "" {
			if s2[0] != ',' {
				return bad("expected ','")
			}
			s2 = s2[1:]
		}
		var err error
		switch k {
		case "type":
			if v != "signal" {
				return bad("only type='signal' is supported")
			}
			typ = true
		case "sender":
			r.sender, err = v, validBusName(v)
		case "interface":
			r.iface, err = v, validInterface(v)
		case "member":
			r.member, err = v, validMember(v)
		case "path":
			r.path, err = ObjectPath(v), validPath(v)
		case "arg0":
			r.arg0, r.hasArg0 = v, true
		case "destination":
			r.dest, err = v, validBusName(v)
		default:
			return bad("unsupported key " + k)
		}
		if err != nil {
			return bad(err.Error())
		}
	}
	if !typ {
		return bad("type='signal' is required")
	}
	return r, nil
}

// Stats counts messages a Conn did not deliver, for the agent's log.
type Stats struct {
	Skipped     uint64 // frames over MaxRecvLen, discarded unread
	Undecodable uint64 // frames that failed validation
	Dropped     uint64 // signals dropped because a subscription was full
}

// Stats returns the connection's drop counters. Dropped covers the
// current subscriptions only.
func (c *Conn) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := Stats{Skipped: c.skipped, Undecodable: c.bad}
	for _, sub := range c.subs {
		s.Dropped += sub.dropped
	}
	return s
}
