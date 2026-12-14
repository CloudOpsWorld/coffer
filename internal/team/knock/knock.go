// Package knock implements the pre-TLS knock of the team server (spec
// §10.2): a fixed 96-byte packet a client sends as the first bytes of a TCP
// connection, so the server can stay silent to anyone without the team's
// knock key.
//
// Layout (all multi-byte integers big-endian):
//
//	offset  size  field
//	0       1     version (= Version)
//	1       7     reserved (all zero)
//	8       8     unix time in seconds (uint64; must fit in int64)
//	16      32    random nonce
//	48      48    tag = HMAC-SHA-384(knock key, bytes 0..47)
//
// The package is pure computation; it opens no sockets. Checker is the
// server side: it accepts a packet only if the header is well formed, the
// timestamp is within ±Window of the server clock, the tag verifies in
// constant time under one of the current keys, and the nonce has not been
// accepted within NonceTTL. Bind ties the TLS session to the knock.
//
// What this protects, and under which assumption: a party without a
// current knock key cannot make the server send a byte, assuming
// HMAC-SHA-384 is a secure MAC and the key stays secret. Anyone holding
// the key (every member, and a removed member until the next rotation)
// can pass the knock; mutual TLS is what authenticates them.
package knock

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"sync"
	"time"
)

const (
	// Size is the exact length of a knock packet.
	Size = 96
	// Version is the only knock version accepted.
	Version byte = 1
	// Window is the largest accepted difference, either way, between the
	// knock's timestamp and the server clock (inclusive).
	Window = 90 * time.Second
	// NonceTTL is how long an accepted nonce is remembered. It is 2*Window:
	// a knock accepted at server time s has a timestamp of at least
	// s-Window, so it leaves the window by s+2*Window at the latest.
	NonceTTL = 180 * time.Second
	// MaxNoncesPerSource caps the remembered nonces per source (an IPv4
	// address, or an IPv6 /64). At the cap, new knocks from that source are
	// refused until entries expire; nothing is evicted early, since that
	// would reopen replay of the evicted nonce.
	MaxNoncesPerSource = 4096
	// MaxNonces caps the remembered nonces over all sources (memory bound:
	// on the order of 10 MiB). At the cap, every new knock is refused until
	// entries expire. Only key holders can add entries (the tag is checked
	// first), so filling the cache takes a knock key.
	MaxNonces = 1 << 16
	// MinKeySize is the smallest knock key accepted. Shorter keys are an
	// error in Make and are skipped by Checker, so an empty key in team
	// state can never make knocks forgeable.
	MinKeySize = 32

	headerSize = 48
	tagSize    = 48
	bindLabel  = "coffer knock bind"
)

var (
	errShortKey = errors.New("knock: key too short")
	errTime     = errors.New("knock: time before 1970")
)

// Make builds a knock under key for time now. It returns the packet and its
// nonce (the caller needs the nonce for ExportKeyingMaterial).
func Make(key []byte, now time.Time) (pkt [Size]byte, nonce [32]byte, err error) {
	if len(key) < MinKeySize {
		return pkt, nonce, errShortKey
	}
	ts := now.Unix()
	if ts < 0 {
		return pkt, nonce, errTime
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return pkt, nonce, err
	}
	pkt[0] = Version
	binary.BigEndian.PutUint64(pkt[8:16], uint64(ts))
	copy(pkt[16:48], nonce[:])
	tag(key, pkt[:headerSize], pkt[headerSize:])
	return pkt, nonce, nil
}

// tag writes HMAC-SHA-384(key, hdr) into out.
func tag(key, hdr, out []byte) {
	m := hmac.New(sha512.New384, key)
	m.Write(hdr)
	m.Sum(out[:0])
}

// Direction says which side of the TLS connection sends a Bind value. It is
// MACed into the value, so a value echoed back by the peer never verifies.
type Direction byte

const (
	// ClientToServer is the value the client sends.
	ClientToServer Direction = 1
	// ServerToClient is the value the server sends.
	ServerToClient Direction = 2
)

// Bind returns HMAC-SHA-256(key, "coffer knock bind" ‖ dir ‖ ekm), with dir
// as one byte. The caller gets ekm from
// ExportKeyingMaterial("coffer knock bind", nonce[:], 32) on the TLS
// connection that followed the knock. Each side sends the value for its own
// direction and checks the peer's against the other direction, with
// hmac.Equal.
func Bind(key, ekm []byte, dir Direction) [32]byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(bindLabel))
	m.Write([]byte{byte(dir)})
	m.Write(ekm)
	var out [32]byte
	m.Sum(out[:0])
	return out
}

// KeyID names a knock key without revealing it: HMAC-SHA256 under the key
// of a fixed label. The listener reports it for each connection (which key
// the peer knocked with), so the server can tell an invite's key from the
// team's.
func KeyID(key []byte) [32]byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("coffer knock key id"))
	var out [32]byte
	m.Sum(out[:0])
	return out
}

// Checker verifies knocks on the server. It is safe for concurrent use.
// Build it with NewChecker: a Checker not built that way (a literal, the
// zero value or nil) refuses every knock. Keys and Now may be replaced
// before the first Check, not afterwards; if either is nil, every knock is
// refused.
type Checker struct {
	// Keys returns the currently valid knock keys (current first, then
	// previous ones still in their grace period). It is called once per
	// Check, outside the Checker's lock. Each Check does at most
	// len(Keys()) HMACs, so it should return a short list.
	Keys func() [][]byte
	// Now is the server wall clock (time.Now by default). Check calls it
	// before the HMACs and again under the Checker's lock, so it must be
	// cheap and must not call back into the Checker.
	Now func() time.Time

	// hmacHook, if set, is called once per HMAC computed by Check (tests).
	hmacHook func()
	// maxTotal is the global cap (MaxNonces; lowered by tests).
	maxTotal int

	// ready is set only by NewChecker.
	ready bool

	mu        sync.Mutex
	seen      map[[32]byte]struct{}
	perSource map[netip.Addr]int
	queue     []entry // insertion order; queue[head:] is live
	head      int
}

type entry struct {
	nonce [32]byte
	src   netip.Addr
	exp   int64 // unix seconds; dropped once now > exp
}

// NewChecker returns a Checker over keys using the system clock.
func NewChecker(keys func() [][]byte) *Checker {
	return &Checker{
		Keys:      keys,
		Now:       time.Now,
		ready:     true,
		maxTotal:  MaxNonces,
		seen:      make(map[[32]byte]struct{}),
		perSource: make(map[netip.Addr]int),
	}
}

// Check verifies pkt received from src. On success it returns the nonce and
// the key the knock was made with (an element of Keys(), not a copy; for
// Bind). Any failure returns ok = false and no detail: the server must
// close the connection silently whatever the reason.
func (c *Checker) Check(pkt [Size]byte, src netip.Addr) (nonce [32]byte, key []byte, ok bool) {
	if c == nil || !c.ready || c.Keys == nil || c.Now == nil {
		return nonce, nil, false
	}
	// Cheap header checks first: no HMAC for a malformed packet.
	if pkt[0] != Version {
		return nonce, nil, false
	}
	for _, b := range pkt[1:8] {
		if b != 0 {
			return nonce, nil, false
		}
	}
	ts := binary.BigEndian.Uint64(pkt[8:16])
	if ts > math.MaxInt64 || !inWindow(int64(ts), c.Now().Unix()) {
		return nonce, nil, false
	}

	// Tag: one HMAC per valid key, no early exit, constant-time compare.
	var want [tagSize]byte
	for _, k := range c.Keys() {
		if len(k) < MinKeySize {
			continue
		}
		if c.hmacHook != nil {
			c.hmacHook()
		}
		tag(k, pkt[:headerSize], want[:])
		if hmac.Equal(want[:], pkt[headerSize:]) && key == nil {
			key = k
		}
	}
	if key == nil {
		return nonce, nil, false
	}
	copy(nonce[:], pkt[16:48])

	// Replay cache, only for authenticated knocks.
	if !c.remember(nonce, sourceKey(src), int64(ts)) {
		return [32]byte{}, nil, false
	}
	return nonce, key, true
}

// inWindow reports whether timestamp ts is within ±Window of now. It uses
// bounds instead of |now-ts|, so a hostile ts cannot overflow; now is a real
// clock reading, far from the int64 limits.
func inWindow(ts, now int64) bool {
	w := int64(Window / time.Second)
	return ts >= now-w && ts <= now+w
}

// remember records nonce (timestamp ts) for src. It reports false if the
// nonce was already seen within NonceTTL, a cap is reached, or ts has left
// the window. The clock is read again under the lock, and that one reading
// is used for the window re-check, expiry and the new entry's expiry, so a
// slow HMAC or lock wait cannot accept a knock outside the window.
//
// Expiry uses the wall clock (Now), not a monotonic clock, because knock
// timestamps are wall-clock times. A clock step forward expires entries
// early; if the clock then steps back, a knock whose entry was dropped can
// be back in the window and be replayed. Deployments must keep the clock
// in sync with NTP in slewing mode, not stepping.
func (c *Checker) remember(nonce [32]byte, src netip.Addr, ts int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.Now().Unix()
	c.expire(now)
	if !inWindow(ts, now) {
		return false
	}
	if _, dup := c.seen[nonce]; dup {
		return false
	}
	if len(c.seen) >= c.maxTotal || c.perSource[src] >= MaxNoncesPerSource {
		return false
	}
	c.seen[nonce] = struct{}{}
	c.perSource[src]++
	c.queue = append(c.queue, entry{nonce: nonce, src: src, exp: now + int64(NonceTTL/time.Second)})
	return true
}

// expire drops entries whose expiry is before now, oldest first. Amortised
// O(1) per Check. If the clock steps back, entries simply live longer.
func (c *Checker) expire(now int64) {
	for c.head < len(c.queue) && now > c.queue[c.head].exp {
		e := c.queue[c.head]
		c.queue[c.head] = entry{}
		c.head++
		delete(c.seen, e.nonce)
		if n := c.perSource[e.src] - 1; n > 0 {
			c.perSource[e.src] = n
		} else {
			delete(c.perSource, e.src)
		}
	}
	// Compact once the dead prefix dominates, keeping memory bounded by
	// about twice the live entries.
	if c.head > 0 && c.head >= len(c.queue)/2 {
		n := copy(c.queue, c.queue[c.head:])
		clear(c.queue[n:])
		c.queue = c.queue[:n]
		c.head = 0
	}
}

// entries returns the number of remembered nonces (tests).
func (c *Checker) entries() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

// sourceKey maps an address to its rate-limit bucket: an IPv4 address
// (IPv4-mapped IPv6 unmapped), or the /64 of an IPv6 address, since one
// IPv6 host commonly controls a whole /64. The zero Addr is its own bucket.
func sourceKey(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is6() {
		if p, err := a.WithZone("").Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return a
}
