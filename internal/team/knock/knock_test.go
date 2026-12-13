package knock

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	t0    = time.Unix(1_800_000_000, 0)
	key1  = bytes.Repeat([]byte{0x11}, 32)
	key2  = bytes.Repeat([]byte{0x22}, 32)
	key3  = bytes.Repeat([]byte{0x33}, 32)
	srcA  = netip.MustParseAddr("192.0.2.1")
	srcB  = netip.MustParseAddr("198.51.100.7")
	srcV6 = netip.MustParseAddr("2001:db8::1")
)

// newTestChecker returns a Checker over keys whose clock reads *now.
func newTestChecker(now *time.Time, keys ...[]byte) *Checker {
	c := NewChecker(func() [][]byte { return keys })
	c.Now = func() time.Time { return *now }
	return c
}

// rawPacket builds a packet with arbitrary header fields and a correct tag
// under key, so tests reach the header checks rather than the tag check.
func rawPacket(key []byte, ver byte, reserved [7]byte, ts uint64, nonce [32]byte) [Size]byte {
	var p [Size]byte
	p[0] = ver
	copy(p[1:8], reserved[:])
	binary.BigEndian.PutUint64(p[8:16], ts)
	copy(p[16:48], nonce[:])
	m := hmac.New(sha512.New384, key)
	m.Write(p[:48])
	copy(p[48:], m.Sum(nil))
	return p
}

func mustMake(t testing.TB, key []byte, at time.Time) ([Size]byte, [32]byte) {
	t.Helper()
	p, n, err := Make(key, at)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	return p, n
}

func TestKnockAccepts(t *testing.T) {
	now := t0
	c := newTestChecker(&now, key1, key2)
	p, n := mustMake(t, key1, now)
	if p[0] != Version {
		t.Fatalf("version byte = %d", p[0])
	}
	if !bytes.Equal(p[16:48], n[:]) {
		t.Fatal("nonce not at bytes 16..48")
	}
	if got := binary.BigEndian.Uint64(p[8:16]); got != uint64(t0.Unix()) {
		t.Fatalf("timestamp = %d", got)
	}
	gn, gk, ok := c.Check(p, srcA)
	if !ok {
		t.Fatal("fresh knock rejected")
	}
	if gn != n || !bytes.Equal(gk, key1) {
		t.Fatal("wrong nonce or key returned")
	}
}

func TestKnockOldKeyStillValid(t *testing.T) {
	now := t0
	c := newTestChecker(&now, key1, key2)
	p, _ := mustMake(t, key2, now)
	_, gk, ok := c.Check(p, srcA)
	if !ok || !bytes.Equal(gk, key2) {
		t.Fatal("knock under previous key rejected")
	}
	// A key no longer in Keys() fails.
	p3, _ := mustMake(t, key3, now)
	if _, _, ok := c.Check(p3, srcA); ok {
		t.Fatal("knock under unknown key accepted")
	}
}

func TestKnockReplay(t *testing.T) {
	now := t0
	c := newTestChecker(&now, key1)
	p, _ := mustMake(t, key1, now)
	if _, _, ok := c.Check(p, srcA); !ok {
		t.Fatal("first knock rejected")
	}
	if _, _, ok := c.Check(p, srcA); ok {
		t.Fatal("replay from same source accepted")
	}
	// Replay is global: another source address cannot reuse the nonce.
	if _, _, ok := c.Check(p, srcB); ok {
		t.Fatal("replay from another source accepted")
	}
}

// TestKnockReplayAtTTLEdge: a knock stamped at the far edge of the window
// stays in the window for the full NonceTTL after acceptance; its replay
// must still fail at that last second.
func TestKnockReplayAtTTLEdge(t *testing.T) {
	now := t0
	c := newTestChecker(&now, key1)
	p, _ := mustMake(t, key1, t0.Add(Window))
	if _, _, ok := c.Check(p, srcA); !ok {
		t.Fatal("edge knock rejected")
	}
	now = t0.Add(NonceTTL)
	if _, _, ok := c.Check(p, srcB); ok {
		t.Fatal("replay accepted at t+NonceTTL while still in window")
	}
}

func TestKnockSkew(t *testing.T) {
	for _, tc := range []struct {
		off time.Duration
		ok  bool
	}{
		{89 * time.Second, true}, {-89 * time.Second, true},
		{Window, true}, {-Window, true},
		{91 * time.Second, false}, {-91 * time.Second, false},
		{24 * time.Hour, false}, {-24 * time.Hour, false},
	} {
		now := t0
		c := newTestChecker(&now, key1)
		p, _ := mustMake(t, key1, t0.Add(tc.off))
		if _, _, ok := c.Check(p, srcA); ok != tc.ok {
			t.Errorf("offset %v: ok = %v, want %v", tc.off, ok, tc.ok)
		}
	}
}

// TestKnockHostileTimestamp: timestamps at the int64/uint64 extremes must
// be rejected without overflow.
func TestKnockHostileTimestamp(t *testing.T) {
	now := t0
	for _, ts := range []uint64{0, 1 << 63, 1<<63 - 1, ^uint64(0), uint64(t0.Unix()) + 91} {
		c := newTestChecker(&now, key1)
		if _, _, ok := c.Check(rawPacket(key1, Version, [7]byte{}, ts, [32]byte{1}), srcA); ok {
			t.Errorf("ts %d accepted", ts)
		}
	}
}

func TestKnockBadTag(t *testing.T) {
	now := t0
	p, _ := mustMake(t, key1, now)
	if _, _, ok := newTestChecker(&now, key1, key2).Check(p, srcA); !ok {
		t.Fatal("unflipped packet rejected")
	}
	for bit := 0; bit < Size*8; bit++ {
		q := p
		q[bit/8] ^= 1 << (bit % 8)
		// A fresh checker each time, so the replay cache cannot be what
		// rejects the packet.
		if _, _, ok := newTestChecker(&now, key1, key2).Check(q, srcA); ok {
			t.Fatalf("bit %d flipped: accepted", bit)
		}
	}
}

func TestKnockWrongVersion(t *testing.T) {
	now := t0
	ts := uint64(t0.Unix())
	for _, v := range []byte{0, 2, 0xff} {
		c := newTestChecker(&now, key1)
		if _, _, ok := c.Check(rawPacket(key1, v, [7]byte{}, ts, [32]byte{9}), srcA); ok {
			t.Errorf("version %d accepted", v)
		}
	}
	// Nonzero reserved bytes are refused too, even with a valid tag.
	c := newTestChecker(&now, key1)
	if _, _, ok := c.Check(rawPacket(key1, Version, [7]byte{6: 1}, ts, [32]byte{9}), srcA); ok {
		t.Error("nonzero reserved accepted")
	}
	// Control: the same helper with the right header passes.
	if _, _, ok := c.Check(rawPacket(key1, Version, [7]byte{}, ts, [32]byte{9}), srcA); !ok {
		t.Error("control packet rejected")
	}
}

func TestMakeRejectsShortKey(t *testing.T) {
	if _, _, err := Make(make([]byte, MinKeySize-1), t0); err == nil {
		t.Fatal("short key accepted")
	}
	if _, _, err := Make(key1, time.Unix(-1, 0)); err == nil {
		t.Fatal("negative time accepted")
	}
}

// TestCheckSkipsShortKeys: an empty or short key in Keys() must never make
// knocks forgeable.
func TestCheckSkipsShortKeys(t *testing.T) {
	now := t0
	c := newTestChecker(&now, nil, []byte{}, make([]byte, MinKeySize-1))
	p := rawPacket(nil, Version, [7]byte{}, uint64(t0.Unix()), [32]byte{3})
	if _, _, ok := c.Check(p, srcA); ok {
		t.Fatal("knock under empty key accepted")
	}
}

func TestNonceCacheBounded(t *testing.T) {
	now := t0
	c := newTestChecker(&now, key1)
	accepted := 0
	for i := 0; i < 10_000; i++ {
		p, _ := mustMake(t, key1, now)
		if _, _, ok := c.Check(p, srcA); ok {
			accepted++
		}
		if n := c.entries(); n > MaxNoncesPerSource {
			t.Fatalf("cache holds %d entries", n)
		}
	}
	if accepted != MaxNoncesPerSource {
		t.Fatalf("accepted %d, want %d (rest refused at the cap)", accepted, MaxNoncesPerSource)
	}
	// Another source is unaffected by srcA's cap.
	p, _ := mustMake(t, key1, now)
	if _, _, ok := c.Check(p, srcB); !ok {
		t.Fatal("other source refused")
	}
	// Still within the TTL: srcA is still capped.
	now = t0.Add(NonceTTL)
	p, _ = mustMake(t, key1, now)
	if _, _, ok := c.Check(p, srcA); ok {
		t.Fatal("accepted before TTL elapsed")
	}
	// After the TTL every entry has expired.
	now = t0.Add(NonceTTL + time.Second)
	p, _ = mustMake(t, key1, now)
	if _, _, ok := c.Check(p, srcA); !ok {
		t.Fatal("source still capped after NonceTTL")
	}
	if n := c.entries(); n != 1 {
		t.Fatalf("after expiry cache holds %d entries, want 1", n)
	}
}

// TestNonceCacheIPv6Prefix: one IPv6 host owns a whole /64, so the
// per-source cap applies to the /64.
func TestNonceCacheIPv6Prefix(t *testing.T) {
	now := t0
	c := newTestChecker(&now, key1)
	base := srcV6.As16()
	for i := 0; i < MaxNoncesPerSource; i++ {
		a := base
		binary.BigEndian.PutUint64(a[8:], uint64(i)+1)
		p, _ := mustMake(t, key1, now)
		if _, _, ok := c.Check(p, netip.AddrFrom16(a)); !ok {
			t.Fatalf("knock %d refused", i)
		}
	}
	p, _ := mustMake(t, key1, now)
	if _, _, ok := c.Check(p, netip.MustParseAddr("2001:db8::ffff:1")); ok {
		t.Fatal("same /64 not capped")
	}
	p, _ = mustMake(t, key1, now)
	if _, _, ok := c.Check(p, netip.MustParseAddr("2001:db8:0:1::1")); !ok {
		t.Fatal("other /64 refused")
	}
}

func TestNonceCacheGlobalCap(t *testing.T) {
	now := t0
	c := newTestChecker(&now, key1)
	c.maxTotal = 100
	for i := 0; i < 100; i++ {
		a := netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
		p, _ := mustMake(t, key1, now)
		if _, _, ok := c.Check(p, a); !ok {
			t.Fatalf("knock %d refused", i)
		}
	}
	p, _ := mustMake(t, key1, now)
	if _, _, ok := c.Check(p, srcB); ok {
		t.Fatal("accepted past the global cap")
	}
	if n := c.entries(); n != 100 {
		t.Fatalf("cache holds %d", n)
	}
	now = t0.Add(NonceTTL + time.Second)
	p, _ = mustMake(t, key1, now)
	if _, _, ok := c.Check(p, srcB); !ok {
		t.Fatal("refused after expiry")
	}
	if MaxNonces < MaxNoncesPerSource {
		t.Fatal("global cap below per-source cap")
	}
}

func TestCheckConstantWork(t *testing.T) {
	now := t0
	keys := [][]byte{key1, key2, key3}
	c := newTestChecker(&now, keys...)
	var n atomic.Int64
	c.hmacHook = func() { n.Add(1) }
	p, _ := mustMake(t, bytes.Repeat([]byte{0x44}, 32), now)
	// Exactly len(keys) HMACs both for an unknown-key rejection and for a
	// knock accepted under the first key: no early exit.
	n.Store(0)
	if _, _, ok := c.Check(p, srcA); ok {
		t.Fatal("unknown key accepted")
	}
	if got := n.Load(); got != int64(len(keys)) {
		t.Fatalf("unknown-key rejection did %d HMACs, want %d", got, len(keys))
	}
	first, _ := mustMake(t, key1, now)
	n.Store(0)
	if _, _, ok := c.Check(first, srcB); !ok {
		t.Fatal("first-key knock rejected")
	}
	if got := n.Load(); got != int64(len(keys)) {
		t.Fatalf("first-key accept did %d HMACs, want %d", got, len(keys))
	}
	for _, q := range [][Size]byte{
		p,  // unknown key
		{}, // all zero
		rawPacket(key1, 9, [7]byte{}, uint64(t0.Unix()), [32]byte{}), // bad version
	} {
		n.Store(0)
		if _, _, ok := c.Check(q, srcA); ok {
			t.Fatal("accepted")
		}
		if got := n.Load(); got > int64(len(keys)) {
			t.Fatalf("rejection did %d HMACs, max %d", got, len(keys))
		}
	}
	// Replay rejection also stays within the bound.
	good, _ := mustMake(t, key1, now)
	c.Check(good, srcA)
	n.Store(0)
	if _, _, ok := c.Check(good, srcA); ok {
		t.Fatal("replay accepted")
	}
	if got := n.Load(); got > int64(len(keys)) {
		t.Fatalf("replay rejection did %d HMACs", got)
	}
}

func TestCheckConcurrent(t *testing.T) {
	now := t0
	c := newTestChecker(&now, key1, key2)
	p, _ := mustMake(t, key1, now)
	var wins atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, _, ok := c.Check(p, netip.AddrFrom4([4]byte{10, 1, 0, byte(i)})); ok {
				wins.Add(1)
			}
			q, _, err := Make(key2, now)
			if err == nil {
				c.Check(q, srcA)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d goroutines accepted the same knock", wins.Load())
	}
}

func TestBind(t *testing.T) {
	ekm := bytes.Repeat([]byte{7}, 32)
	want := func(key []byte, dir byte) [32]byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte("coffer knock bind"))
		m.Write([]byte{dir})
		m.Write(ekm)
		var w [32]byte
		copy(w[:], m.Sum(nil))
		return w
	}
	c2s, s2c := Bind(key1, ekm, ClientToServer), Bind(key1, ekm, ServerToClient)
	if c2s != want(key1, 1) || s2c != want(key1, 2) {
		t.Fatal("Bind mismatch")
	}
	// An echo is useless: each value verifies only for its own direction.
	if c2s == s2c {
		t.Fatal("directions give the same value")
	}
	if Bind(key2, ekm, ClientToServer) == c2s {
		t.Fatal("Bind ignores key")
	}
	if Bind(key1, bytes.Repeat([]byte{8}, 32), ClientToServer) == c2s {
		t.Fatal("Bind ignores ekm")
	}
}

// TestCheckerNotFromNewChecker: a Checker literal or nil pointer must
// refuse every knock without panicking.
func TestCheckerNotFromNewChecker(t *testing.T) {
	p, _ := mustMake(t, key1, t0)
	for name, c := range map[string]*Checker{
		"nil":     nil,
		"zero":    {},
		"literal": {Keys: func() [][]byte { return [][]byte{key1} }, Now: func() time.Time { return t0 }},
	} {
		if _, _, ok := c.Check(p, srcA); ok {
			t.Errorf("%s Checker accepted a knock", name)
		}
	}
	// NewChecker with nil hooks refuses too.
	c := NewChecker(nil)
	if _, _, ok := c.Check(p, srcA); ok {
		t.Error("nil Keys accepted")
	}
	c = NewChecker(func() [][]byte { return [][]byte{key1} })
	c.Now = nil
	if _, _, ok := c.Check(p, srcA); ok {
		t.Error("nil Now accepted")
	}
}

// TestCheckRereadsClockUnderLock: the window is checked again with a clock
// read taken inside the cache lock, so a knock that leaves the window while
// Check runs is refused.
func TestCheckRereadsClockUnderLock(t *testing.T) {
	p, _ := mustMake(t, key1, t0)
	c := NewChecker(func() [][]byte { return [][]byte{key1} })
	var calls atomic.Int64
	c.Now = func() time.Time {
		if calls.Add(1) == 1 {
			return t0
		}
		return t0.Add(Window + time.Second)
	}
	if _, _, ok := c.Check(p, srcA); ok {
		t.Fatal("knock accepted although it left the window under the lock")
	}
	if c.entries() != 0 {
		t.Fatal("refused knock was cached")
	}
}
