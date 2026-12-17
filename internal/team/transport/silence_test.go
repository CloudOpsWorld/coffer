package transport

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"testing"
	"time"

	"coffer/internal/team/knock"
)

// TestSilence: for every refusal before TLS, the server writes zero bytes
// and closes within KnockDeadline + 1 s. (A bad bind after a valid knock
// is TestBindFromOtherSession: TLS handshake bytes are unavoidable there,
// ruling R2.)
func TestSilence(t *testing.T) {
	e := newEnv(t, nil)
	now := time.Now()
	good, _, err := knock.Make(e.knockKey, now)
	if err != nil {
		t.Fatal(err)
	}
	// Record a knock and use it in a completed handshake, so the server
	// has accepted (and remembered) it before the replay.
	e.session(t)
	replayPkt := e.lastKnock
	skewed, _, _ := knock.Make(e.knockKey, now.Add(120*time.Second))
	retired, _, _ := knock.Make(bytes.Repeat([]byte{0x77}, 32), now)
	random := make([]byte, knock.Size)
	rand.Read(random)

	cases := map[string][]byte{
		"nothing":         nil,
		"95 bytes":        good[:knock.Size-1],
		"96 random bytes": random,
		"replayed knock":  replayPkt[:],
		"+120 s skew":     skewed[:],
		"retired key":     retired[:],
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, err := net.Dial("tcp", e.addr())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			start := time.Now()
			if len(data) > 0 {
				if _, err := c.Write(data); err != nil {
					t.Fatal(err)
				}
			}
			c.SetReadDeadline(start.Add(KnockDeadline + time.Second))
			buf := make([]byte, 4096)
			n, err := c.Read(buf)
			if n != 0 {
				t.Fatalf("server wrote %d bytes: %x", n, buf[:n])
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatalf("server did not close within KnockDeadline+1s")
			}
			if err == nil {
				t.Fatal("read returned no error and no bytes")
			}
		})
	}
	t.Cleanup(func() { e.expectNoAccept(t, 0) })
}

// TestOnRefuseStaysSilent (§10.2): with an OnRefuse callback set, a
// garbage knock still reads 0 bytes and is closed within its deadline;
// the callback is told.
func TestOnRefuseStaysSilent(t *testing.T) {
	lim := defaultLimits()
	lim.perSource, lim.rate, lim.burst = lim.maxPending, 1e6, 1e6
	e, calls := refuseEnv(t, lim, nil)
	random := make([]byte, knock.Size)
	rand.Read(random)
	c, err := net.Dial("tcp", e.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	if _, err := c.Write(random); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(start.Add(KnockDeadline + time.Second))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if n != 0 {
		t.Fatalf("server wrote %d bytes: %x", n, buf[:n])
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || err == nil {
		t.Fatalf("server did not close within KnockDeadline+1s: %v", err)
	}
	select {
	case r := <-calls:
		if r.stage != RefuseKnock {
			t.Fatalf("OnRefuse %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OnRefuse not called")
	}
}
