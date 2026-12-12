package agent

import (
	"testing"
	"time"

	"coffer/internal/hw/soft"
	"coffer/internal/ipc"
)

// TestShutdownStopsEvenIfClientGone: the agent stops after a shutdown
// request even when the client disconnects without reading the answer.
func TestShutdownStopsEvenIfClientGone(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), time.Hour)
	c, err := ipc.Dial(e.sock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte(`{"op":"shutdown"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	// Stay connected until the agent has demonstrably taken the request
	// (the first byte of its answer arrives), then leave without reading
	// the rest. Closing at once would race the listener: on Windows a
	// client that is gone before its connection is accepted is dropped
	// on purpose (ipc: it can no longer be identified safely), which made
	// this test flaky (final-review I4).
	got := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := c.Read(b[:])
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatalf("no answer to shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer to shutdown")
	}
	c.Close() // never read the rest of the reply
	deadline := time.Now().Add(5 * time.Second)
	for {
		d, err := Dial(e.sock)
		if err != nil {
			return // endpoint gone: Serve ended
		}
		d.Close()
		if time.Now().After(deadline) {
			t.Fatal("agent still serving after shutdown from a client that went away")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
