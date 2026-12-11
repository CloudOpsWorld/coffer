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
	c.Close() // never read the reply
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
