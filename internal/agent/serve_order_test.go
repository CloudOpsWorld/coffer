package agent

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"coffer/internal/hw/soft"
	"coffer/internal/ipc"
)

// listenRecorder wraps ipc.Listen and records the endpoint names opened.
type listenRecorder struct {
	mu     sync.Mutex
	opened []string
}

func (r *listenRecorder) listen(name string) (net.Listener, error) {
	r.mu.Lock()
	r.opened = append(r.opened, name)
	r.mu.Unlock()
	return ipc.Listen(name)
}

func (r *listenRecorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	o := r.opened
	r.opened = nil
	return o
}

// An auto-started agent whose SSH endpoint is taken restarts without SSH.
// The control endpoint must not exist during the failed first attempt, or a
// client could connect to it and then see "pipe is being closed".
func TestServeSSHInUseNeverOpensControl(t *testing.T) {
	dir := t.TempDir()
	sshName, ctrlName := endpoint(t), endpoint(t)
	held, err := ipc.Listen(sshName)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	rec := &listenRecorder{}
	defer func(f func(string) (net.Listener, error)) { listen = f }(listen)
	listen = rec.listen
	newServer := func(ssh string) *Server {
		return &Server{Socket: ctrlName, SSHSocket: ssh, Backend: soft.NewFakeHardware(),
			Presence: soft.NewPresence(true), Counter: soft.NewCounter(dir)}
	}

	if err := newServer(sshName).Serve(context.Background()); !errors.Is(err, ErrSSHEndpointInUse) {
		t.Fatalf("Serve with the SSH endpoint taken: %v", err)
	}
	if got := rec.take(); slices.Contains(got, ctrlName) {
		t.Fatalf("control endpoint opened before the SSH decision: %v", got)
	}

	// With SSH available: SSH first, then the control endpoint.
	sshFree := endpoint(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	newSrv := newServer(sshFree)
	go func() { done <- newSrv.Serve(ctx) }()
	var c *Client
	for i := 0; i < 200; i++ {
		if c, err = Dial(ctrlName); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err == nil {
		c.Close()
	}
	cancel()
	serr := <-done
	waitStopped(t, newSrv)
	if serr != nil {
		t.Fatalf("Serve: %v", serr)
	}
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	if got := rec.take(); !slices.Equal(got, []string{sshFree, ctrlName}) {
		t.Fatalf("listen order = %v, want SSH then control", got)
	}
}
