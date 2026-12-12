package agent

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/policy"
	"coffer/internal/sshagent"
)

// recPresence approves and records every prompt.
type recPresence struct {
	mu      sync.Mutex
	prompts []hw.Prompt
}

func (p *recPresence) Confirm(ctx context.Context, pr hw.Prompt) error {
	p.mu.Lock()
	p.prompts = append(p.prompts, pr)
	p.mu.Unlock()
	return nil
}

func (p *recPresence) all() []hw.Prompt {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]hw.Prompt(nil), p.prompts...)
}

// localBind is a valid, non-forwarded session binding (graceable).
var localBind = sshagent.Binding{Bound: true, HostKey: "SHA256:host"}

func selfExe(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

// B-01: a grace grant made by an SSH signature never covers a `get` (an
// export of the whole private key) by the same executable, and the export
// prompt says so.
func TestSignGrantNeverCoversExport(t *testing.T) {
	p := &recPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	m, err := c.Put(PutArgs{Name: "deploy", Type: "ssh-key", Policy: "grace", GraceMinutes: 1440}, []byte("PRIVATE KEY"))
	if err != nil {
		t.Fatal(err)
	}
	// The control client is this test binary: give it a live sign grant.
	r := policy.Requester{PID: os.Getpid(), Exe: selfExe(t)}
	signed := 0
	for i := 0; i < 2; i++ {
		err := e.srv.UseSSHKey(context.Background(), m.ID, "SHA256:x", r, localBind, func([]byte) (string, error) { signed++; return "", nil })
		if err != nil {
			t.Fatal(err)
		}
	}
	base := len(p.all())
	if signed != 2 {
		t.Fatalf("signed %d", signed)
	}
	for i := 0; i < 2; i++ {
		sec, err := c.Get("deploy")
		if err != nil || string(sec) != "PRIVATE KEY" {
			t.Fatalf("get: %q %v", sec, err)
		}
	}
	ps := p.all()[base:]
	if len(ps) != 2 {
		t.Fatalf("exports prompted %d times, want 2 (never graced)", len(ps))
	}
	if !strings.HasPrefix(ps[0].Reason, "EXPORT private key") {
		t.Fatalf("export prompt reason %q", ps[0].Reason)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindReveal)
	if ev.Method != "presence" {
		t.Fatalf("reveal method %q", ev.Method)
	}
}

// B-07: an edit that lands after the authorisation (here: during the
// grace hit) but before the secret is read aborts the use with a conflict;
// the new secret is never released under the old grant.
func TestUseRechecksItemAfterAuthorize(t *testing.T) {
	p := &recPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	e.srv.afterAuthorize = func() {
		once.Do(func() {
			c2 := e.client(t)
			if _, err := c2.Put(PutArgs{ID: mustShow(t, c2, "github").ID}, []byte("NEW SECRET")); err != nil {
				t.Errorf("put: %v", err)
			}
		})
	}
	_, sec, err := e.srv.Use(context.Background(), "github", policy.Requester{PID: 1, Exe: "/bin/x"}, audit.KindReveal)
	if !errors.Is(err, ErrConflict) || sec != nil {
		t.Fatalf("use across an edit: %q %v, want ErrConflict", sec, err)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindDenied)
	if ev.Decision != "revoked" {
		t.Fatalf("denied decision %q", ev.Decision)
	}
}

func mustShow(t *testing.T, c *Client, name string) ItemMeta {
	t.Helper()
	m, err := c.Show(name)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
