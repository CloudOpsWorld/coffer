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

// B-02 / P2: passwd and rotate-recovery need the current passphrase,
// checked by the agent after the presence confirmation; a wrong one
// changes nothing, releases nothing and is audited "wrong-passphrase".
// The rotate-recovery prompt says a new key is shown to the requester.
func TestKeyOpsRequireCurrentPassphrase(t *testing.T) {
	p := &recPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	wrong := []byte("not the passphrase")
	newPass := []byte("another long passphrase")
	// The old wire forms are refused before any prompt.
	if resp, _ := c.Call(Request{Op: "passwd", Secret: newPass}); resp.OK {
		t.Fatal("passwd without the current passphrase accepted")
	}
	if resp, _ := c.Call(Request{Op: "rotate-recovery"}); resp.OK || resp.Err != ErrBadRequest.Error() {
		t.Fatalf("rotate-recovery without a passphrase: %+v", resp)
	}
	n0 := len(p.all())
	if err := c.Passwd(wrong, newPass); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("passwd with a wrong current passphrase: %v", err)
	}
	if k, err := c.RotateRecovery(wrong); !errors.Is(err, ErrWrongPassphrase) || k != nil {
		t.Fatalf("rotate-recovery with a wrong passphrase: %q %v", k, err)
	}
	evs := e.events(t)
	n := 0
	for _, ev := range evs {
		if ev.Kind == audit.KindDenied && ev.Decision == "wrong-passphrase" && (ev.Method == "passwd" || ev.Method == "rotate-recovery") {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d wrong-passphrase entries, want 2", n)
	}
	ps := p.all()[n0:]
	if len(ps) != 2 || !strings.Contains(ps[1].Reason, "NEW recovery key") {
		t.Fatalf("prompts %+v", ps)
	}
	// Right passphrase: both work.
	k, err := c.RotateRecovery(pass)
	if err != nil || len(k) == 0 {
		t.Fatalf("rotate-recovery: %v", err)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindRotateRecovery)
	if !strings.Contains(ev.Method, "new recovery key released") {
		t.Fatalf("rotate-recovery entry method %q", ev.Method)
	}
	if err := c.Passwd(pass, newPass); err != nil {
		t.Fatalf("passwd: %v", err)
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Unlock(newPass); err != nil {
		t.Fatalf("unlock with the new passphrase: %v", err)
	}
}
