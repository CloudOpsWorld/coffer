package policy

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"coffer/internal/hw"
	"coffer/internal/vault"
)

type fakePresence struct {
	mu    sync.Mutex
	calls []hw.Prompt
	err   error
}

func (f *fakePresence) Confirm(ctx context.Context, p hw.Prompt) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, p)
	return f.err
}

func (f *fakePresence) n() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func sshItem(mins int) vault.Item {
	return vault.Item{ID: "i1", Name: "key", Type: vault.TypeSSHKey, Policy: vault.Policy{Mode: vault.PolicyGrace, GraceMinutes: mins}}
}

func setup(err error) (*Gate, *fakePresence, *clock) {
	fp := &fakePresence{err: err}
	c := &clock{t: time.Unix(1000, 0)}
	return New(fp, c.now), fp, c
}

var reqA = Requester{PID: 1, Exe: "/bin/ssh", Chain: []string{"zsh", "tmux"}}

func TestConfirmEveryUsePromptsEachTime(t *testing.T) {
	g, fp, _ := setup(nil)
	it := vault.Item{ID: "p", Name: "pw", Type: vault.TypePassword, Policy: vault.Policy{Mode: vault.PolicyConfirm}}
	for i := 0; i < 2; i++ {
		m, err := g.Authorize(context.Background(), it, reqA)
		if err != nil || m != "presence" {
			t.Fatalf("got %q %v", m, err)
		}
	}
	if fp.n() != 2 {
		t.Fatalf("prompts=%d", fp.n())
	}
	if fp.calls[0].Item != "pw" || fp.calls[0].Requester != "/bin/ssh (zsh → tmux)" {
		t.Fatalf("prompt %+v", fp.calls[0])
	}
}

func TestGraceSkipsWithinWindow(t *testing.T) {
	g, fp, c := setup(nil)
	it := sshItem(5)
	if m, _ := g.Authorize(context.Background(), it, reqA); m != "presence" {
		t.Fatal(m)
	}
	c.t = c.t.Add(4 * time.Minute)
	m, err := g.Authorize(context.Background(), it, reqA)
	if err != nil || m != "grace" || fp.n() != 1 {
		t.Fatalf("%q %v %d", m, err, fp.n())
	}
}

func TestGraceExpires(t *testing.T) {
	g, fp, c := setup(nil)
	it := sshItem(5)
	g.Authorize(context.Background(), it, reqA)
	c.t = c.t.Add(5 * time.Minute)
	m, _ := g.Authorize(context.Background(), it, reqA)
	if m != "presence" || fp.n() != 2 {
		t.Fatalf("%q %d", m, fp.n())
	}
}

func TestGraceIsPerExecutable(t *testing.T) {
	g, fp, _ := setup(nil)
	it := sshItem(5)
	g.Authorize(context.Background(), it, reqA)
	m, _ := g.Authorize(context.Background(), it, Requester{PID: 2, Exe: "/bin/other"})
	if m != "presence" || fp.n() != 2 {
		t.Fatalf("%q %d", m, fp.n())
	}
}

func TestGraceIgnoredForToken(t *testing.T) {
	g, fp, _ := setup(nil)
	it := vault.Item{ID: "t", Name: "tok", Type: vault.TypeToken, Policy: vault.Policy{Mode: vault.PolicyGrace, GraceMinutes: 5}}
	g.Authorize(context.Background(), it, reqA)
	g.Authorize(context.Background(), it, reqA)
	if fp.n() != 2 {
		t.Fatalf("prompts=%d", fp.n())
	}
}

func TestZeroGraceIsConfirm(t *testing.T) {
	g, fp, _ := setup(nil)
	it := sshItem(0)
	g.Authorize(context.Background(), it, reqA)
	g.Authorize(context.Background(), it, reqA)
	if fp.n() != 2 {
		t.Fatal(fp.n())
	}
}

func TestDeniedPropagates(t *testing.T) {
	g, fp, _ := setup(hw.ErrDenied)
	it := sshItem(5)
	if _, err := g.Authorize(context.Background(), it, reqA); !errors.Is(err, hw.ErrDenied) {
		t.Fatal(err)
	}
	fp.mu.Lock()
	fp.err = nil
	fp.mu.Unlock()
	if m, _ := g.Authorize(context.Background(), it, reqA); m != "presence" {
		t.Fatalf("denied must not record grant, got %q", m)
	}
}

func TestResetClearsGrace(t *testing.T) {
	g, fp, _ := setup(nil)
	it := sshItem(5)
	g.Authorize(context.Background(), it, reqA)
	g.Reset()
	g.Authorize(context.Background(), it, reqA)
	if fp.n() != 2 {
		t.Fatal(fp.n())
	}
}

func TestCancelledContext(t *testing.T) {
	g, _, _ := setup(nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.Authorize(ctx, sshItem(5), reqA); !errors.Is(err, hw.ErrUnavailable) {
		t.Fatal(err)
	}
}
