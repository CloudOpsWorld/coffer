package policy

import (
	"context"
	"errors"
	"strings"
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
	must(t, g, context.Background(), it, reqA)
	c.t = c.t.Add(5 * time.Minute)
	m, _ := g.Authorize(context.Background(), it, reqA)
	if m != "presence" || fp.n() != 2 {
		t.Fatalf("%q %d", m, fp.n())
	}
}

func TestGraceIsPerExecutable(t *testing.T) {
	g, fp, _ := setup(nil)
	it := sshItem(5)
	must(t, g, context.Background(), it, reqA)
	m, _ := g.Authorize(context.Background(), it, Requester{PID: 2, Exe: "/bin/other"})
	if m != "presence" || fp.n() != 2 {
		t.Fatalf("%q %d", m, fp.n())
	}
}

func TestGraceIgnoredForToken(t *testing.T) {
	g, fp, _ := setup(nil)
	it := vault.Item{ID: "t", Name: "tok", Type: vault.TypeToken, Policy: vault.Policy{Mode: vault.PolicyGrace, GraceMinutes: 5}}
	must(t, g, context.Background(), it, reqA)
	must(t, g, context.Background(), it, reqA)
	if fp.n() != 2 {
		t.Fatalf("prompts=%d", fp.n())
	}
}

func TestZeroGraceIsConfirm(t *testing.T) {
	g, fp, _ := setup(nil)
	it := sshItem(0)
	must(t, g, context.Background(), it, reqA)
	must(t, g, context.Background(), it, reqA)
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
	must(t, g, context.Background(), it, reqA)
	g.Reset()
	must(t, g, context.Background(), it, reqA)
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

func must(t *testing.T, g *Gate, ctx context.Context, it vault.Item, r Requester) {
	t.Helper()
	if _, err := g.Authorize(ctx, it, r); err != nil {
		t.Fatal(err)
	}
}

type blockPresence struct {
	started, release chan struct{}
}

func (b *blockPresence) Confirm(ctx context.Context, p hw.Prompt) error {
	b.started <- struct{}{}
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestResetDuringPromptDiscardsGrant(t *testing.T) {
	bp := &blockPresence{make(chan struct{}, 1), make(chan struct{})}
	g := New(bp, (&clock{t: time.Unix(1000, 0)}).now)
	it := sshItem(5)
	done := make(chan error, 1)
	go func() { _, err := g.Authorize(context.Background(), it, reqA); done <- err }()
	<-bp.started
	g.Reset()
	close(bp.release)
	if err := <-done; !errors.Is(err, ErrLocked) {
		t.Fatalf("got %v", err)
	}
	go func() { <-bp.started }()
	m, err := g.Authorize(context.Background(), it, reqA)
	if err != nil || m != "presence" {
		t.Fatalf("grant survived reset: %q %v", m, err)
	}
}

func TestCancelDuringConfirm(t *testing.T) {
	bp := &blockPresence{make(chan struct{}, 1), make(chan struct{})}
	g := New(bp, (&clock{t: time.Unix(1000, 0)}).now)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := g.Authorize(ctx, sshItem(5), reqA); done <- err }()
	<-bp.started
	cancel()
	if err := <-done; !errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
	if len(g.grants) != 0 {
		t.Fatal("grant recorded")
	}
}

func TestRevoke(t *testing.T) {
	g, fp, _ := setup(nil)
	it := sshItem(5)
	must(t, g, context.Background(), it, reqA)
	g.Revoke(it.ID)
	must(t, g, context.Background(), it, reqA)
	if fp.n() != 2 {
		t.Fatal(fp.n())
	}
}

func TestPromptSanitised(t *testing.T) {
	g, fp, _ := setup(nil)
	must(t, g, context.Background(), sshItem(0), Requester{Exe: "a" + string(rune(10)) + "b" + string(rune(27)), Chain: []string{strings.Repeat("x", 300)}})
	got := fp.calls[0].Requester
	if strings.ContainsAny(got, string(rune(10))+string(rune(27))) || strings.Contains(got, strings.Repeat("x", 257)) || !strings.HasPrefix(got, "a?b?") {
		t.Fatalf("%q", got)
	}
}

func TestCleanStripsControlAndFormat(t *testing.T) {
	got := Clean("a\x1b[31mb\u202ec\u200bd")
	if got != "a?[31mb?c?d" {
		t.Fatalf("Clean = %q", got)
	}
	if n := len([]rune(Clean(strings.Repeat("x", 300)))); n != 256 {
		t.Fatalf("Clean length %d", n)
	}
}

func TestRevokeDuringPromptDiscardsGrant(t *testing.T) {
	bp := &blockPresence{make(chan struct{}, 1), make(chan struct{})}
	g := New(bp, (&clock{t: time.Unix(1000, 0)}).now)
	it := sshItem(5)
	done := make(chan error, 1)
	go func() { _, err := g.Authorize(context.Background(), it, reqA); done <- err }()
	<-bp.started
	g.Revoke(it.ID)
	close(bp.release)
	if err := <-done; !errors.Is(err, ErrRevoked) {
		t.Fatalf("got %v", err)
	}
	if len(g.grants) != 0 {
		t.Fatal("grant recorded")
	}
}

func TestCleanBidiAndZeroWidth(t *testing.T) {
	in := "a" + string(rune(0x202E)) + "b" + string(rune(0x200B)) + "c" + string(rune(0x2066)) + "d" + string(rune(0xA0)) + "e f"
	if got := Clean(in); got != "a?b?c?d?e f" {
		t.Fatalf("%q", got)
	}
}

// The item name shown in a presence prompt is sanitised (no bidi overrides
// or zero-width characters to spoof what is being approved).
func TestPromptItemCleaned(t *testing.T) {
	g, fp, _ := setup(nil)
	name := "pw" + string(rune(0x202E)) + "txt.exe" + string(rune(0x200B))
	it := vault.Item{ID: "p", Name: name, Type: vault.TypePassword, Policy: vault.Policy{Mode: vault.PolicyConfirm}}
	if _, err := g.Authorize(context.Background(), it, reqA); err != nil {
		t.Fatal(err)
	}
	if got := fp.calls[0].Item; got != Clean(name) || strings.ContainsRune(got, 0x202E) || strings.ContainsRune(got, 0x200B) {
		t.Fatalf("prompt item %q, want Clean(name) %q", got, Clean(name))
	}
}

func TestAuthorizePromptCapped(t *testing.T) {
	var got hw.Prompt
	p := presenceFunc(func(_ context.Context, pr hw.Prompt) error { got = pr; return nil })
	g := New(p, time.Now)
	chain := []string{strings.Repeat("a", 200), strings.Repeat("b", 200)}
	if _, err := g.Authorize(context.Background(), vault.Item{ID: "i", Name: "n", Type: vault.TypePassword},
		Requester{Exe: strings.Repeat("e", 200), Chain: chain}); err != nil {
		t.Fatal(err)
	}
	if n := len([]rune(got.Requester)); n > 256 {
		t.Fatalf("requester shown with %d runes", n)
	}
}

type presenceFunc func(context.Context, hw.Prompt) error

func (f presenceFunc) Confirm(ctx context.Context, p hw.Prompt) error { return f(ctx, p) }
