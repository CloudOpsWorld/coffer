package agent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/vault"
)

// promptLog is a presence that records every prompt and answers allow
// (or deny while deny is set).
type promptLog struct {
	mu      sync.Mutex
	prompts []hw.Prompt
	deny    bool
}

func (p *promptLog) Confirm(_ context.Context, pr hw.Prompt) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prompts = append(p.prompts, pr)
	if p.deny {
		return hw.ErrDenied
	}
	return nil
}

func (p *promptLog) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.prompts)
}

func (p *promptLog) last() hw.Prompt {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.prompts) == 0 {
		return hw.Prompt{}
	}
	return p.prompts[len(p.prompts)-1]
}

func (p *promptLog) setDeny(d bool) { p.mu.Lock(); p.deny = d; p.mu.Unlock() }

// lockedLogin puts "gitlab": a login whose password is locked (lockVal
// under lockPW), with a plain url for git.
func (le *lockEnv) lockedLogin(t *testing.T) ItemMeta {
	t.Helper()
	m, err := le.c.Put(PutArgs{Name: "gitlab", Type: "login", Fields: []FieldSpec{
		fs("username", vault.KindText, vault.LevelPlain), fs("url", vault.KindURL, vault.LevelPlain),
		fs("password", vault.KindPassword, vault.LevelLocked)}},
		map[string][]byte{"username": []byte("alice"), "url": []byte("https://gitlab.example"), "password": lockVal}, nil, lockPW)
	if err != nil {
		t.Fatalf("put locked login: %v", err)
	}
	return m
}

func TestSetAppUnlock(t *testing.T) {
	shortUIWait(t, 200*time.Millisecond)
	p := &promptLog{}
	le := newLockEnv(t, p)
	m := le.lockedLogin(t)
	start, err := le.c.UIEvents(0)
	if err != nil {
		t.Fatal(err)
	}
	n := p.count()
	if err := le.c.SetAppUnlock(m.ID, true); err != nil {
		t.Fatalf("SetAppUnlock: %v", err)
	}
	if p.count() != n+1 || !strings.Contains(p.last().Reason, "one-use unlock") {
		t.Fatalf("prompts %d -> %d, last %+v", n, p.count(), p.last())
	}
	got, err := le.c.Show(m.ID)
	if err != nil || !got.AppUnlock || got.Version != m.Version+1 {
		t.Fatalf("show: %+v %v", got, err)
	}
	ev, ok := lastOfKind(le.events(t), audit.KindPut)
	if !ok || ev.Action != audit.ActionAppUnlockOn || ev.ItemID != m.ID {
		t.Fatalf("audit %+v", ev)
	}
	evs := poll(t, le.client(t), start.Seq, 1)
	if evs[0].Kind != "items-changed" || len(evs[0].Items) != 1 || evs[0].Items[0] != m.ID {
		t.Fatalf("event %+v", evs[0])
	}
	if err := le.c.SetAppUnlock(m.ID, false); err != nil {
		t.Fatal(err)
	}
	if ev, _ := lastOfKind(le.events(t), audit.KindPut); ev.Action != audit.ActionAppUnlockOff {
		t.Fatalf("off audit %+v", ev)
	}
	if got, _ := le.c.Show(m.ID); got.AppUnlock {
		t.Fatal("still on")
	}
}

func TestSetAppUnlockRefused(t *testing.T) {
	p := &promptLog{}
	le := newLockEnv(t, p)
	n := p.count()
	// github: its password is secret, not locked.
	if err := le.c.SetAppUnlock("github", true); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("unlocked item: %v", err)
	}
	if p.count() != n {
		t.Fatal("a refused toggle prompted")
	}
	if ev, ok := lastOfKind(le.events(t), audit.KindDenied); !ok || ev.Item != "github" {
		t.Fatalf("no refusal entry: %+v", ev)
	}
	m := le.lockedLogin(t)
	p.setDeny(true)
	if err := le.c.SetAppUnlock(m.ID, true); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied presence: %v", err)
	}
	p.setDeny(false)
	if got, _ := le.c.Show(m.ID); got.AppUnlock {
		t.Fatal("a denied toggle changed the item")
	}
}

func TestPutKeepsAppUnlock(t *testing.T) {
	le := newLockEnv(t, &promptLog{})
	m := le.lockedLogin(t)
	if err := le.c.SetAppUnlock(m.ID, true); err != nil {
		t.Fatal(err)
	}
	got, err := le.c.Put(PutArgs{ID: m.ID, Name: "gitlab2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("rename: %v", err)
	}
	if !got.AppUnlock {
		t.Fatal("a rename cleared app-unlock")
	}
}
