package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
)

// M-new-1: an item revoked (edited/deleted) while its use prompt is open is
// a conflict, audited as "revoked", never the "no terminal" guidance.
func TestRevokeDuringPromptMessage(t *testing.T) {
	p := &presenceHook{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	m, err := c.Show("github")
	if err != nil {
		t.Fatal(err)
	}
	p.hook = func() { e.srv.gate.Revoke(m.ID) } // an edit lands during the prompt
	_, err = c.Get("github")
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("get with the item revoked during the prompt: %v, want ErrConflict", err)
	}
	if errors.Is(err, ErrPresenceUnavailable) || strings.Contains(err.Error(), "terminal") {
		t.Fatalf("revocation reported as presence unavailable: %v", err)
	}
	ev, ok := lastOfKind(e.events(t), audit.KindDenied)
	if !ok || ev.Decision != "revoked" || ev.ItemID != m.ID {
		t.Fatalf("revocation not audited as revoked: %+v", ev)
	}
}

// blockingBackend blocks Secret while armed, until release is closed.
type blockingBackend struct {
	hw.Backend
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingBackend) Secret(h []byte, p hw.Prompt) ([]byte, error) {
	if b.armed.Load() {
		b.once.Do(func() { close(b.entered) })
		<-b.release
	}
	return b.Backend.Secret(h, p)
}

// passwd's backend call (an OS prompt on hardware backends) and KDF run
// without the server lock: status still answers meanwhile.
func TestPasswdDoesNotHoldServerLock(t *testing.T) {
	bb := &blockingBackend{entered: make(chan struct{}), release: make(chan struct{})}
	e := newEnv(t, soft.NewPresence(true), 0, func(s *Server) {
		bb.Backend = s.Backend
		s.Backend = bb
	})
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	var released sync.Once
	release := func() { released.Do(func() { close(bb.release) }) }
	t.Cleanup(release)
	bb.armed.Store(true)
	newPass := []byte("another long passphrase")
	done := make(chan error, 1)
	c2 := e.client(t)
	go func() { done <- c2.Passwd(pass, newPass) }()
	select {
	case <-bb.entered:
	case err := <-done:
		t.Fatalf("passwd finished without calling the backend: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("passwd never reached the backend")
	}

	stDone := make(chan error, 1)
	c3 := e.client(t)
	go func() {
		st, err := c3.Status()
		if err == nil && !st.Unlocked {
			err = errors.New("status says locked")
		}
		stDone <- err
	}()
	select {
	case err := <-stDone:
		if err != nil {
			t.Fatalf("status during passwd: %v", err)
		}
	case <-time.After(5 * time.Second):
		release()
		t.Fatal("status blocked while passwd waited for the backend")
	}

	bb.armed.Store(false)
	release()
	if err := <-done; err != nil {
		t.Fatalf("Passwd: %v", err)
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Unlock(pass); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("old passphrase after passwd: %v", err)
	}
	if _, err := c.Unlock(newPass); err != nil {
		t.Fatalf("new passphrase: %v", err)
	}
	if _, ok := lastOfKind(e.events(t), audit.KindPasswd); !ok {
		t.Fatal("no passwd event")
	}
}

// A lock while passwd waits for the backend aborts it: nothing is changed
// and the refusal is audited as "locked".
func TestPasswdAbortsWhenLockedMeanwhile(t *testing.T) {
	bb := &blockingBackend{entered: make(chan struct{}), release: make(chan struct{})}
	e := newEnv(t, soft.NewPresence(true), 0, func(s *Server) {
		bb.Backend = s.Backend
		s.Backend = bb
	})
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	var released sync.Once
	release := func() { released.Do(func() { close(bb.release) }) }
	t.Cleanup(release)
	bb.armed.Store(true)
	done := make(chan error, 1)
	c2 := e.client(t)
	go func() { done <- c2.Passwd(pass, []byte("another long passphrase")) }()
	select {
	case <-bb.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("passwd never reached the backend")
	}
	lockDone := make(chan error, 1)
	go func() { lockDone <- c.Lock() }()
	select {
	case err := <-lockDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		release()
		t.Fatal("lock blocked while passwd waited for the backend")
	}
	bb.armed.Store(false)
	release()
	if err := <-done; !errors.Is(err, ErrLocked) {
		t.Fatalf("passwd after a concurrent lock: %v, want ErrLocked", err)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatalf("old passphrase must still work: %v", err)
	}
	ev, ok := lastOfKind(e.events(t), audit.KindDenied)
	if !ok || ev.Decision != "locked" || ev.Method != "passwd" {
		t.Fatalf("aborted passwd not audited: %+v", ev)
	}
}

// denyingBackend fails Secret with hw.ErrDenied while armed (a declined
// OS prompt on a hardware backend).
type denyingBackend struct {
	hw.Backend
	armed atomic.Bool
}

func (b *denyingBackend) Secret(h []byte, p hw.Prompt) ([]byte, error) {
	if b.armed.Load() {
		return nil, hw.ErrDenied
	}
	return b.Backend.Secret(h, p)
}

// A passwd whose backend prompt is declined is a denial, audited as such,
// and changes nothing.
func TestPasswdBackendDeniedAudited(t *testing.T) {
	db := &denyingBackend{}
	e := newEnv(t, soft.NewPresence(true), 0, func(s *Server) {
		db.Backend = s.Backend
		s.Backend = db
	})
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	db.armed.Store(true)
	if err := c.Passwd(pass, []byte("another long passphrase")); !errors.Is(err, ErrDenied) {
		t.Fatalf("passwd with the backend prompt declined: %v, want ErrDenied", err)
	}
	db.armed.Store(false)
	ev, ok := lastOfKind(e.events(t), audit.KindDenied)
	if !ok || ev.Decision != "denied" || ev.Method != "passwd" {
		t.Fatalf("declined passwd not audited: %+v", ev)
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatalf("old passphrase must still work: %v", err)
	}
}

// eofPresence answers like the soft prompt on end of input (Ctrl-D).
type eofPresence struct{}

func (eofPresence) Confirm(context.Context, hw.Prompt) error {
	return fmt.Errorf("%w: no answer (end of input)", hw.ErrDenied)
}

// M-new-1 (EOF half): no answer at the prompt is a denial, audited as
// denied, never the "no terminal" guidance.
func TestPromptEOFIsDenied(t *testing.T) {
	e := newEnv(t, eofPresence{}, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	_, err := c.Get("github")
	if !errors.Is(err, ErrDenied) || errors.Is(err, ErrPresenceUnavailable) || strings.Contains(err.Error(), "terminal") {
		t.Fatalf("get with EOF at the prompt: %v, want ErrDenied", err)
	}
	if err := c.Passwd(pass, []byte("another long passphrase")); !errors.Is(err, ErrDenied) {
		t.Fatalf("passwd with EOF at the prompt: %v, want ErrDenied", err)
	}
	evs := e.events(t)
	n := 0
	for _, ev := range evs {
		if ev.Kind == audit.KindDenied {
			if ev.Decision != "denied" {
				t.Fatalf("EOF audited as %q", ev.Decision)
			}
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d denied events, want 2", n)
	}
}
