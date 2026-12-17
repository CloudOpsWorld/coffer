package store

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/team/proto"
)

// holdMailWrites makes the next mail item's file write wait, once written
// and not yet synced, until release is closed; entered gets its temp path.
// Other writes (a mailbox's next file) pass.
func holdMailWrites(t *testing.T) (entered chan string, release chan struct{}) {
	entered, release = make(chan string, 1), make(chan struct{})
	var held atomic.Bool
	testHook = func(p string, _ *os.File, tmp string) error {
		if p == pointTemp && filepath.Base(filepath.Dir(filepath.Dir(tmp))) == "mail" && held.CompareAndSwap(false, true) {
			entered <- tmp
			<-release
		}
		return nil
	}
	t.Cleanup(func() { testHook = nil })
	return entered, release
}

// within runs f and fails if it does not return within 10 s (a call
// blocked on the store mutex), releasing the held write first.
func within(t *testing.T, what string, release chan struct{}, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatalf("%s blocked while a mail file was being written", what)
	}
}

// TestMailWriteOutsideLock (T8-12, R1): a mail file is written and synced
// outside the store mutex. While one is held mid-write, other store calls
// (a version read, a chain append, the mailbox's own reads) complete; the
// item counts toward the cap (a second delivery at limit 1 is refused)
// but is not served, and MailNext stops at it. Once written it is served.
// An item acked while being written has its file removed once written.
func TestMailWriteOutsideLock(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	defer s.Close()
	if err := s.PutVersion(version(1, []byte("w1")), 0); err != nil {
		t.Fatal(err)
	}
	m, node := [32]byte{7}, [32]byte{9}
	entered, release := holdMailWrites(t)
	type res struct {
		seq uint64
		err error
	}
	first := make(chan res, 1)
	go func() {
		seq, err := s.DeliverTagged(m, node, proto.MailAlert, 2, []byte("alert"), 1, true)
		first <- res{seq, err}
	}()
	<-entered
	within(t, "the store", release, func() {
		if _, err := s.GetVersion(testItem, 1); err != nil {
			t.Error(err)
		}
		if _, err := s.AppendChain(chainRec(1)); err != nil {
			t.Error(err)
		}
		if ms, err := s.Mailbox(m, 0, 10, 1<<20); err != nil || len(ms) != 0 {
			t.Errorf("served while written: %v %v", ms, err)
		}
		if n, next := s.MailCount(m), s.MailNext(m); n != 1 || next != 0 {
			t.Errorf("count %d, next %d", n, next)
		}
		if _, err := s.DeliverTagged(m, node, proto.MailAlert, 3, []byte("other"), 1, true); !errors.Is(err, ErrFull) {
			t.Errorf("a second alert at the cap: %v", err)
		}
	})
	close(release)
	r := <-first
	if r.err != nil {
		t.Fatal(r.err)
	}
	if ms, err := s.Mailbox(m, 0, 10, 1<<20); err != nil || len(ms) != 1 || string(ms[0].Body) != "alert" || s.MailNext(m) != r.seq+1 {
		t.Fatalf("after the write: %v %v", ms, err)
	}

	entered, release = holdMailWrites(t)
	go func() {
		seq, err := s.Deliver(m, 1, []byte("late"), 0, false)
		first <- res{seq, err}
	}()
	tmp := <-entered
	if err := s.Ack(m, r.seq+2); err != nil {
		t.Fatal(err)
	}
	close(release)
	r = <-first
	if r.err != nil {
		t.Fatal(r.err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(tmp), num(r.seq))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an acked item's file kept: %v", err)
	}
	if s.MailCount(m) != 0 {
		t.Fatalf("count %d", s.MailCount(m))
	}
}
