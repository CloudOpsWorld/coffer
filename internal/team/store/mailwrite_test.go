package store

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	fsx "coffer/internal/store"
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
// An ack past an item being written stops at it (S3); an item dropped
// while being written has its file removed once written.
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
		seq, _, err := s.DeliverTagged(m, node, proto.MailAlert, 2, []byte("alert"), 1, true)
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
		if _, _, err := s.DeliverTagged(m, node, proto.MailAlert, 3, []byte("other"), 1, true); !errors.Is(err, ErrFull) {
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
	<-entered
	// S3: an ack past an item being written stops at it.
	if err := s.Ack(m, r.seq+2); err != nil { // the whole mailbox
		t.Fatal(err)
	}
	close(release)
	r = <-first
	if r.err != nil {
		t.Fatal(r.err)
	}
	if ms, err := s.Mailbox(m, 0, 10, 1<<20); err != nil || len(ms) != 1 || string(ms[0].Body) != "late" {
		t.Fatalf("an item acked past while written: %v %v", ms, err)
	}
	if err := s.Ack(m, r.seq+1); err != nil || s.MailCount(m) != 0 {
		t.Fatalf("ack once written: %v, count %d", err, s.MailCount(m))
	}

	// DropFrom while written: the file is removed once written.
	entered, release = holdMailWrites(t)
	go func() {
		seq, err := s.DeliverFrom(m, node, proto.MailAlert, []byte("dropped"), 0, true)
		first <- res{seq, err}
	}()
	tmp := <-entered
	if n, err := s.DropFrom(m, node, proto.MailAlert); err != nil || n != 1 {
		t.Fatalf("dropped %d: %v", n, err)
	}
	close(release)
	r = <-first
	if r.err != nil {
		t.Fatal(r.err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(tmp), num(r.seq))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a dropped item's file kept: %v", err)
	}
	if s.MailCount(m) != 0 {
		t.Fatalf("count %d", s.MailCount(m))
	}
}

// failMailWrites makes every mail item's file write fail at point
// (pointTemp: before its rename; pointRename: after it).
func failMailWrites(t *testing.T, point string) {
	testHook = func(p string, _ *os.File, tmp string) error {
		if p == point && filepath.Base(filepath.Dir(filepath.Dir(tmp))) == "mail" {
			return errors.New("injected")
		}
		return nil
	}
	t.Cleanup(func() { testHook = nil })
}

// TestMailEvictRestoredOnFailure (S1): a delivery at the cap that evicts
// an older alert and then fails to write puts the evicted one back, file
// and all, so nothing is lost for an item not delivered; on success the
// evicted count is reported (the caller counts it dropped) and its file
// removed.
func TestMailEvictRestoredOnFailure(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	m, node := [32]byte{7}, [32]byte{9}
	old, _, err := s.DeliverTagged(m, node, proto.MailAlert, 2, []byte("old"), 1, true)
	if err != nil {
		t.Fatal(err)
	}
	failMailWrites(t, pointTemp)
	if _, n, err := s.DeliverTagged(m, node, proto.MailAlert, 3, []byte("new"), 1, true); err == nil || n != 0 {
		t.Fatalf("a failed write: %d evicted, %v", n, err)
	}
	testHook = nil
	check := func(s *Store) {
		t.Helper()
		ms, err := s.Mailbox(m, 0, 10, 1<<20)
		if err != nil || len(ms) != 1 || ms[0].Seq != old || string(ms[0].Body) != "old" || s.HeldFrom(m, node) != 1 {
			t.Fatalf("after a failed write: %v %v", ms, err)
		}
	}
	check(s)
	s.Close()
	s = open(t, dir, key32(t))
	defer s.Close()
	check(s)
	seq, n, err := s.DeliverTagged(m, node, proto.MailAlert, 3, []byte("new"), 1, true)
	if err != nil || n != 1 {
		t.Fatalf("%d evicted: %v", n, err)
	}
	if ms, err := s.Mailbox(m, 0, 10, 1<<20); err != nil || len(ms) != 1 || ms[0].Seq != seq {
		t.Fatalf("after the eviction: %v %v", ms, err)
	}
	if _, err := os.Stat(s.mailPath(m, old)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the evicted file kept: %v", err)
	}
}

// TestMailEvictAckedNotRestored (S1): an evicted item acked past while
// the failed write ran is not put back.
func TestMailEvictAckedNotRestored(t *testing.T) {
	s := open(t, t.TempDir(), key32(t))
	defer s.Close()
	m, node := [32]byte{7}, [32]byte{9}
	if _, _, err := s.DeliverTagged(m, node, proto.MailAlert, 2, []byte("old"), 1, true); err != nil {
		t.Fatal(err)
	}
	var acked atomic.Bool
	testHook = func(p string, _ *os.File, tmp string) error {
		if p == pointTemp && filepath.Base(filepath.Dir(filepath.Dir(tmp))) == "mail" && acked.CompareAndSwap(false, true) {
			if err := s.Ack(m, 1); err != nil {
				t.Error(err)
			}
			return errors.New("injected")
		}
		return nil
	}
	t.Cleanup(func() { testHook = nil })
	if _, _, err := s.DeliverTagged(m, node, proto.MailAlert, 3, []byte("new"), 1, true); err == nil {
		t.Fatal("no error")
	}
	if n := s.MailCount(m); n != 0 {
		t.Fatalf("%d held", n)
	}
	if _, err := os.Stat(s.mailPath(m, 0)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the acked evicted file kept: %v", err)
	}
}

// TestMailRenamedThenFailed (S2): a mail write whose rename happened but
// whose directory sync then failed is reported failed and leaves no file,
// so it does not come back at the next Open.
func TestMailRenamedThenFailed(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	m := [32]byte{7}
	failMailWrites(t, pointRename)
	if _, err := s.Deliver(m, 1, []byte("x"), 0, false); err == nil {
		t.Fatal("no error")
	}
	testHook = nil
	if n := s.MailCount(m); n != 0 {
		t.Fatalf("%d held", n)
	}
	s.Close()
	s = open(t, dir, key32(t))
	defer s.Close()
	if n := s.MailCount(m); n != 0 {
		t.Fatalf("%d held after Open", n)
	}
}

// TestMailEvictDroppedNotRestored (review m4): an item evicted by a
// delivery whose write then fails is not put back when DropFrom dropped
// its sender's items of its kind meanwhile (an admin demoted while the
// write ran: the alert must not come back to it).
func TestMailEvictDroppedNotRestored(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	m, node, other := [32]byte{7}, [32]byte{9}, [32]byte{8}
	old, _, err := s.DeliverTagged(m, node, proto.MailAlert, 2, []byte("old"), 2, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Deliver(m, 1, []byte("keep"), 0, false); err != nil {
		t.Fatal(err)
	}
	var dropped atomic.Bool
	testHook = func(p string, _ *os.File, tmp string) error {
		if p == pointTemp && filepath.Base(filepath.Dir(filepath.Dir(tmp))) == "mail" && dropped.CompareAndSwap(false, true) {
			if _, err := s.DropFrom(m, other, proto.MailAlert); err != nil { // another sender: no effect
				t.Error(err)
			}
			if _, err := s.DropFrom(m, node, proto.MailAlert); err != nil {
				t.Error(err)
			}
			return errors.New("injected")
		}
		return nil
	}
	t.Cleanup(func() { testHook = nil })
	if _, _, err := s.DeliverTagged(m, node, proto.MailAlert, 3, []byte("new"), 2, true); err == nil {
		t.Fatal("no error")
	}
	testHook = nil
	if n := s.HeldFrom(m, node); n != 0 {
		t.Fatalf("%d alerts held after a drop", n)
	}
	if _, err := os.Stat(s.mailPath(m, old)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the dropped alert's file kept: %v", err)
	}
	s.Close()
	s = open(t, dir, key32(t))
	defer s.Close()
	if n, k := s.HeldFrom(m, node), s.MailCount(m); n != 0 || k != 1 {
		t.Fatalf("after Open: %d alerts, %d items", n, k)
	}
}

// TestMailRenamedThenFailedSynced (review m5): the file of a write that
// failed after its rename is removed and its directory synced.
func TestMailRenamedThenFailedSynced(t *testing.T) {
	s := open(t, t.TempDir(), key32(t))
	defer s.Close()
	m := [32]byte{7}
	var synced []string
	mailDirSync = func(dir string) error { synced = append(synced, dir); return nil }
	t.Cleanup(func() { mailDirSync = fsx.SyncDir })
	failMailWrites(t, pointRename)
	if _, err := s.Deliver(m, 1, []byte("x"), 0, false); err == nil {
		t.Fatal("no error")
	}
	if want := filepath.Dir(s.mailPath(m, 0)); len(synced) != 1 || synced[0] != want {
		t.Fatalf("synced %q, want %q", synced, want)
	}
}
