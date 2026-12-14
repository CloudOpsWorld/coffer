package store

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"coffer/internal/team/teamlog"
)

var (
	testTeam = [16]byte{1, 2, 3}
	testItem = [16]byte{9, 9, 9}
)

func key32(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func open(t *testing.T, dir string, k []byte) *Store {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if k != nil {
		if err := s.SetStorageKey(k); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// entry is an arbitrary log entry (the store does not check rules).
func entry(i int) teamlog.Entry {
	return teamlog.Entry{Kind: teamlog.KindScopeCreate, Body: bytes.Repeat([]byte{byte(i)}, 100+i)}
}

func version(v uint64, w []byte) Version {
	return Version{TeamID: testTeam, ItemID: testItem, V: v, Signed: []byte{byte(v), 1, 2, 3}, W: w}
}

var errCrash = errors.New("simulated crash")

// TestAtomicWrites kills each write after the temp write (with the temp
// file truncated, as a torn write leaves it), after the fsync and after
// the rename. A re-opened store shows either the old content or the whole
// new entry, never a half one, and ignores the leftover temp files.
func TestAtomicWrites(t *testing.T) {
	for _, point := range []string{pointTemp, pointSync, pointRename} {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			k := key32(t)
			s := open(t, dir, k)
			if _, err := s.AppendLog(entry(0)); err != nil {
				t.Fatal(err)
			}
			if err := s.PutVersion(version(1, []byte("w-one")), 0); err != nil {
				t.Fatal(err)
			}
			testHook = func(p string, f *os.File, tmp string) error {
				if p != point {
					return nil
				}
				if p == pointTemp {
					// A torn write: only part of the data reached the file.
					if err := f.Truncate(7); err != nil {
						t.Error(err)
					}
				}
				return errCrash
			}
			_, errLog := s.AppendLog(entry(1))
			errVer := s.PutVersion(version(2, []byte("w-two")), 1)
			testHook = nil
			if !errors.Is(errLog, errCrash) || !errors.Is(errVer, errCrash) {
				t.Fatalf("hook not reached: %v / %v", errLog, errVer)
			}
			s.Close()

			s = open(t, dir, k)
			defer s.Close()
			wantLog, wantV := uint64(1), uint64(1)
			if point == pointRename {
				wantLog, wantV = 2, 2
			}
			if n := s.LogLen(); n != wantLog {
				t.Fatalf("log length %d, want %d", n, wantLog)
			}
			es, err := s.LogRange(0, wantLog)
			if err != nil {
				t.Fatal(err)
			}
			for i, e := range es {
				if !bytes.Equal(e.Marshal(), entry(i).Marshal()) {
					t.Fatalf("entry %d differs", i)
				}
			}
			cur, err := s.CurrentVersion(testItem)
			if err != nil {
				t.Fatal(err)
			}
			if cur.V != wantV {
				t.Fatalf("current version %d, want %d", cur.V, wantV)
			}
			// No temp file survives a re-open.
			filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
				if err == nil && isTemp(d.Name()) {
					t.Errorf("temp file left: %s", p)
				}
				return nil
			})
			// The store keeps working after the crash.
			if _, err := s.AppendLog(entry(int(wantLog))); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestVersionConflict: two concurrent PutVersion(expectPrev = v): exactly
// one succeeds, the other gets ErrConflict.
func TestVersionConflict(t *testing.T) {
	s := open(t, t.TempDir(), key32(t))
	defer s.Close()
	if err := s.PutVersion(version(1, []byte("w1")), 0); err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 20; round++ {
		v := uint64(round + 1)
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = s.PutVersion(version(v+1, []byte{byte(i)}), v)
			}()
		}
		wg.Wait()
		ok, conflict := 0, 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrConflict):
				conflict++
			default:
				t.Fatal(err)
			}
		}
		if ok != 1 || conflict != 1 {
			t.Fatalf("round %d: %d ok, %d conflicts", round, ok, conflict)
		}
	}
}

// TestCreateOnlyOnce (N11): creating (expectPrev 0) an item that exists is
// a conflict, and so is a version that does not follow expectPrev.
func TestCreateOnlyOnce(t *testing.T) {
	s := open(t, t.TempDir(), key32(t))
	defer s.Close()
	if err := s.PutVersion(version(1, []byte("w1")), 0); err != nil {
		t.Fatal(err)
	}
	if err := s.PutVersion(version(1, []byte("w1")), 0); !errors.Is(err, ErrConflict) {
		t.Fatalf("second create: %v", err)
	}
	if err := s.PutVersion(version(3, []byte("w3")), 1); !errors.Is(err, ErrConflict) {
		t.Fatalf("skipped version: %v", err)
	}
	if _, err := s.CurrentVersion([16]byte{7}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown item: %v", err)
	}
}

// TestWEncryptedAtRest: no file under the store holds W, and W reads back
// only with the right storage key.
func TestWEncryptedAtRest(t *testing.T) {
	dir := t.TempDir()
	k := key32(t)
	s := open(t, dir, k)
	w := []byte("W-SECRET-0123456789abcdef-W-SECRET")
	if err := s.PutVersion(version(1, w), 0); err != nil {
		t.Fatal(err)
	}
	if err := s.PutKnockKeys([]KnockKey{{Key: bytes.Repeat([]byte("K"), 32), Created: 5}}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(p)
		if bytes.Contains(b, w) || bytes.Contains(b, bytes.Repeat([]byte("K"), 32)) {
			t.Errorf("%s holds a secret in clear", p)
		}
		return nil
	})
	s = open(t, dir, k)
	got, err := s.CurrentVersion(testItem)
	if err != nil || !bytes.Equal(got.W, w) {
		t.Fatalf("read back: %v %q", err, got.W)
	}
	s.Close()
	s = open(t, dir, key32(t))
	defer s.Close()
	if _, err := s.CurrentVersion(testItem); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("wrong storage key: %v", err)
	}
	if _, err := s.KnockKeys(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("wrong storage key (knock): %v", err)
	}
}

// TestWBoundToItemAndVersion: a W file moved to another version's place
// does not decrypt.
func TestWBoundToItemAndVersion(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	defer s.Close()
	if err := s.PutVersion(version(1, []byte("w1")), 0); err != nil {
		t.Fatal(err)
	}
	if err := s.PutVersion(version(2, []byte("w2")), 1); err != nil {
		t.Fatal(err)
	}
	p1, p2 := s.versionPath(testItem, 1), s.versionPath(testItem, 2)
	b1, err := os.ReadFile(p1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p2, b1, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetVersion(testItem, 2); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("swapped version file: %v", err)
	}
}

func TestGrantsAndReleases(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	id := [16]byte{4}
	g := Grant{ID: id, ItemID: testItem, Grantee: [32]byte{5}, Approval: []byte("signed approval")}
	if err := s.PutApproval(g); err != nil {
		t.Fatal(err)
	}
	if err := s.PutApproval(g); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate grant: %v", err)
	}
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < 3; i++ {
		if err := s.RecordRelease(id, [32]byte{5}, 1, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.MarkEditUsed(id); err != nil {
		t.Fatal(err)
	}
	if changed, err := s.Revoke(id); err != nil || !changed {
		t.Fatal(changed, err)
	}
	if changed, err := s.Revoke(id); err != nil || changed {
		t.Fatalf("second revoke: changed %v, %v", changed, err)
	}
	if err := s.RecordRelease(id, [32]byte{5}, 1, now); !errors.Is(err, ErrRevoked) {
		t.Fatalf("release after revoke: %v", err)
	}
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	got, err := s.Grant(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Uses != 3 || !got.Revoked || !got.EditUsed || !bytes.Equal(got.Approval, g.Approval) || got.Grantee != g.Grantee {
		t.Fatalf("grant after reopen: %+v", got)
	}
	rs, err := s.Releases(id)
	if err != nil || len(rs) != 3 || rs[0].Time != now.Unix() || rs[2].Member != [32]byte{5} {
		t.Fatalf("releases: %v %+v", err, rs)
	}
	if _, err := s.Grant([16]byte{8}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown grant: %v", err)
	}
}

func TestMailboxAndHeads(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	m := [32]byte{1}
	for i := 0; i < 5; i++ {
		if _, err := s.Deliver(m, 2, []byte{byte(i)}, 4, false); err != nil && i < 4 {
			t.Fatal(err)
		} else if i == 4 && !errors.Is(err, ErrFull) {
			t.Fatalf("mailbox cap: %v", err)
		}
	}
	h := teamlog.CoSigned{Head: teamlog.TreeHead{TeamID: testTeam, Size: 3, Time: 9}}
	if err := s.PutHead(h); err != nil {
		t.Fatal(err)
	}
	h2 := h
	h2.Head.Size = 2
	if err := s.PutHandoverHead(h2); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	got, err := s.Mailbox(m, 1, 3, 1<<20)
	if err != nil || len(got) != 3 || got[0].Seq != 1 || got[0].Body[0] != 1 {
		t.Fatalf("mailbox: %v %+v", err, got)
	}
	hd, err := s.Head()
	if err != nil || hd.Head.Size != 3 {
		t.Fatalf("head: %v %+v", err, hd)
	}
	hs, err := s.HandoverHeads()
	if err != nil || len(hs) != 1 || hs[0].Head.Size != 2 {
		t.Fatalf("handovers: %v %+v", err, hs)
	}
}

// TestMailboxEvictAndAck (R27): the cap counts items held, not items ever
// delivered; a critical item delivered to a full mailbox evicts the oldest
// non-critical one (or exceeds the cap if there is none); MailAck deletes
// the member's items below a cursor, and sequence numbers never go back,
// across restarts.
func TestMailboxEvictAndAck(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	m := [32]byte{2}
	for i := 0; i < 3; i++ {
		if _, err := s.Deliver(m, 1, []byte{byte(i)}, 3, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Deliver(m, 1, []byte("x"), 3, false); !errors.Is(err, ErrFull) {
		t.Fatalf("full: %v", err)
	}
	// A critical item evicts seq 0 (the oldest non-critical).
	if seq, err := s.Deliver(m, 9, []byte("key"), 3, true); err != nil || seq != 3 {
		t.Fatalf("critical: %d %v", seq, err)
	}
	all, _ := s.Mailbox(m, 0, 100, 1<<20)
	if len(all) != 3 || all[0].Seq != 1 || all[2].Kind != 9 {
		t.Fatalf("after eviction: %+v", all)
	}
	// Two more critical items: the non-critical ones go first.
	s.Deliver(m, 9, []byte("k2"), 3, true)
	s.Deliver(m, 9, []byte("k3"), 3, true)
	all, _ = s.Mailbox(m, 0, 100, 1<<20)
	if len(all) != 3 || all[0].Seq != 3 {
		t.Fatalf("critical only: %+v", all)
	}
	// All critical: a critical item still gets in (over the cap).
	if _, err := s.Deliver(m, 9, []byte("k4"), 3, true); err != nil {
		t.Fatal(err)
	}
	if n := s.MailCount(m); n != 4 {
		t.Fatalf("count %d", n)
	}
	// Ack frees room; sequence numbers keep growing, even after a restart
	// with an empty mailbox.
	if err := s.Ack(m, s.MailNext(m)); err != nil {
		t.Fatal(err)
	}
	if n := s.MailCount(m); n != 0 {
		t.Fatalf("count after ack %d", n)
	}
	next := s.MailNext(m)
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	if s.MailNext(m) != next || s.MailCount(m) != 0 {
		t.Fatalf("after restart: next %d (want %d), count %d", s.MailNext(m), next, s.MailCount(m))
	}
	if seq, err := s.Deliver(m, 1, []byte("y"), 3, false); err != nil || seq != next {
		t.Fatalf("after ack: %d %v", seq, err)
	}
	if err := s.Ack(m, next+5); err == nil {
		t.Fatal("ack past the end accepted")
	}
}

func TestInvites(t *testing.T) {
	s := open(t, t.TempDir(), key32(t))
	defer s.Close()
	now := time.Unix(1_800_000_000, 0)
	h := [32]byte{3}
	knock := bytes.Repeat([]byte{7}, 32)
	if err := s.PutInvite(h, now.Add(time.Hour).Unix(), []byte("approval"), knock); err != nil {
		t.Fatal(err)
	}
	if a, err := s.InviteApproval(h); err != nil || string(a) != "approval" {
		t.Fatalf("approval %q %v", a, err)
	}
	if ks, err := s.InviteKnockKeys(now, time.Hour); err != nil || len(ks) != 1 || !bytes.Equal(ks[0], knock) {
		t.Fatalf("invite knock keys %v %v", ks, err)
	}
	if !s.HasInvites(now) || s.HasInvites(now.Add(2*time.Hour)) {
		t.Fatal("HasInvites")
	}
	if err := s.UseInvite([32]byte{4}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown token: %v", err)
	}
	if err := s.UseInvite(h, now.Add(2*time.Hour)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired token: %v", err)
	}
	if err := s.InviteValid(h, now); err != nil {
		t.Fatal(err)
	}
	if err := s.InviteValid(h, now.Add(2*time.Hour)); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	if err := s.UseInvite(h, now); err != nil {
		t.Fatal(err)
	}
	if err := s.InviteValid(h, now); !errors.Is(err, ErrNotFound) {
		t.Fatal("used invite still valid")
	}
	if err := s.UseInvite(h, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("used twice: %v", err)
	}
	if s.HasInvites(now) {
		t.Fatal("used invite still counted")
	}
	// A used invite's knock key stays live for afterUse, then the invite
	// is pruned (the sealed key with it), across a reopen.
	if ks, _ := s.InviteKnockKeys(now.Add(30*time.Minute), time.Hour); len(ks) != 1 {
		t.Fatal("used invite's knock key not live")
	}
	if ks, _ := s.InviteKnockKeys(now.Add(2*time.Hour), time.Hour); len(ks) != 0 {
		t.Fatal("used invite's knock key live after afterUse")
	}
	if err := s.PruneInvites(now.Add(30*time.Minute), time.Hour); err != nil || s.LiveInviteKnocks(now.Add(30*time.Minute), time.Hour) != 1 {
		t.Fatalf("pruned a live invite: %v", err)
	}
	if err := s.PruneInvites(now.Add(2*time.Hour), time.Hour); err != nil || s.LiveInviteKnocks(now, time.Hour) != 0 {
		t.Fatalf("prune: %v", err)
	}
	if err := s.UseInvite(h, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pruned token: %v", err)
	}
}

// TestInviteReload: an invite (approval, sealed knock key, used state)
// survives a reopen.
func TestInviteReload(t *testing.T) {
	dir, key := t.TempDir(), key32(t)
	s := open(t, dir, key)
	now := time.Unix(1_800_000_000, 0)
	knock := bytes.Repeat([]byte{9}, 32)
	if err := s.PutInvite([32]byte{5}, now.Add(time.Hour).Unix(), []byte("ap"), knock); err != nil {
		t.Fatal(err)
	}
	if err := s.UseInvite([32]byte{5}, now); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, key)
	defer s.Close()
	if err := s.InviteValid([32]byte{5}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("used invite after reload: %v", err)
	}
	if ks, err := s.InviteKnockKeys(now, time.Hour); err != nil || len(ks) != 1 || !bytes.Equal(ks[0], knock) {
		t.Fatalf("knock key after reload %v %v", ks, err)
	}
}

func TestSecondOpenRefused(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	defer s.Close()
	if _, err := Open(dir); err == nil {
		t.Fatal("a second Open of the same directory succeeded")
	}
}

func TestLogGapIsCorrupt(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	for i := 0; i < 3; i++ {
		if _, err := s.AppendLog(entry(i)); err != nil {
			t.Fatal(err)
		}
	}
	p := s.logPath(1)
	s.Close()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("gap in the log: %v", err)
	}
}

// TestKnockKeysHostileCount: a knock-key file claiming 2^32-1 keys is
// refused at once (it must still be sealed under the storage key, so only
// someone holding that key could write one; refused anyway).
func TestKnockKeysHostileCount(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	defer s.Close()
	sealed, err := s.seal([]byte{0xff, 0xff, 0xff, 0xff}, knockAAD)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(filepath.Join(dir, "knock"), sealed); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KnockKeys(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("hostile count: %v", err)
	}
	if a := testing.AllocsPerRun(5, func() { s.KnockKeys() }); a > 64 {
		t.Fatalf("%.0f allocations", a)
	}
}

// TestRotateDueAndKnockLogSize: the rotation due time and each knock key's
// log size survive a reopen; SetRotateDue keeps the earliest time.
func TestRotateDueAndKnockLogSize(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := open(t, dir, k)
	if _, ok := s.RotateDue(); ok {
		t.Fatal("rotate due set on a new store")
	}
	t1, t2 := time.Unix(2000, 0), time.Unix(1000, 0)
	if err := s.SetRotateDue(t1); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRotateDue(t2); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRotateDue(t1); err != nil { // later: kept t2
		t.Fatal(err)
	}
	if err := s.PutKnockKeys([]KnockKey{{Key: bytes.Repeat([]byte("K"), 32), Created: 5, LogSize: 7}}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, k)
	if due, ok := s.RotateDue(); !ok || !due.Equal(t2) {
		t.Fatalf("rotate due after reopen = %v %v, want %v", due, ok, t2)
	}
	ks, err := s.KnockKeys()
	if err != nil || len(ks) != 1 || ks[0].LogSize != 7 || ks[0].Created != 5 {
		t.Fatalf("knock keys after reopen = %+v %v", ks, err)
	}
	if err := s.ClearRotateDue(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, k)
	defer s.Close()
	if _, ok := s.RotateDue(); ok {
		t.Fatal("rotate due survives a clear")
	}
}

// TestOutbox: queued notices survive a reopen; one per (member, kind,
// tag), a new one replacing the old; dropped ones are gone; a member's
// queue is capped.
func TestOutbox(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	m1, m2 := [32]byte{1}, [32]byte{2}
	tag := [16]byte{7}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.QueueOut(m1, 3, [16]byte{}, []byte("old knock")))
	must(s.QueueOut(m1, 3, [16]byte{}, []byte("new knock")))
	must(s.QueueOut(m1, 5, tag, []byte("revoked")))
	must(s.QueueOut(m2, 5, tag, []byte("revoked 2")))
	s.Close()
	s = open(t, dir, nil)
	out, err := s.Outbox()
	must(err)
	got := map[string]bool{}
	for _, o := range out {
		got[string(o.Member[:1])+string(rune(o.Kind))+string(o.Body)] = true
	}
	want := map[string]bool{"\x01\x03new knock": true, "\x01\x05revoked": true, "\x02\x05revoked 2": true}
	if len(out) != 3 || len(got) != 3 {
		t.Fatalf("outbox = %+v", out)
	}
	for k := range want {
		if !got[k] {
			t.Fatalf("outbox lacks %q: %+v", k, out)
		}
	}
	must(s.DropOut(m1, 3, [16]byte{}))
	must(s.DropOut(m1, 3, [16]byte{})) // dropping twice is fine
	if out, _ := s.Outbox(); len(out) != 2 {
		t.Fatalf("outbox after drop = %+v", out)
	}
	for i := 0; i < MaxOutbox-1; i++ {
		must(s.QueueOut(m2, 6, [16]byte{byte(i), byte(i >> 8), 1}, []byte("x")))
	}
	if err := s.QueueOut(m2, 6, [16]byte{9, 9, 9}, []byte("x")); !errors.Is(err, ErrFull) {
		t.Fatalf("queue past the cap: %v", err)
	}
	must(s.QueueOut(m2, 5, tag, []byte("replace is fine at the cap")))
	s.Close()
}

// TestMailFromCounted: the held mail from each sender is counted, across
// a reopen, and the count drops on ack and on eviction.
func TestMailFromCounted(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	m, a, b := [32]byte{1}, [32]byte{0xa}, [32]byte{0xb}
	for i := 0; i < 3; i++ {
		if _, err := s.DeliverFrom(m, a, 1, []byte{byte(i)}, 4, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DeliverFrom(m, b, 1, []byte("b"), 4, false); err != nil {
		t.Fatal(err)
	}
	if s.HeldFrom(m, a) != 3 || s.HeldFrom(m, b) != 1 {
		t.Fatalf("held = %d %d", s.HeldFrom(m, a), s.HeldFrom(m, b))
	}
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	if s.HeldFrom(m, a) != 3 {
		t.Fatalf("held after reopen = %d", s.HeldFrom(m, a))
	}
	ms, err := s.Mailbox(m, 0, 10, 1<<20)
	if err != nil || len(ms) != 4 || string(ms[3].Body) != "b" {
		t.Fatalf("mailbox = %+v %v", ms, err)
	}
	if _, err := s.Deliver(m, 9, []byte("crit"), 4, true); err != nil { // evicts a's oldest
		t.Fatal(err)
	}
	if s.HeldFrom(m, a) != 2 {
		t.Fatalf("held after eviction = %d", s.HeldFrom(m, a))
	}
	if err := s.Ack(m, 2); err != nil { // a's item 1
		t.Fatal(err)
	}
	if s.HeldFrom(m, a) != 1 {
		t.Fatalf("held after ack = %d", s.HeldFrom(m, a))
	}
}

// TestAuditBytesCapped: the audit quota counts bytes, across a reopen.
func TestAuditBytesCapped(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	m := [32]byte{1}
	ev := bytes.Repeat([]byte("e"), 100)
	for i := 0; i < 3; i++ {
		if err := s.AppendAudit(m, ev, 350); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AppendAudit(m, ev, 350); !errors.Is(err, ErrFull) {
		t.Fatalf("past the byte cap: %v", err)
	}
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	if err := s.AppendAudit(m, ev, 350); !errors.Is(err, ErrFull) {
		t.Fatalf("past the byte cap after reopen: %v", err)
	}
	if err := s.AppendAudit(m, ev[:50], 350); err != nil {
		t.Fatalf("within the cap: %v", err)
	}
}

// TestLogRangeBudget stops at the byte budget, but returns at least one
// entry.
func TestLogRangeBudget(t *testing.T) {
	s := open(t, t.TempDir(), nil)
	defer s.Close()
	for i := 0; i < 5; i++ {
		if _, err := s.AppendLog(entry(i)); err != nil {
			t.Fatal(err)
		}
	}
	sz := len(entry(0).Marshal()) + 4
	es, err := s.LogRangeBudget(0, 5, 2*sz+sz/2)
	if err != nil || len(es) != 2 {
		t.Fatalf("budgeted range = %d entries, %v", len(es), err)
	}
	es, err = s.LogRangeBudget(1, 5, 1)
	if err != nil || len(es) != 1 || !bytes.Equal(es[0].Body, entry(1).Body) {
		t.Fatalf("tiny budget = %d entries, %v", len(es), err)
	}
}
