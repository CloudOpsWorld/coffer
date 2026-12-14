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
	if err := s.PutInvite(h, now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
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
