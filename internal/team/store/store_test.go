package store

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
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
	return Version{TeamID: testTeam, ItemID: testItem, V: v, Signed: []byte{byte(v), 1, 2, 3}, W: w,
		Def: []byte{byte(v), 'd'}, Shares: map[[32]byte][]byte{{2}: []byte("rec-b"), {1}: []byte("rec-a")}}
}

// TestVersionShareRecords: the def and the records are stored with the
// version, read back whole, and served one holder at a time for epoch 0.
func TestVersionShareRecords(t *testing.T) {
	dir := t.TempDir()
	k := key32(t)
	s := open(t, dir, k)
	want := version(1, []byte("w1"))
	if err := s.PutVersion(want, 0); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, k)
	defer s.Close()
	got, err := s.GetVersion(testItem, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Def, want.Def) || !reflect.DeepEqual(got.Shares, want.Shares) || !bytes.Equal(got.Signed, want.Signed) {
		t.Fatalf("read back %+v", got)
	}
	if e, err := s.ShareEpoch(testItem, 1); err != nil || e != 0 {
		t.Fatalf("epoch %d %v", e, err)
	}
	if _, err := s.ShareEpoch(testItem, 2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("epoch of a missing version: %v", err)
	}
	def, rec, err := s.ShareRecord(testItem, 1, 0, [32]byte{2})
	if err != nil || !bytes.Equal(def, want.Def) || string(rec) != "rec-b" {
		t.Fatalf("record: %q %q %v", def, rec, err)
	}
	for name, f := range map[string]func() error{
		"another holder":  func() error { _, _, err := s.ShareRecord(testItem, 1, 0, [32]byte{3}); return err },
		"another epoch":   func() error { _, _, err := s.ShareRecord(testItem, 1, 1, [32]byte{2}); return err },
		"another version": func() error { _, _, err := s.ShareRecord(testItem, 2, 0, [32]byte{2}); return err },
		"another item":    func() error { _, _, err := s.ShareRecord([16]byte{9}, 1, 0, [32]byte{2}); return err },
	} {
		if err := f(); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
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
			// ErrNotWritten exactly when the version did not reach its
			// place (final review m-3: a caller gives back a one-time
			// edit grant only then).
			if errors.Is(errVer, ErrNotWritten) != (point != pointRename) {
				t.Fatalf("PutVersion failing at %s: ErrNotWritten %v", point, errors.Is(errVer, ErrNotWritten))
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

// TestVersionFileTruncated: every truncation of a version file (with
// records) and a file whose records are out of order read back as
// ErrCorrupt, never a panic.
func TestVersionFileTruncated(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	defer s.Close()
	if err := s.PutVersion(version(1, []byte("w1")), 0); err != nil {
		t.Fatal(err)
	}
	p := s.versionPath(testItem, 1)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(b); i++ {
		if err := os.WriteFile(p, b[:i], 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetVersion(testItem, 1); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("truncated to %d: %v", i, err)
		}
		if _, _, err := s.ShareRecord(testItem, 1, 0, [32]byte{1}); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("record of a file truncated to %d: %v", i, err)
		}
	}
	// Holder ids out of order: the file ends with the two records, each
	// id ‖ U32 len ‖ 5 bytes ("rec-a", "rec-b"); swap the ids.
	swapped := bytes.Clone(b)
	const recLen = 32 + 4 + 5
	i1, i2 := len(b)-2*recLen, len(b)-recLen
	if swapped[i1] != 1 || swapped[i2] != 2 {
		t.Fatal("holder ids not where expected")
	}
	swapped[i1], swapped[i2] = 2, 1
	if err := os.WriteFile(p, swapped, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetVersion(testItem, 1); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("records out of order: %v", err)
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

// signedBy is a signed object by a fresh key (AddApproval reads the
// signer of each approval).
func signedBy(t *testing.T, body string) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return wire.Sign(priv, "test/approval", []byte(body)).Marshal()
}

// grantMeta0 is the metadata of a test grant.
func grantMeta0(notAfter int64) Grant {
	return Grant{ItemID: testItem, RequestID: [16]byte{6}, Grantee: [32]byte{5}, V: 1, Epoch: 3, Scope: "ops", NotAfter: notAfter, Created: 1_800_000_000}
}

func TestGrantsAndReleases(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	id := [16]byte{4}
	a := StoredApproval{Signed: signedBy(t, "signed approval"), Envelopes: []byte("envelopes")}
	if n, err := s.AddApproval(id, grantMeta0(1_800_003_600), a); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, err := s.AddApproval(id, grantMeta0(1_800_003_600), a); !errors.Is(err, ErrExists) {
		t.Fatalf("same approver again: %v", err)
	}
	if err := s.MarkComplete(id); err != nil {
		t.Fatal(err)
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
	if got.Uses != 3 || !got.Revoked || !got.EditUsed || !got.Complete || len(got.Approvals) != 1 || got.Count != 1 ||
		!bytes.Equal(got.Approvals[0].Signed, a.Signed) || !bytes.Equal(got.Approvals[0].Envelopes, a.Envelopes) ||
		got.Grantee != [32]byte{5} || got.ItemID != testItem || got.RequestID != [16]byte{6} || got.V != 1 || got.Epoch != 3 || got.Scope != "ops" ||
		got.NotAfter != 1_800_003_600 || got.Created != 1_800_000_000 {
		t.Fatalf("grant after reopen: %+v", got)
	}
	rs, err := s.Releases(id)
	if err != nil || len(rs) != 3 || rs[0].Time != now.Unix() || rs[2].Member != [32]byte{5} {
		t.Fatalf("releases: %v %+v", err, rs)
	}
	if _, err := s.Grant([16]byte{8}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown grant: %v", err)
	}
	if len(s.PendingGrants()) != 0 {
		t.Fatal("a complete grant is listed as pending")
	}
}

// TestPendingGrantStore: approvals accumulate one file each, the earliest
// NotAfter is kept, the pending list shows metadata only, and a pending
// grant survives a reopen, completes, or is dropped.
func TestPendingGrantStore(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	id, other := [16]byte{1}, [16]byte{2}
	a1 := StoredApproval{Signed: signedBy(t, "one"), Envelopes: []byte("e1")}
	a2 := StoredApproval{Signed: signedBy(t, "two"), Envelopes: []byte("e2")}
	if _, err := s.AddApproval(id, grantMeta0(2000), a1); err != nil {
		t.Fatal(err)
	}
	if n, err := s.AddApproval(id, grantMeta0(1500), a2); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	g2 := grantMeta0(3000)
	g2.Created++
	if _, err := s.AddApproval(other, g2, a1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddApproval(id, grantMeta0(1000), StoredApproval{Signed: []byte("not signed")}); err == nil {
		t.Fatal("an unsigned approval was stored")
	}
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	ps := s.PendingGrants()
	if len(ps) != 2 || ps[0].ID != id || ps[0].Count != 2 || ps[0].NotAfter != 1500 || ps[0].Approvals != nil || ps[1].ID != other {
		t.Fatalf("pending after reopen: %+v", ps)
	}
	g, err := s.Grant(id)
	if err != nil || len(g.Approvals) != 2 || !bytes.Equal(g.Approvals[1].Signed, a2.Signed) || g.Complete {
		t.Fatalf("grant: %+v %v", g, err)
	}
	if err := s.MarkComplete(id); err != nil {
		t.Fatal(err)
	}
	if err := s.DropGrant(other); err != nil {
		t.Fatal(err)
	}
	if err := s.DropGrant(other); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second drop: %v", err)
	}
	if len(s.PendingGrants()) != 0 {
		t.Fatal("still pending")
	}
	if _, err := os.Stat(s.grantDir(other)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dropped grant's directory: %v", err)
	}
	// Re-approving a dropped grant's id starts it anew.
	if n, err := s.AddApproval(other, g2, a2); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}

// TestEachGrant (F9): EachGrant lists every grant, complete and pending,
// once each, without approvals, and f may call the store; returning false
// stops it.
func TestEachGrant(t *testing.T) {
	s := open(t, t.TempDir(), nil)
	defer s.Close()
	a := StoredApproval{Signed: signedBy(t, "one")}
	done, pend := [16]byte{1}, [16]byte{2}
	for i, id := range [][16]byte{done, pend} {
		g := grantMeta0(2000)
		g.Created += int64(i)
		if _, err := s.AddApproval(id, g, a); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.MarkComplete(done); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordRelease(done, [32]byte{5}, 1, time.Unix(1_800_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	seen := map[[16]byte]int{}
	s.EachGrant(func(g Grant) bool {
		seen[g.ID]++
		if g.Approvals != nil || g.Count != 1 || g.Complete != (g.ID == done) {
			t.Errorf("grant %x: %+v", g.ID[:1], g)
		}
		if rs, err := s.Releases(g.ID); err != nil || len(rs) != int(g.Uses) {
			t.Errorf("releases of %x from f: %v %v", g.ID[:1], rs, err)
		}
		return true
	})
	if len(seen) != 2 || seen[done] != 1 || seen[pend] != 1 {
		t.Fatalf("listed %v", seen)
	}
	n := 0
	s.EachGrant(func(Grant) bool { n++; return false })
	if n != 1 {
		t.Fatalf("f returned false and was called %d times", n)
	}
}

// TestGrantFirstApprovalCrash: a first approval whose meta was never
// written is no grant; Open removes its directory.
func TestGrantFirstApprovalCrash(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	id := [16]byte{7}
	if err := writeAtomic(s.approvalPath(id, 0), encodeApproval(StoredApproval{Signed: signedBy(t, "x")})); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	if _, err := s.Grant(id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("half-written grant: %v", err)
	}
	if _, err := os.Stat(s.grantDir(id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("its directory: %v", err)
	}
}

// TestPendingGrantCap: past the cap a new grant is ErrFull; an existing
// pending grant still takes approvals, and a completed one frees a place.
func TestPendingGrantCap(t *testing.T) {
	defer func(n int) { pendingCap = n }(pendingCap)
	pendingCap = 2
	s := open(t, t.TempDir(), nil)
	defer s.Close()
	for i := range 2 {
		if _, err := s.AddApproval([16]byte{byte(i)}, grantMeta0(2000), StoredApproval{Signed: signedBy(t, "a")}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddApproval([16]byte{9}, grantMeta0(2000), StoredApproval{Signed: signedBy(t, "a")}); !errors.Is(err, ErrFull) {
		t.Fatalf("past the cap: %v", err)
	}
	if _, err := s.AddApproval([16]byte{0}, grantMeta0(2000), StoredApproval{Signed: signedBy(t, "b")}); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkComplete([16]byte{0}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddApproval([16]byte{9}, grantMeta0(2000), StoredApproval{Signed: signedBy(t, "a")}); err != nil {
		t.Fatal(err)
	}
}

// signedAs is a signed object by priv (a request's signer is its
// requester).
func signedAs(priv ed25519.PrivateKey, body string) []byte {
	return wire.Sign(priv, "test/request", []byte(body)).Marshal()
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

// TestRequests: a stored request reads back after a reopen; the same one
// again is a no-op, another under its id ErrExists; past the cap ErrFull;
// pruning and DropRequest delete them.
func TestRequests(t *testing.T) {
	defer func(n int) { requestCap = n }(requestCap)
	requestCap = 2
	dir := t.TempDir()
	s := open(t, dir, nil)
	a, b := newKey(t), newKey(t)
	req1 := signedAs(a, "req1")
	if added, err := s.PutRequest([16]byte{1}, req1, []byte("env1"), 100); err != nil || !added {
		t.Fatal(added, err)
	}
	if added, err := s.PutRequest([16]byte{1}, req1, []byte("env1"), 100); err != nil || added {
		t.Fatalf("same request again: %v %v", added, err)
	}
	if _, err := s.PutRequest([16]byte{1}, signedAs(a, "other"), nil, 100); !errors.Is(err, ErrExists) {
		t.Fatalf("another request under the id: %v", err)
	}
	if _, err := s.PutRequest([16]byte{2}, signedAs(b, "req2"), nil, 200); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutRequest([16]byte{3}, signedAs(b, "req3"), nil, 300); !errors.Is(err, ErrFull) {
		t.Fatalf("past the cap: %v", err)
	}
	if _, err := s.PutRequest([16]byte{4}, []byte("not signed"), nil, 300); err == nil {
		t.Fatal("an unsigned request was stored")
	}
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	sg, env, err := s.Request([16]byte{1})
	if err != nil || !bytes.Equal(sg, req1) || string(env) != "env1" {
		t.Fatalf("request after reopen: %q %v", env, err)
	}
	if err := s.PruneRequests(150); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Request([16]byte{1}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pruned request: %v", err)
	}
	if _, _, err := s.Request([16]byte{2}); err != nil {
		t.Fatalf("kept request: %v", err)
	}
	if _, err := s.PutRequest([16]byte{3}, signedAs(b, "req3"), nil, 300); err != nil {
		t.Fatal(err)
	}
	if err := s.DropRequest([16]byte{3}); err != nil {
		t.Fatal(err)
	}
	if err := s.DropRequest([16]byte{3}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second drop: %v", err)
	}
}

// TestRequestsPerMember: one requester stops at its share
// (ErrMemberRequests, an ErrFull) while another still stores requests;
// the share counts again after a reopen, and a dropped or pruned request
// gives its place back.
func TestRequestsPerMember(t *testing.T) {
	defer func(n int) { memberReqCap = n }(memberReqCap)
	memberReqCap = 2
	dir := t.TempDir()
	s := open(t, dir, nil)
	a, b := newKey(t), newKey(t)
	for i := range 2 {
		if _, err := s.PutRequest([16]byte{byte(i)}, signedAs(a, fmt.Sprint(i)), nil, int64(100+i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.PutRequest([16]byte{9}, signedAs(a, "x"), nil, 200); !errors.Is(err, ErrMemberRequests) || !errors.Is(err, ErrFull) {
		t.Fatalf("past the member's share: %v", err)
	}
	if _, err := s.PutRequest([16]byte{10}, signedAs(b, "y"), nil, 200); err != nil {
		t.Fatalf("another member: %v", err)
	}
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	if _, err := s.PutRequest([16]byte{9}, signedAs(a, "x"), nil, 200); !errors.Is(err, ErrMemberRequests) {
		t.Fatalf("past the share after a reopen: %v", err)
	}
	if err := s.DropRequest([16]byte{0}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutRequest([16]byte{9}, signedAs(a, "x"), nil, 200); err != nil {
		t.Fatalf("after a drop: %v", err)
	}
	if err := s.PruneRequests(150); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutRequest([16]byte{11}, signedAs(a, "z"), nil, 200); err != nil {
		t.Fatalf("after pruning: %v", err)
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
	life := InviteKeyLife{BeforeAdmit: 2 * time.Hour, AfterAdmit: time.Hour}
	h, inviter, joiner, kid := [32]byte{3}, [32]byte{0xa}, [32]byte{0xb}, [32]byte{0xc}
	knock := bytes.Repeat([]byte{7}, 32)
	if err := s.PutInvite(h, now.Add(time.Hour).Unix(), inviter, []byte("approval"), knock, kid); err != nil {
		t.Fatal(err)
	}
	if a, err := s.InviteApproval(h); err != nil || string(a) != "approval" {
		t.Fatalf("approval %q %v", a, err)
	}
	if ks, err := s.InviteKnockKeys(now, life); err != nil || len(ks) != 1 || !bytes.Equal(ks[0], knock) {
		t.Fatalf("invite knock keys %v %v", ks, err)
	}
	if !s.HasInvites(now) || s.HasInvites(now.Add(2*time.Hour)) {
		t.Fatal("HasInvites")
	}
	if s.LiveInviteKnocksBy(inviter, now, life) != 1 || s.LiveInviteKnocksBy(joiner, now, life) != 0 {
		t.Fatal("LiveInviteKnocksBy")
	}
	if err := s.UseInvite([32]byte{4}, now, joiner); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown token: %v", err)
	}
	if err := s.UseInvite(h, now.Add(2*time.Hour), joiner); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired token: %v", err)
	}
	if err := s.InviteValid(h, now); err != nil {
		t.Fatal(err)
	}
	if err := s.InviteValid(h, now.Add(2*time.Hour)); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	// Used, then given back (no admin got the request), then used again.
	if err := s.UseInvite(h, now, joiner); err != nil {
		t.Fatal(err)
	}
	if err := s.UnuseInvite(h); err != nil || s.InviteValid(h, now) != nil {
		t.Fatalf("unuse: %v", err)
	}
	if err := s.UseInvite(h, now, joiner); err != nil {
		t.Fatal(err)
	}
	if err := s.InviteValid(h, now); !errors.Is(err, ErrNotFound) {
		t.Fatal("used invite still valid")
	}
	if err := s.UseInvite(h, now, joiner); !errors.Is(err, ErrNotFound) {
		t.Fatalf("used twice: %v", err)
	}
	if s.HasInvites(now) {
		t.Fatal("used invite still counted")
	}
	if rec, err := s.InviteOf(joiner); err != nil || rec.Inviter != inviter || rec.UsedAt != now.Unix() {
		t.Fatalf("InviteOf %+v %v", rec, err)
	}
	// Used, not admitted: live for BeforeAdmit after the join request.
	if n := s.LiveInviteKnocks(now.Add(time.Hour+30*time.Minute), life); n != 1 {
		t.Fatal("used invite's knock key not live before the admission")
	}
	if n := s.LiveInviteKnocks(now.Add(2*time.Hour), life); n != 0 {
		t.Fatal("used invite's knock key live after BeforeAdmit")
	}
	// Admitted: live for AfterAdmit after the admission (whatever the use
	// time), and retired when the member comes with another key.
	at := now.Add(90 * time.Minute)
	if ch, err := s.InviteAdmitted(joiner, at); err != nil || !ch {
		t.Fatalf("admitted: %v %v", ch, err)
	}
	if n := s.LiveInviteKnocks(at.Add(50*time.Minute), life); n != 1 {
		t.Fatal("admitted member's invite key not live")
	}
	if n := s.LiveInviteKnocks(at.Add(time.Hour), life); n != 0 {
		t.Fatal("admitted member's invite key live after AfterAdmit")
	}
	if err := s.UnuseInvite(h); err == nil {
		t.Fatal("an admitted invite given back")
	}
	if done, _ := s.RetireInviteOf(joiner, kid); done {
		t.Fatal("retired while the member still knocks with the invite's key")
	}
	if done, err := s.RetireInviteOf(joiner, [32]byte{0xd}); err != nil || !done {
		t.Fatalf("retire: %v %v", done, err)
	}
	if _, err := s.Invite(h); !errors.Is(err, ErrNotFound) {
		t.Fatal("retired invite kept")
	}
}

// TestInvitePrune: an unused invite goes at its expiry; a used one not
// admitted within BeforeAdmit; an admitted one after AfterAdmit; a
// cancelled one at once. A live one stays.
func TestInvitePrune(t *testing.T) {
	dir, key := t.TempDir(), key32(t)
	s := open(t, dir, key)
	now := time.Unix(1_800_000_000, 0)
	life := InviteKeyLife{BeforeAdmit: 2 * time.Hour, AfterAdmit: time.Hour}
	k := bytes.Repeat([]byte{7}, 32)
	put := func(h byte) [32]byte {
		if err := s.PutInvite([32]byte{h}, now.Add(time.Hour).Unix(), [32]byte{1}, []byte("a"), k, [32]byte{h}); err != nil {
			t.Fatal(err)
		}
		return [32]byte{h}
	}
	unused, used, admitted, cancelled := put(1), put(2), put(3), put(4)
	_ = unused
	if err := s.UseInvite(used, now, [32]byte{0x22}); err != nil {
		t.Fatal(err)
	}
	if err := s.UseInvite(admitted, now, [32]byte{0x33}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InviteAdmitted([32]byte{0x33}, now.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.CancelInvite(cancelled); err != nil {
		t.Fatal(err)
	}
	if err := s.CancelInvite(cancelled); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cancel twice: %v", err)
	}
	left := func(at time.Time) int {
		if err := s.PruneInvites(at, life); err != nil {
			t.Fatal(err)
		}
		return len(s.inv)
	}
	if n := left(now.Add(30 * time.Minute)); n != 3 {
		t.Fatalf("%d invites at +30m", n)
	}
	if n := left(now.Add(time.Hour)); n != 2 { // the unused one expired
		t.Fatalf("%d invites at +1h", n)
	}
	if n := left(now.Add(90 * time.Minute)); n != 1 { // admitted at +30m: AfterAdmit over
		t.Fatalf("%d invites at +90m", n)
	}
	s.Close()
	s = open(t, dir, key) // the pruned files are gone
	defer s.Close()
	if len(s.inv) != 1 {
		t.Fatalf("%d invites after reopen", len(s.inv))
	}
	if n := left(now.Add(2 * time.Hour)); n != 0 { // used, not admitted within BeforeAdmit
		t.Fatalf("%d invites at +2h", n)
	}
}

// TestInviteReload: an invite (approval, sealed knock key, used state,
// joiner, admission) survives a reopen.
func TestInviteReload(t *testing.T) {
	dir, key := t.TempDir(), key32(t)
	s := open(t, dir, key)
	now := time.Unix(1_800_000_000, 0)
	knock := bytes.Repeat([]byte{9}, 32)
	if err := s.PutInvite([32]byte{5}, now.Add(time.Hour).Unix(), [32]byte{1}, []byte("ap"), knock, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	if err := s.UseInvite([32]byte{5}, now, [32]byte{6}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InviteAdmitted([32]byte{6}, now); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, key)
	defer s.Close()
	if err := s.InviteValid([32]byte{5}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("used invite after reload: %v", err)
	}
	rec, err := s.Invite([32]byte{5})
	if err != nil || rec.Joiner != [32]byte{6} || rec.AdmittedAt != now.Unix() || rec.Inviter != [32]byte{1} {
		t.Fatalf("after reload %+v %v", rec, err)
	}
	life := InviteKeyLife{BeforeAdmit: time.Hour, AfterAdmit: time.Hour}
	if ks, err := s.InviteKnockKeys(now, life); err != nil || len(ks) != 1 || !bytes.Equal(ks[0], knock) {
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

// TestInviteOfDeterministic (final review I-2): when one identity used
// two invites, InviteOf picks one rule-wise, not by map order: one not
// yet admitted first, then the newest use, then the lowest token hash.
func TestInviteOfDeterministic(t *testing.T) {
	for range 20 {
		s := open(t, t.TempDir(), key32(t))
		defer s.Close()
		now := time.Unix(1_800_000_000, 0)
		joiner := [32]byte{0xb}
		k := bytes.Repeat([]byte{7}, 32)
		for h := byte(1); h <= 4; h++ {
			if err := s.PutInvite([32]byte{h}, now.Add(time.Hour).Unix(), [32]byte{1}, []byte{h}, k, [32]byte{h}); err != nil {
				t.Fatal(err)
			}
		}
		// 1 and 2 used at the same time, 3 later; 4 used by another.
		for _, u := range []struct {
			h  byte
			at time.Time
			j  [32]byte
		}{{1, now, joiner}, {2, now, joiner}, {3, now.Add(time.Minute), joiner}, {4, now.Add(30 * time.Minute), [32]byte{0xe}}} {
			if err := s.UseInvite([32]byte{u.h}, u.at, u.j); err != nil {
				t.Fatal(err)
			}
		}
		if rec, err := s.InviteOf(joiner); err != nil || rec.Hash != [32]byte{3} {
			t.Fatalf("newest use: %x %v", rec.Hash[:1], err)
		}
		if err := s.CancelInvite([32]byte{3}); err != nil {
			t.Fatal(err)
		}
		if rec, err := s.InviteOf(joiner); err != nil || rec.Hash != [32]byte{1} {
			t.Fatalf("same time, lowest hash: %x %v", rec.Hash[:1], err)
		}
	}
}

// TestOutboxSkipsUnreadable (final review I-3): one unreadable queued
// notice (deleted from outside, or a directory where the file was) does
// not hide the others: Outbox returns every readable one, and an error
// that names the bad ones.
func TestOutboxSkipsUnreadable(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	defer s.Close()
	m1, m2, m3 := [32]byte{1}, [32]byte{2}, [32]byte{3}
	for _, m := range [][32]byte{m1, m2, m3} {
		if err := s.QueueOut(m, 5, [16]byte{7}, []byte("revoked")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(s.outPath(outKey{m2, 5, [16]byte{7}})); err != nil {
		t.Fatal(err)
	}
	p := s.outPath(outKey{m3, 5, [16]byte{7}})
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := s.Outbox()
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("unreadable entries not reported: %v", err)
	}
	if len(out) != 1 || out[0].Member != m1 || string(out[0].Body) != "revoked" {
		t.Fatalf("readable entries: %+v", out)
	}
}

// TestAlertFullMailbox (F7): at a full mailbox of requests only, an alert
// is not delivered (ErrFull) and no request is evicted; with an older
// alert from the same node held, that alert is evicted instead, never a
// request, an alert from another sender or the new alert. EvictOldestFrom
// evicts the oldest alert of a sender only, and reports none when there
// is none. The kinds survive a reopen.
func TestAlertFullMailbox(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	m, node, member, other := [32]byte{1}, [32]byte{0xee}, [32]byte{0xa}, [32]byte{0xb}
	const limit = 4
	for i := range limit {
		if _, err := s.DeliverFrom(m, member, proto.MailRequest, []byte{byte(i)}, limit, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DeliverFrom(m, node, proto.MailAlert, []byte("a1"), limit, true); !errors.Is(err, ErrFull) {
		t.Fatalf("an alert to a mailbox of requests: %v, want ErrFull", err)
	}
	if s.MailCount(m) != limit || s.HeldFrom(m, member) != limit || s.HeldFrom(m, node) != 0 {
		t.Fatalf("after the refused alert: %d held, %d requests", s.MailCount(m), s.HeldFrom(m, member))
	}
	// Room for one older alert (and one from another sender), then full
	// again.
	if err := s.Ack(m, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeliverFrom(m, node, proto.MailAlert, []byte("old"), limit, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeliverFrom(m, other, proto.MailAlert, []byte("other"), limit, true); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	if _, err := s.DeliverFrom(m, node, proto.MailAlert, []byte("new"), limit, true); err != nil {
		t.Fatalf("an alert with an older one held: %v", err)
	}
	ms, err := s.Mailbox(m, 0, 10, 1<<20)
	if err != nil || len(ms) != limit {
		t.Fatalf("mailbox %+v %v", ms, err)
	}
	var bodies []string
	for _, x := range ms {
		bodies = append(bodies, string(x.Body))
	}
	if want := []string{"\x02", "\x03", "other", "new"}; !reflect.DeepEqual(bodies, want) {
		t.Fatalf("held %q, want %q", bodies, want)
	}
	// EvictOldestFrom: the node's only alert, then none.
	if ok, err := s.EvictOldestFrom(m, node, proto.MailAlert); !ok || err != nil {
		t.Fatalf("evict: %v %v", ok, err)
	}
	if ok, err := s.EvictOldestFrom(m, node, proto.MailAlert); ok || err != nil {
		t.Fatalf("evict with none held: %v %v", ok, err)
	}
	if ok, _ := s.EvictOldestFrom(m, member, proto.MailAlert); ok {
		t.Fatal("a request evicted as an alert")
	}
	if s.HeldFrom(m, member) != 2 || s.HeldFrom(m, other) != 1 || s.MailCount(m) != 3 {
		t.Fatalf("after evictions: %d held", s.MailCount(m))
	}
}

// TestAlertEvictionPriority (fix round 1, ruling c): eviction takes the
// oldest item of the tag (an alert's rule) that has the most held, so a
// flood of one tag never evicts the single item of another, at the
// sender's own cap (EvictOldestFrom) and at a full mailbox
// (DeliverTagged); the tags survive a reopen. DropFrom removes every
// alert from the sender and nothing else.
func TestAlertEvictionPriority(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	m, node, member := [32]byte{1}, [32]byte{0xee}, [32]byte{0xa}
	if _, _, err := s.DeliverTagged(m, node, proto.MailAlert, 7, []byte("lone"), 0, true); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if _, _, err := s.DeliverTagged(m, node, proto.MailAlert, 9, []byte{byte(i)}, 0, true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DeliverFrom(m, member, proto.MailRequest, []byte("req"), 0, false); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	for range 3 {
		if ok, err := s.EvictOldestFrom(m, node, proto.MailAlert); !ok || err != nil {
			t.Fatalf("evict: %v %v", ok, err)
		}
	}
	// Full at 4 items: lone, two of tag 9 and the request; one more of
	// tag 9 evicts the older of tag 9.
	if _, _, err := s.DeliverTagged(m, node, proto.MailAlert, 9, []byte("new"), 4, true); err != nil {
		t.Fatal(err)
	}
	ms, _ := s.Mailbox(m, 0, 10, 1<<20)
	var bodies []string
	for _, x := range ms {
		bodies = append(bodies, string(x.Body))
	}
	if want := []string{"lone", "\x04", "req", "new"}; !reflect.DeepEqual(bodies, want) {
		t.Fatalf("held %q, want %q", bodies, want)
	}
	// Two of tag 9 against one of tag 7: tag 9 goes first; then one
	// each: the older (lone) goes.
	s.EvictOldestFrom(m, node, proto.MailAlert)
	s.EvictOldestFrom(m, node, proto.MailAlert)
	ms, _ = s.Mailbox(m, 0, 10, 1<<20)
	if len(ms) != 2 || string(ms[0].Body) != "req" || string(ms[1].Body) != "new" {
		t.Fatalf("after ties: %+v", ms)
	}
	if _, _, err := s.DeliverTagged(m, node, proto.MailAlert, store128(), nil, 0, true); err == nil {
		t.Fatal("a tag over MaxMailTag accepted")
	}
	if n, err := s.DropFrom(m, node, proto.MailAlert); n != 1 || err != nil {
		t.Fatalf("drop: %d %v", n, err)
	}
	if s.MailCount(m) != 1 || s.HeldFrom(m, member) != 1 || s.HeldFrom(m, node) != 0 {
		t.Fatalf("after drop: %d held", s.MailCount(m))
	}
}

func store128() uint8 { return MaxMailTag + 1 }
