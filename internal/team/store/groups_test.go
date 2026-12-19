package store

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"coffer/internal/team/groupkey"
	"coffer/internal/team/items"
)

var testGroup = [16]byte{7, 7, 7}

func keyRec(rekey uint32, hash byte) GroupKeyRec {
	return GroupKeyRec{Rekey: rekey, KeyHash: [32]byte{hash}, Signed: []byte{byte(rekey), hash, 1}, Generator: [32]byte{9}, Started: 1_800_000_000}
}

func wrapsOf(ms ...byte) map[[32]byte][]byte {
	out := make(map[[32]byte][]byte)
	for _, m := range ms {
		out[[32]byte{m}] = []byte{m, 0xaa}
	}
	return out
}

// groupGrant stores a complete grant to testGroup at rekey.
func groupGrant(t *testing.T, s *Store, id byte, rekey uint32, complete bool) [16]byte {
	t.Helper()
	g := grantMeta0(2000)
	g.Group, g.GroupRekey = testGroup, rekey
	gid := [16]byte{id}
	if _, err := s.AddApproval(gid, g, StoredApproval{Signed: signedBy(t, "a")}); err != nil {
		t.Fatal(err)
	}
	if complete {
		if err := s.MarkComplete(gid); err != nil {
			t.Fatal(err)
		}
	}
	return gid
}

// snapshot is everything the group indexes answer, for a before/after
// comparison across Open.
func snapshot(s *Store, grants ...[16]byte) map[string]any {
	out := map[string]any{"keys": s.GroupKeys()}
	for _, k := range s.GroupKeys() {
		out["wrapped"+string(rune(k.Rec.Rekey))] = s.GroupWrapped(k.Group, k.Rec.Rekey)
		for m := range s.GroupWrapped(k.Group, k.Rec.Rekey) {
			w, _ := s.GroupWrap(k.Group, k.Rec.Rekey, m)
			out[string(m[:])+string(rune(k.Rec.Rekey))] = w
		}
	}
	lk, err := s.LatestGroupKey(testGroup)
	out["latest"] = []any{lk, err == nil}
	out["grants"] = s.GroupGrants(testGroup)
	for _, g := range grants {
		for r := uint32(0); r < 6; r++ {
			rw, err := s.Rewraps(g, r)
			out[string(g[:])+string(rune(r))] = []any{rw, err == nil}
		}
	}
	return out
}

func TestGroupKeyLifecycle(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := open(t, dir, k)
	defer func() { s.Close() }()

	if _, err := s.LatestGroupKey(testGroup); !errors.Is(err, ErrNotFound) {
		t.Fatalf("latest of an empty group: %v", err)
	}
	if err := s.PutGroupKey(testGroup, keyRec(0, 1)); err != nil {
		t.Fatal(err)
	}
	// A second attempt at the same rekey is refused, whoever makes it.
	if err := s.PutGroupKey(testGroup, keyRec(0, 2)); !errors.Is(err, ErrExists) {
		t.Fatalf("second attempt: %v", err)
	}
	// An abandoned attempt can be made again.
	if err := s.AbandonGroupKey(testGroup, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GroupKey(testGroup, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("abandoned key: %v", err)
	}
	if err := s.PutGroupKey(testGroup, keyRec(0, 3)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GroupKey(testGroup, 0); err != nil || got.KeyHash != [32]byte{3} || got.Complete || !bytes.Equal(got.Signed, []byte{0, 3, 1}) {
		t.Fatalf("stored key: %+v %v", got, err)
	}

	// Wraps: the first write per member wins; a wrong key hash or an
	// unknown rekey is refused.
	if n, err := s.PutGroupWraps(testGroup, 0, [32]byte{3}, wrapsOf(1, 2)); err != nil || n != 2 {
		t.Fatalf("wraps: %d %v", n, err)
	}
	again := wrapsOf(2, 3)
	again[[32]byte{2}] = []byte("second wrap of 2")
	if n, err := s.PutGroupWraps(testGroup, 0, [32]byte{3}, again); err != nil || n != 1 {
		t.Fatalf("overlapping wraps: %d %v", n, err)
	}
	if n, err := s.PutGroupWraps(testGroup, 0, [32]byte{3}, wrapsOf(1, 2, 3)); err != nil || n != 0 {
		t.Fatalf("known wraps: %d %v", n, err)
	}
	if w, err := s.GroupWrap(testGroup, 0, [32]byte{2}); err != nil || !bytes.Equal(w, []byte{2, 0xaa}) {
		t.Fatalf("wrap of 2: %q %v", w, err)
	}
	if _, err := s.GroupWrap(testGroup, 0, [32]byte{9}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrap of a stranger: %v", err)
	}
	if _, err := s.PutGroupWraps(testGroup, 0, [32]byte{4}, wrapsOf(5)); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong key hash: %v", err)
	}
	if _, err := s.PutGroupWraps(testGroup, 1, [32]byte{3}, wrapsOf(5)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no key at the rekey: %v", err)
	}
	if got := s.GroupWrapped(testGroup, 0); !reflect.DeepEqual(got, map[[32]byte]bool{{1}: true, {2}: true, {3}: true}) {
		t.Fatalf("wrapped: %v", got)
	}

	// Grants: one at rekey 0 (re-wraps at 1 later), one pending.
	g1 := groupGrant(t, s, 1, 0, true)
	g2 := groupGrant(t, s, 2, 0, true)
	pending := groupGrant(t, s, 3, 0, false)
	if gg := s.GroupGrants(testGroup); len(gg) != 2 || gg[0].ID != g1 || gg[1].ID != g2 || gg[0].Group != testGroup || !gg[0].Complete {
		t.Fatalf("group grants: %+v", gg)
	}
	in := map[[16]byte]bool{testGroup: true}
	if gg := s.GroupGrantsIn(in, [16]byte{}); len(gg) != 2 || gg[0].ID != g1 || gg[1].ID != g2 {
		t.Fatalf("group grants in: %+v", gg)
	}
	if gg := s.GroupGrantsIn(in, g1); len(gg) != 1 || gg[0].ID != g2 {
		t.Fatalf("group grants in after g1: %+v", gg)
	}
	if gg := s.GroupGrantsIn(map[[16]byte]bool{{0x77}: true}, [16]byte{}); len(gg) != 0 {
		t.Fatalf("another group's grants: %+v", gg)
	}
	if err := s.CompleteGroupKey(testGroup, 0); err != nil {
		t.Fatal(err)
	}

	// Rekey 1: an attempt, wraps, re-wraps; only complete replaces rekey 0.
	if err := s.PutGroupKey(testGroup, keyRec(1, 4)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutGroupWraps(testGroup, 1, [32]byte{4}, wrapsOf(1, 3)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutRewraps(g1, 1, [][]byte{[]byte("rw1"), []byte("rw2")}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutRewraps(g1, 1, [][]byte{[]byte("x")}); !errors.Is(err, ErrExists) {
		t.Fatalf("second re-wrap write: %v", err)
	}
	if err := s.PutRewraps([16]byte{99}, 1, [][]byte{[]byte("x")}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("re-wrap of no grant: %v", err)
	}
	if err := s.PutRewraps(g1, 5, [][]byte{[]byte("x")}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("re-wrap at no key: %v", err)
	}
	if lk, err := s.LatestGroupKey(testGroup); err != nil || lk.Rekey != 0 || !lk.Complete {
		t.Fatalf("latest before completing 1: %+v %v", lk, err)
	}
	if err := s.CompleteGroupKey(testGroup, 1); err != nil {
		t.Fatal(err)
	}
	if lk, err := s.LatestGroupKey(testGroup); err != nil || lk.Rekey != 1 || !lk.Complete {
		t.Fatalf("latest after: %+v %v", lk, err)
	}
	if _, err := s.GroupKey(testGroup, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rekey 0 survived: %v", err)
	}
	if got := s.GroupWrapped(testGroup, 0); len(got) != 0 {
		t.Fatalf("rekey 0 wraps survived: %v", got)
	}
	if rw, err := s.Rewraps(g1, 1); err != nil || len(rw) != 2 || string(rw[1]) != "rw2" {
		t.Fatalf("re-wraps at 1: %q %v", rw, err)
	}
	if err := s.PutGroupKey(testGroup, keyRec(0, 5)); !errors.Is(err, ErrConflict) {
		t.Fatalf("attempt below the complete rekey: %v", err)
	}
	if err := s.AbandonGroupKey(testGroup, 1); !errors.Is(err, ErrConflict) {
		t.Fatalf("abandoning a complete key: %v", err)
	}
	// A pending attempt at rekey 2 with a re-wrap, then older re-wraps go on completion.
	if err := s.PutGroupKey(testGroup, keyRec(2, 6)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutRewraps(g2, 2, [][]byte{[]byte("g2rw")}); err != nil {
		t.Fatal(err)
	}
	if err := s.AbandonGroupKey(testGroup, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rewraps(g2, 2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the abandoned attempt's re-wrap survived: %v", err)
	}
	if err := s.PutGroupKey(testGroup, keyRec(2, 6)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutRewraps(g2, 2, [][]byte{[]byte("g2rw")}); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteGroupKey(testGroup, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rewraps(g1, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("older re-wraps survived the completion: %v", err)
	}
	if err := s.PutGroupKey(testGroup, keyRec(3, 7)); err != nil { // an open attempt
		t.Fatal(err)
	}

	want := snapshot(s, g1, g2, pending)
	if refs := s.GroupKeys(); len(refs) != 2 || refs[0].Rec.Rekey != 2 || !refs[0].Rec.Complete || refs[1].Rec.Rekey != 3 || refs[1].Rec.Complete {
		t.Fatalf("group keys: %+v", refs)
	}
	s.Close()
	s = open(t, dir, k)
	if got := snapshot(s, g1, g2, pending); !reflect.DeepEqual(got, want) {
		t.Fatalf("reopened store differs\n got %+v\nwant %+v", got, want)
	}
	if w, err := s.GroupWrap(testGroup, 2, [32]byte{1}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rekey 2 has no wraps: %q %v", w, err)
	}

	// DropGroup drops keys, wraps and re-wraps, never a grant.
	if err := s.DropGroup(testGroup); err != nil {
		t.Fatal(err)
	}
	if len(s.GroupKeys()) != 0 {
		t.Fatal("keys survived DropGroup")
	}
	if _, err := s.Rewraps(g2, 2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("re-wraps survived DropGroup: %v", err)
	}
	if _, err := s.Grant(g1); err != nil {
		t.Fatalf("DropGroup dropped a grant: %v", err)
	}
	if err := s.DropGroup(testGroup); err != nil {
		t.Fatalf("dropping an empty group: %v", err)
	}
	s.Close()
	s = open(t, dir, k)
	if len(s.GroupKeys()) != 0 || len(s.GroupGrants(testGroup)) != 2 {
		t.Fatal("DropGroup did not persist")
	}
}

// TestGroupWrapBatches: each call is one file, a stranger's wrap is read
// from its own batch, and a re-opened store knows every batch.
func TestGroupWrapBatches(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := open(t, dir, k)
	if err := s.PutGroupKey(testGroup, keyRec(0, 1)); err != nil {
		t.Fatal(err)
	}
	for i := byte(0); i < 3; i++ {
		if n, err := s.PutGroupWraps(testGroup, 0, [32]byte{1}, wrapsOf(i*2+1, i*2+2)); err != nil || n != 2 {
			t.Fatal(n, err)
		}
	}
	files, _ := filepath.Glob(filepath.Join(s.rekeyDir(testGroup, 0), "w-*"))
	if len(files) != 3 {
		t.Fatalf("%d batch files, want 3", len(files))
	}
	big := make(map[[32]byte][]byte)
	for i := 0; i <= 256; i++ {
		big[[32]byte{1, byte(i >> 8), byte(i)}] = []byte{1}
	}
	if _, err := s.PutGroupWraps(testGroup, 0, [32]byte{1}, big); err == nil {
		t.Fatal("a batch over MaxWrapBatch accepted")
	}
	if _, err := s.PutGroupWraps(testGroup, 0, [32]byte{1}, map[[32]byte][]byte{{200}: make([]byte, groupkey.MaxSignedWrap+1)}); err == nil {
		t.Fatal("an oversized wrap accepted")
	}
	s.Close()
	s = open(t, dir, k)
	defer s.Close()
	for i := byte(1); i <= 6; i++ {
		if w, err := s.GroupWrap(testGroup, 0, [32]byte{i}); err != nil || !bytes.Equal(w, []byte{i, 0xaa}) {
			t.Fatalf("wrap %d: %q %v", i, w, err)
		}
	}
	// A new batch after a reopen takes the next number.
	if _, err := s.PutGroupWraps(testGroup, 0, [32]byte{1}, wrapsOf(50)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.rekeyDir(testGroup, 0), "w-000003")); err != nil {
		t.Fatal(err)
	}
}

// TestGroupWrapsCrash (P3-13): a crash during a wrap batch leaves the batch
// whole or absent, and the store keeps working.
func TestGroupWrapsCrash(t *testing.T) {
	for _, point := range []string{pointTemp, pointSync, pointRename} {
		t.Run(point, func(t *testing.T) {
			dir, k := t.TempDir(), key32(t)
			s := open(t, dir, k)
			if err := s.PutGroupKey(testGroup, keyRec(0, 1)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.PutGroupWraps(testGroup, 0, [32]byte{1}, wrapsOf(1)); err != nil {
				t.Fatal(err)
			}
			testHook = func(p string, f *os.File, tmp string) error {
				if p != point {
					return nil
				}
				if p == pointTemp {
					if err := f.Truncate(9); err != nil {
						t.Error(err)
					}
				}
				return errCrash
			}
			_, err := s.PutGroupWraps(testGroup, 0, [32]byte{1}, wrapsOf(2, 3, 4))
			testHook = nil
			if !errors.Is(err, errCrash) {
				t.Fatalf("hook not reached: %v", err)
			}
			s.Close()
			s = open(t, dir, k)
			defer s.Close()
			got := s.GroupWrapped(testGroup, 0)
			switch len(got) {
			case 1: // absent
				if !got[[32]byte{1}] {
					t.Fatalf("lost the first batch: %v", got)
				}
			case 4: // whole
				for m := byte(1); m <= 4; m++ {
					if w, err := s.GroupWrap(testGroup, 0, [32]byte{m}); err != nil || !bytes.Equal(w, []byte{m, 0xaa}) {
						t.Fatalf("wrap %d: %q %v", m, w, err)
					}
				}
			default:
				t.Fatalf("a partial batch: %v", got)
			}
			if (point == pointRename) != (len(got) == 4) {
				t.Fatalf("%s: %d members wrapped", point, len(got))
			}
			if _, err := s.PutGroupWraps(testGroup, 0, [32]byte{1}, wrapsOf(2, 3, 4, 5)); err != nil {
				t.Fatalf("the store does not take the batch again: %v", err)
			}
			if len(s.GroupWrapped(testGroup, 0)) != 5 {
				t.Fatal("not every member wrapped after the retry")
			}
		})
	}
}

// TestCompleteGroupKeyCrash: a crash right after the complete mark leaves
// the key complete, and the reopened store finishes dropping the older
// rekeys, wraps and re-wraps.
func TestCompleteGroupKeyCrash(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := open(t, dir, k)
	if err := s.PutGroupKey(testGroup, keyRec(0, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutGroupWraps(testGroup, 0, [32]byte{1}, wrapsOf(1)); err != nil {
		t.Fatal(err)
	}
	g := groupGrant(t, s, 1, 0, true)
	if err := s.PutRewraps(g, 0, [][]byte{[]byte("old")}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutGroupKey(testGroup, keyRec(1, 2)); err != nil {
		t.Fatal(err)
	}
	testHook = func(p string, _ *os.File, tmp string) error {
		if p == pointRename && filepath.Base(filepath.Dir(tmp)) == num(1) {
			return errCrash
		}
		return nil
	}
	err := s.CompleteGroupKey(testGroup, 1)
	testHook = nil
	if !errors.Is(err, errCrash) {
		t.Fatalf("hook not reached: %v", err)
	}
	if err := s.AbandonGroupKey(testGroup, 9); !errors.Is(err, ErrNotFound) {
		t.Fatalf("abandoning a missing rekey: %v", err)
	}
	if err := s.CompleteGroupKey(testGroup, 9); !errors.Is(err, ErrNotFound) {
		t.Fatalf("completing a missing rekey: %v", err)
	}
	if _, err := s.AddApproval([16]byte{77}, grantMeta0(2000), StoredApproval{Signed: signedBy(t, "a")}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutRewraps([16]byte{77}, 1, [][]byte{[]byte("x")}); !errors.Is(err, ErrNotFound) { // a personal grant
		t.Fatalf("re-wraps of a personal grant: %v", err)
	}
	s.Close()
	s = open(t, dir, k)
	defer s.Close()
	if lk, err := s.LatestGroupKey(testGroup); err != nil || lk.Rekey != 1 {
		t.Fatalf("latest: %+v %v", lk, err)
	}
	if _, err := s.GroupKey(testGroup, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rekey 0 survived the reopen: %v", err)
	}
	if _, err := s.Rewraps(g, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the old re-wraps survived the reopen: %v", err)
	}
	if _, err := os.Stat(s.rekeyDir(testGroup, 0)); !os.IsNotExist(err) {
		t.Fatalf("rekey 0 directory: %v", err)
	}
}

// TestGrantMetaGroup: a grant to a group round-trips through Open, a
// personal grant's file has no group tail, and a tail naming no group, or a
// cut one, is corrupt.
func TestGrantMetaGroup(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := open(t, dir, k)
	gid := groupGrant(t, s, 1, 7, false)
	personal := [16]byte{2}
	if _, err := s.AddApproval(personal, grantMeta0(2000), StoredApproval{Signed: signedBy(t, "a")}); err != nil {
		t.Fatal(err)
	}
	// A second approval with an earlier NotAfter rewrites the meta: the group survives.
	g := grantMeta0(1500)
	g.Group, g.GroupRekey = testGroup, 7
	if _, err := s.AddApproval(gid, g, StoredApproval{Signed: signedBy(t, "b")}); err != nil {
		t.Fatal(err)
	}
	pm, _ := os.ReadFile(filepath.Join(s.grantDir(personal), "meta"))
	gm, _ := os.ReadFile(filepath.Join(s.grantDir(gid), "meta"))
	if len(gm) != len(pm)+20 {
		t.Fatalf("meta sizes: group %d, personal %d", len(gm), len(pm))
	}
	s.Close()
	s = open(t, dir, k)
	got, err := s.Grant(gid)
	if err != nil || got.Group != testGroup || got.GroupRekey != 7 || got.NotAfter != 1500 {
		t.Fatalf("group grant after Open: %+v %v", got, err)
	}
	if p, err := s.Grant(personal); err != nil || p.Group != ([16]byte{}) || p.GroupRekey != 0 {
		t.Fatalf("personal grant: %+v %v", p, err)
	}
	s.Close()
	for name, mut := range map[string]func([]byte) []byte{
		"zero group": func(b []byte) []byte { c := bytes.Clone(b); clear(c[len(c)-20 : len(c)-4]); return c },
		"cut tail":   func(b []byte) []byte { return b[:len(b)-5] },
		"extra":      func(b []byte) []byte { return append(bytes.Clone(b), 0) },
	} {
		if err := os.WriteFile(filepath.Join(dir, "grants", hex.EncodeToString(gid[:]), "meta"), mut(gm[:len(gm)]), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: Open: %v", name, err)
		}
	}
}

// TestGroupFileCaps: the read caps hold the largest files the store writes.
func TestGroupFileCaps(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := open(t, dir, k)
	defer s.Close()
	rec := keyRec(0, 1)
	rec.Signed = make([]byte, groupkey.MaxSignedKey)
	if err := s.PutGroupKey(testGroup, rec); err != nil {
		t.Fatal(err)
	}
	wraps := make(map[[32]byte][]byte)
	for i := 0; i < 256; i++ {
		wraps[[32]byte{byte(i), 1}] = make([]byte, groupkey.MaxSignedWrap)
	}
	if n, err := s.PutGroupWraps(testGroup, 0, [32]byte{1}, wraps); err != nil || n != 256 {
		t.Fatal(n, err)
	}
	g := groupGrant(t, s, 1, 0, true)
	rw := make([][]byte, items.MaxShares)
	for i := range rw {
		rw[i] = make([]byte, items.MaxSignedRewrap)
	}
	if err := s.PutRewraps(g, 0, rw); err != nil {
		t.Fatal(err)
	}
	if err := s.PutRewraps(g, 0, rw); !errors.Is(err, ErrExists) {
		t.Fatal(err)
	}
	for m := range wraps {
		if w, err := s.GroupWrap(testGroup, 0, m); err != nil || len(w) != groupkey.MaxSignedWrap {
			t.Fatal(len(w), err)
		}
	}
	if got, err := s.Rewraps(g, 0); err != nil || len(got) != items.MaxShares {
		t.Fatal(len(got), err)
	}
	if got, err := s.GroupKey(testGroup, 0); err != nil || len(got.Signed) != groupkey.MaxSignedKey {
		t.Fatal(err)
	}
	s.Close()
	s2 := open(t, dir, k)
	defer s2.Close()
	if len(s2.GroupWrapped(testGroup, 0)) != 256 {
		t.Fatal("a full batch did not reload")
	}
}

// TestGroupWritesAfterRename: a write that fails after its rename left the
// file in place; the store indexes it, so a retry never overwrites a batch,
// a key or a mark.
func TestGroupWritesAfterRename(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := open(t, dir, k)
	defer func() { s.Close() }()
	crashAtRename := func() {
		testHook = func(p string, _ *os.File, _ string) error {
			if p == pointRename {
				return errCrash
			}
			return nil
		}
	}
	crashAtRename()
	err := s.PutGroupKey(testGroup, keyRec(0, 1))
	testHook = nil
	if !errors.Is(err, errCrash) {
		t.Fatalf("hook not reached: %v", err)
	}
	if err := s.PutGroupKey(testGroup, keyRec(0, 2)); !errors.Is(err, ErrExists) {
		t.Fatalf("a retry over a key in place: %v", err)
	}
	if got, err := s.GroupKey(testGroup, 0); err != nil || got.KeyHash != [32]byte{1} {
		t.Fatalf("key: %+v %v", got, err)
	}
	crashAtRename()
	n, err := s.PutGroupWraps(testGroup, 0, [32]byte{1}, wrapsOf(1, 2))
	testHook = nil
	if !errors.Is(err, errCrash) || n != 2 {
		t.Fatalf("batch: %d %v", n, err)
	}
	if n, err := s.PutGroupWraps(testGroup, 0, [32]byte{1}, wrapsOf(1, 2, 3)); err != nil || n != 1 {
		t.Fatalf("retry: %d %v", n, err)
	}
	for m := byte(1); m <= 3; m++ {
		if w, err := s.GroupWrap(testGroup, 0, [32]byte{m}); err != nil || !bytes.Equal(w, []byte{m, 0xaa}) {
			t.Fatalf("wrap %d: %q %v", m, w, err)
		}
	}
	if c := s.GroupWrapCount(testGroup, 0); c != 3 || !s.HasGroupWrap(testGroup, 0, [32]byte{3}) || s.HasGroupWrap(testGroup, 0, [32]byte{4}) {
		t.Fatalf("count %d", c)
	}
	crashAtRename()
	err = s.CompleteGroupKey(testGroup, 0)
	testHook = nil
	if !errors.Is(err, errCrash) {
		t.Fatalf("complete: %v", err)
	}
	if lk, err := s.LatestGroupKey(testGroup); err != nil || !lk.Complete {
		t.Fatalf("mark in place but not indexed: %+v %v", lk, err)
	}
}

// TestGroupUnknownFileCorrupt: a stray file in a rekey directory, or the
// reserved rekey, is ErrCorrupt at Open.
func TestGroupUnknownFileCorrupt(t *testing.T) {
	for name, mut := range map[string]func(s *Store){
		"stray file": func(s *Store) { os.WriteFile(filepath.Join(s.rekeyDir(testGroup, 0), "junk"), []byte{1}, 0o600) },
		"reserved rekey": func(s *Store) {
			os.Rename(s.rekeyDir(testGroup, 0), filepath.Join(s.groupDir(testGroup), num(0xffffffff)))
		},
	} {
		dir, k := t.TempDir(), key32(t)
		s := open(t, dir, k)
		if err := s.PutGroupKey(testGroup, keyRec(0, 1)); err != nil {
			t.Fatal(err)
		}
		mut(s)
		s.Close()
		if _, err := Open(dir); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: Open: %v", name, err)
		}
	}
}

// TestGroupWrapChecksEntry: a batch file changed in place after Open (a
// member id flipped, two same-size entries swapped, a length changed) is
// ErrCorrupt on read, never another member's wrap.
func TestGroupWrapChecksEntry(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := open(t, dir, k)
	defer s.Close()
	if err := s.PutGroupKey(testGroup, keyRec(0, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutGroupWraps(testGroup, 0, [32]byte{1}, wrapsOf(1, 2)); err != nil {
		t.Fatal(err)
	}
	p := s.batchPath(testGroup, 0, 0)
	orig, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	// Entries are 32+4+2 bytes each after the 4-byte count.
	for name, mut := range map[string]func(b []byte){
		"member id flipped": func(b []byte) { b[4] ^= 0xff },
		"entries swapped": func(b []byte) {
			e1, e2 := bytes.Clone(b[4:42]), bytes.Clone(b[42:80])
			copy(b[4:], e2)
			copy(b[42:], e1)
		},
		"length changed": func(b []byte) { b[4+32+3]++ },
	} {
		b := bytes.Clone(orig)
		mut(b)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		bad := 0
		for m := byte(1); m <= 2; m++ {
			if w, err := s.GroupWrap(testGroup, 0, [32]byte{m}); errors.Is(err, ErrCorrupt) {
				bad++
			} else if err != nil || !bytes.Equal(w, []byte{m, 0xaa}) {
				t.Errorf("%s: member %d got %q %v", name, m, w, err)
			}
		}
		if bad == 0 {
			t.Errorf("%s: not detected", name)
		}
	}
}

// TestHasRewraps: the re-wrap index answers HasRewraps with no file read
// (a file removed behind the store's back still counts until Open), it
// survives Open, and completion, abandonment, DropGroup and DropGrant keep
// it in step with the files.
func TestHasRewraps(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := open(t, dir, k)
	defer func() { s.Close() }()
	a := groupGrant(t, s, 1, 0, true)
	b := groupGrant(t, s, 2, 0, true)
	if err := s.PutGroupKey(testGroup, keyRec(0, 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteGroupKey(testGroup, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.PutGroupKey(testGroup, keyRec(1, 2)); err != nil {
		t.Fatal(err)
	}
	if s.HasRewraps(a, 1) || s.HasRewraps([16]byte{99}, 1) {
		t.Fatal("re-wraps before any were stored")
	}
	for _, g := range [][16]byte{a, b} {
		if err := s.PutRewraps(g, 1, [][]byte{[]byte("rw")}); err != nil {
			t.Fatal(err)
		}
	}
	if !s.HasRewraps(a, 1) || !s.HasRewraps(b, 1) || s.HasRewraps(a, 0) {
		t.Fatal("index after PutRewraps")
	}
	// No file read: b's file removed behind the store's back still counts.
	if err := os.Remove(s.rewrapPath(b, 1)); err != nil {
		t.Fatal(err)
	}
	if !s.HasRewraps(b, 1) {
		t.Fatal("HasRewraps read the file")
	}
	s.Close()
	s = open(t, dir, k)
	if !s.HasRewraps(a, 1) || s.HasRewraps(b, 1) {
		t.Fatal("index after Open")
	}
	// Abandoning the attempt drops its re-wraps.
	if err := s.AbandonGroupKey(testGroup, 1); err != nil {
		t.Fatal(err)
	}
	if s.HasRewraps(a, 1) {
		t.Fatal("index after abandon")
	}
	// Completion keeps the completed rekey's re-wraps.
	if err := s.PutGroupKey(testGroup, keyRec(2, 3)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutRewraps(a, 2, [][]byte{[]byte("rw")}); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteGroupKey(testGroup, 2); err != nil {
		t.Fatal(err)
	}
	if !s.HasRewraps(a, 2) {
		t.Fatal("index after completion")
	}
	// A complete grant is never dropped (P6-16); a pending one is, with
	// its re-wraps.
	if err := s.DropGrant(a); !errors.Is(err, ErrComplete) {
		t.Fatalf("drop of a complete grant: %v", err)
	}
	if !s.HasRewraps(a, 2) {
		t.Fatal("index after a refused DropGrant")
	}
	c := groupGrant(t, s, 3, 0, false)
	if err := s.PutRewraps(c, 2, [][]byte{[]byte("rw")}); err != nil {
		t.Fatal(err)
	}
	if err := s.DropGrant(c); err != nil {
		t.Fatal(err)
	}
	if s.HasRewraps(c, 2) {
		t.Fatal("index after DropGrant")
	}
	if err := s.PutRewraps(b, 2, [][]byte{[]byte("rw")}); err != nil {
		t.Fatal(err)
	}
	if err := s.DropGroup(testGroup); err != nil {
		t.Fatal(err)
	}
	if s.HasRewraps(b, 2) {
		t.Fatal("index after DropGroup")
	}
}

// TestHasRewrapsKeptOnPruneError: a prune that fails part way (here an
// unexpected file name, sorted ahead of the re-wrap files, stops the scan
// before them) keeps the index entries of the files it did not remove, so
// a stored re-wrap never looks absent after a filesystem error.
func TestHasRewrapsKeptOnPruneError(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := open(t, dir, k)
	defer func() { s.Close() }()
	a := groupGrant(t, s, 1, 0, true)
	if err := s.PutGroupKey(testGroup, keyRec(0, 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteGroupKey(testGroup, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.PutGroupKey(testGroup, keyRec(1, 2)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutRewraps(a, 1, [][]byte{[]byte("rw")}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.grantDir(a), "rw-!"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteGroupKey(testGroup, 1); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("complete with a bad file: %v", err)
	}
	if !s.HasRewraps(a, 1) {
		t.Fatal("a failed prune dropped a stored re-wrap from the index")
	}
}

// TestGroupDoneIndex (final review M2): GroupGrants and GroupGrantsIn,
// which read the per-group index of complete grants, answer what a scan
// of every grant answers, for grants completed at once, completed later,
// still pending and not to a group, and the same after a reopen.
func TestGroupDoneIndex(t *testing.T) {
	dir := t.TempDir()
	k := key32(t)
	s := open(t, dir, k)
	other := [16]byte{8, 8}
	add := func(id byte, group [16]byte, complete bool) [16]byte {
		g := grantMeta0(2000)
		g.Group = group
		gid := [16]byte{id}
		if _, err := s.AddApproval(gid, g, StoredApproval{Signed: signedBy(t, "a")}); err != nil {
			t.Fatal(err)
		}
		if complete {
			if err := s.MarkComplete(gid); err != nil {
				t.Fatal(err)
			}
		}
		return gid
	}
	add(1, testGroup, true)
	late := add(2, testGroup, false)
	add(3, other, true)
	add(4, [16]byte{}, true) // not a group grant
	add(5, other, false)
	scan := func(groups map[[16]byte]bool, after [16]byte) []Grant {
		var out []Grant
		s.EachGrant(func(g Grant) bool {
			if g.Complete && g.Group != ([16]byte{}) && groups[g.Group] && bytes.Compare(g.ID[:], after[:]) > 0 {
				out = append(out, g)
			}
			return true
		})
		slices.SortFunc(out, func(a, b Grant) int { return bytes.Compare(a.ID[:], b.ID[:]) })
		return out
	}
	check := func(when string) {
		t.Helper()
		for _, g := range [][16]byte{testGroup, other, {}, {9}} {
			want := scan(map[[16]byte]bool{g: true}, [16]byte{})
			if got := s.GroupGrants(g); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: GroupGrants(%x) = %+v, want %+v", when, g[:2], got, want)
			}
		}
		both := map[[16]byte]bool{testGroup: true, other: true}
		for _, after := range [][16]byte{{}, {1}, {3}} {
			if got, want := s.GroupGrantsIn(both, after), scan(both, after); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: GroupGrantsIn after %x = %+v, want %+v", when, after[:1], got, want)
			}
		}
	}
	check("before")
	if err := s.MarkComplete(late); err != nil {
		t.Fatal(err)
	}
	check("completed later")
	s.Close()
	s = open(t, dir, k)
	defer s.Close()
	check("reopened")
}
