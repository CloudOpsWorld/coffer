package store

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"coffer/internal/team/items"
	"coffer/internal/team/wire"
)

// Re-share epochs in the store (Task 7): epoch numbers are never reused,
// one sub-share list per sender and one record per holder, only the frozen
// senders' sub-shares and only the current epoch's records are served,
// and completing an epoch drops every older share (crash-safe).

var (
	keyA = [32]byte{0xa}
	keyB = [32]byte{0xb}
	keyC = [32]byte{0xc}
	keyD = [32]byte{0xd}
)

// sealedSubShareSize is the exact sealed size UnmarshalSubShare accepts,
// derived from items.MaxSignedSubShare.
var sealedSubShareSize = items.MaxSignedSubShare - (1 + 32 + 4 + len(items.DomainSubShare) + 4 + 4 + 64) -
	(16 + 16 + 8 + 4 + 4 + 32 + 32 + 32 + 1 + 32 + 1 + 4)

// subShare is a signed sub-share of epoch from sender to recipient (the
// store parses it and checks no signature).
func subShare(t *testing.T, epoch uint32, sender, recipient [32]byte, tag byte) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ss := items.SubShare{TeamID: testTeam, ItemID: testItem, V: 1, ToEpoch: epoch, Sender: sender, SenderX: 1,
		Recipient: recipient, RecipientX: 1, Sealed: bytes.Repeat([]byte{tag}, sealedSubShareSize)}
	return wire.Sign(priv, items.DomainSubShare, ss.Marshal()).Marshal()
}

// subSharesTo is sender's list for every recipient.
func subSharesTo(t *testing.T, epoch uint32, sender [32]byte, tag byte, recipients ...[32]byte) [][]byte {
	var out [][]byte
	for _, r := range recipients {
		out = append(out, subShare(t, epoch, sender, r, tag))
	}
	return out
}

// startedEpoch stores version 1 (epoch-0 records for keys 1 and 2) and
// starts epoch 1 with holders C and D.
func startedEpoch(t *testing.T, dir string, k []byte) *Store {
	t.Helper()
	s := open(t, dir, k)
	if err := s.PutVersion(version(1, []byte("w1")), 0); err != nil {
		t.Fatal(err)
	}
	if n := s.NextEpoch(testItem, 1); n != 1 {
		t.Fatalf("next epoch %d", n)
	}
	if err := s.StartEpoch(testItem, 1, 1, []byte("def-1")); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestEpochLifecycle(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := startedEpoch(t, dir, k)
	if e, def, ok := s.InProgress(testItem, 1); !ok || e != 1 || string(def) != "def-1" {
		t.Fatalf("in progress: %d %q %v", e, def, ok)
	}
	if err := s.StartEpoch(testItem, 1, 2, []byte("def-2")); !errors.Is(err, ErrExists) {
		t.Fatalf("second epoch in progress: %v", err)
	}
	if err := s.StartEpoch(testItem, 2, 1, []byte("d")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("epoch of a missing version: %v", err)
	}
	fromA := subSharesTo(t, 1, keyA, 1, keyC, keyD)
	if err := s.PutSubShares(testItem, 1, 2, keyA, fromA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("sub-shares for an epoch not in progress: %v", err)
	}
	if err := s.PutSubShares(testItem, 1, 1, keyA, fromA); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSubShares(testItem, 1, 1, keyA, fromA); err != nil {
		t.Fatalf("the same bytes again: %v", err)
	}
	if err := s.PutSubShares(testItem, 1, 1, keyA, subSharesTo(t, 1, keyA, 9, keyC, keyD)); !errors.Is(err, ErrExists) {
		t.Fatalf("a second list of one sender: %v", err)
	}
	if err := s.FreezeSenders(testItem, 1, 1, [][32]byte{keyA, keyB}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("freezing a sender without sub-shares: %v", err)
	}
	if _, err := s.SubSharesFor(testItem, 1, 1, keyC); !errors.Is(err, ErrNotFound) {
		t.Fatalf("sub-shares served before the freeze: %v", err)
	}
	fromB := subSharesTo(t, 1, keyB, 2, keyC, keyD)
	if err := s.PutSubShares(testItem, 1, 1, keyB, fromB); err != nil {
		t.Fatal(err)
	}
	if got := s.SubShareSenders(testItem, 1, 1); !reflect.DeepEqual(got, [][32]byte{keyA, keyB}) {
		t.Fatalf("senders posted %x", got)
	}
	if err := s.FreezeSenders(testItem, 1, 1, [][32]byte{keyB, keyA}); err != nil {
		t.Fatal(err)
	}
	if err := s.FreezeSenders(testItem, 1, 1, [][32]byte{keyA, keyB}); !errors.Is(err, ErrExists) {
		t.Fatalf("frozen twice: %v", err)
	}
	if got := s.Senders(testItem, 1, 1); !reflect.DeepEqual(got, [][32]byte{keyA, keyB}) {
		t.Fatalf("frozen %x", got)
	}
	if err := s.PutSubShares(testItem, 1, 1, keyC, subSharesTo(t, 1, keyC, 3, keyC, keyD)); !errors.Is(err, ErrConflict) {
		t.Fatalf("a post after the freeze: %v", err)
	}
	got, err := s.SubSharesFor(testItem, 1, 1, keyD)
	if err != nil || len(got) != 2 || !bytes.Equal(got[0], fromA[1]) || !bytes.Equal(got[1], fromB[1]) {
		t.Fatalf("sub-shares for D: %d %v", len(got), err)
	}
	if err := s.PutEpochShare(testItem, 1, 1, keyC, []byte("rec-c")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutEpochShare(testItem, 1, 1, keyC, []byte("rec-c")); err != nil {
		t.Fatalf("the same record again: %v", err)
	}
	if err := s.PutEpochShare(testItem, 1, 1, keyC, []byte("rec-x")); !errors.Is(err, ErrExists) {
		t.Fatalf("a second record: %v", err)
	}
	// An epoch in progress is never served; epoch 0 still is.
	if _, _, err := s.ShareRecord(testItem, 1, 1, keyC); !errors.Is(err, ErrNotFound) {
		t.Fatalf("record of an epoch in progress: %v", err)
	}
	if _, r, err := s.ShareRecord(testItem, 1, 0, [32]byte{1}); err != nil || string(r) != "rec-a" {
		t.Fatalf("epoch 0 record: %q %v", r, err)
	}
	if err := s.PutEpochShare(testItem, 1, 1, keyD, []byte("rec-d")); err != nil {
		t.Fatal(err)
	}
	if got := s.EpochHolders(testItem, 1, 1); !reflect.DeepEqual(got, [][32]byte{keyC, keyD}) {
		t.Fatalf("holders posted %x", got)
	}

	// Reopened halfway, the index is the same.
	s.Close()
	s = open(t, dir, k)
	if e, _, ok := s.InProgress(testItem, 1); !ok || e != 1 ||
		!reflect.DeepEqual(s.Senders(testItem, 1, 1), [][32]byte{keyA, keyB}) ||
		!reflect.DeepEqual(s.EpochHolders(testItem, 1, 1), [][32]byte{keyC, keyD}) ||
		!reflect.DeepEqual(s.SubShareSenders(testItem, 1, 1), [][32]byte{keyA, keyB}) {
		t.Fatal("index differs after reopen")
	}

	if err := s.CompleteEpoch(testItem, 1, 1); err != nil {
		t.Fatal(err)
	}
	checkComplete(t, s, dir)
	s.Close()
	s = open(t, dir, k)
	defer s.Close()
	checkComplete(t, s, dir)
	if err := s.CompleteEpoch(testItem, 1, 1); err != nil {
		t.Fatalf("completing the current epoch again: %v", err)
	}
	if n := s.NextEpoch(testItem, 1); n != 2 {
		t.Fatalf("next epoch %d", n)
	}
}

// checkComplete: epoch 1 is current; its records and def are served and
// its senders kept; the sub-shares and the epoch-0 records are gone, and
// the version (W included) is intact.
func checkComplete(t *testing.T, s *Store, dir string) {
	t.Helper()
	if e, err := s.ShareEpoch(testItem, 1); err != nil || e != 1 {
		t.Fatalf("epoch %d %v", e, err)
	}
	if _, _, ok := s.InProgress(testItem, 1); ok {
		t.Fatal("still in progress")
	}
	def, r, err := s.ShareRecord(testItem, 1, 1, keyD)
	if err != nil || string(r) != "rec-d" || string(def) != "def-1" {
		t.Fatalf("epoch 1 record %q %q %v", def, r, err)
	}
	if e, d, err := s.CurrentDef(testItem, 1); err != nil || e != 1 || string(d) != "def-1" {
		t.Fatalf("current def %d %q %v", e, d, err)
	}
	if _, _, err := s.ShareRecord(testItem, 1, 0, [32]byte{1}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("epoch 0 record after completion: %v", err)
	}
	if got := s.Senders(testItem, 1, 1); !reflect.DeepEqual(got, [][32]byte{keyA, keyB}) {
		t.Fatalf("sender metadata %x", got)
	}
	ver, err := s.GetVersion(testItem, 1)
	if err != nil || len(ver.Shares) != 0 || string(ver.W) != "w1" || !bytes.Equal(ver.Def, version(1, nil).Def) {
		t.Fatalf("version after completion: %d records, %v", len(ver.Shares), err)
	}
	for _, sender := range [][32]byte{keyA, keyB} {
		if _, err := os.Stat(s.subSharePath(testItem, 1, 1, sender)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("sub-shares kept: %v", err)
		}
	}
}

// TestEpochNumbersNeverReused: an abandoned epoch's number is burnt, also
// across a reopen, and its data is gone.
func TestEpochNumbersNeverReused(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := startedEpoch(t, dir, k)
	if err := s.PutSubShares(testItem, 1, 1, keyA, subSharesTo(t, 1, keyA, 1, keyC)); err != nil {
		t.Fatal(err)
	}
	if err := s.AbandonEpoch(testItem, 1, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.AbandonEpoch(testItem, 1, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("abandoned twice: %v", err)
	}
	if _, err := os.Stat(s.epochDir(testItem, 1, 1)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("abandoned epoch kept: %v", err)
	}
	s.Close()
	s = open(t, dir, k)
	defer s.Close()
	if n := s.NextEpoch(testItem, 1); n != 2 {
		t.Fatalf("next epoch %d after abandoning 1", n)
	}
	if err := s.StartEpoch(testItem, 1, 1, []byte("again")); !errors.Is(err, ErrConflict) {
		t.Fatalf("epoch 1 reused: %v", err)
	}
	if err := s.StartEpoch(testItem, 1, 2, []byte("def-2")); err != nil {
		t.Fatal(err)
	}
	if s.SubShareSenders(testItem, 1, 2) != nil || s.Senders(testItem, 1, 1) != nil {
		t.Fatal("the abandoned epoch's data shows in the new one")
	}
}

// fillEpoch posts A's and B's sub-shares, freezes them and stores C's
// and D's records of epoch.
func fillEpoch(t *testing.T, s *Store, epoch uint32) {
	t.Helper()
	for _, sender := range [][32]byte{keyA, keyB} {
		if err := s.PutSubShares(testItem, 1, epoch, sender, subSharesTo(t, epoch, sender, 1, keyC, keyD)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.FreezeSenders(testItem, 1, epoch, [][32]byte{keyA, keyB}); err != nil {
		t.Fatal(err)
	}
	for h, rec := range map[[32]byte]string{keyC: "rec-c", keyD: "rec-d"} {
		if err := s.PutEpochShare(testItem, 1, epoch, h, []byte(rec)); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCompleteEpochCrash: a crash before the current pointer is in place
// leaves the epoch in progress; a crash right after it leaves the epoch
// complete, and the reopened store finishes the cleanup (no sub-shares,
// no epoch-0 records, no older epoch).
func TestCompleteEpochCrash(t *testing.T) {
	for _, point := range []string{pointSync, pointRename} {
		t.Run(point, func(t *testing.T) {
			dir, k := t.TempDir(), key32(t)
			s := startedEpoch(t, dir, k)
			fillEpoch(t, s, 1)
			testHook = func(p string, _ *os.File, tmp string) error {
				if p == point && filepath.Dir(tmp) == s.epochsDir(testItem, 1) {
					return errCrash
				}
				return nil
			}
			err := s.CompleteEpoch(testItem, 1, 1)
			testHook = nil
			if !errors.Is(err, errCrash) {
				t.Fatalf("hook not reached: %v", err)
			}
			s.Close()
			s = open(t, dir, k)
			defer s.Close()
			if point == pointSync {
				if e, _, ok := s.InProgress(testItem, 1); !ok || e != 1 {
					t.Fatal("the epoch is not in progress after a crash before the pointer")
				}
				if _, _, err := s.ShareRecord(testItem, 1, 0, [32]byte{1}); err != nil {
					t.Fatalf("epoch 0 lost: %v", err)
				}
				if err := s.CompleteEpoch(testItem, 1, 1); err != nil {
					t.Fatal(err)
				}
			}
			checkComplete(t, s, dir)

			// A later epoch's completion drops epoch 1's directory.
			if err := s.StartEpoch(testItem, 1, 2, []byte("def-2")); err != nil {
				t.Fatal(err)
			}
			fillEpoch(t, s, 2)
			if err := s.CompleteEpoch(testItem, 1, 2); err != nil {
				t.Fatal(err)
			}
			// Epoch 1 keeps only its def and senders (ruling: complete
			// grants of epoch 1 stay checkable); its records are gone.
			for _, h := range [][32]byte{keyC, keyD} {
				if _, err := os.Stat(s.recordPath(testItem, 1, 1, h)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("epoch 1 record kept after epoch 2 completed: %v", err)
				}
			}
			if _, _, err := s.ShareRecord(testItem, 1, 1, keyC); !errors.Is(err, ErrNotFound) {
				t.Fatalf("epoch 1 record served: %v", err)
			}
			if d, err := s.EpochDef(testItem, 1, 1); err != nil || string(d) != "def-1" {
				t.Fatalf("epoch 1 def %q %v", d, err)
			}
			if got := s.Senders(testItem, 1, 1); !reflect.DeepEqual(got, [][32]byte{keyA, keyB}) {
				t.Fatalf("epoch 1 senders %x", got)
			}
			for e, want := range map[uint32]string{0: string(version(1, nil).Def), 2: "def-2"} {
				if d, err := s.EpochDef(testItem, 1, e); err != nil || string(d) != want {
					t.Fatalf("epoch %d def %q %v", e, d, err)
				}
			}
			if _, err := s.EpochDef(testItem, 1, 3); !errors.Is(err, ErrNotFound) {
				t.Fatalf("future epoch def: %v", err)
			}
			if err := s.StartEpoch(testItem, 1, 3, []byte("def-3")); err != nil {
				t.Fatal(err)
			}
			if _, err := s.EpochDef(testItem, 1, 3); !errors.Is(err, ErrNotFound) {
				t.Fatalf("def of an epoch in progress: %v", err)
			}
			if err := s.AbandonEpoch(testItem, 1, 3); err != nil {
				t.Fatal(err)
			}
			s.Close()
			s = open(t, dir, k)
			defer s.Close()
			if d, err := s.EpochDef(testItem, 1, 1); err != nil || string(d) != "def-1" {
				t.Fatalf("epoch 1 def after reopen %q %v", d, err)
			}
			if _, err := s.EpochDef(testItem, 1, 3); !errors.Is(err, ErrNotFound) {
				t.Fatalf("abandoned epoch def: %v", err)
			}
		})
	}
}

// TestStartEpochCrash: a crash after the next-epoch counter and before the
// def burns the number and leaves nothing in progress.
func TestStartEpochCrash(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := open(t, dir, k)
	if err := s.PutVersion(version(1, []byte("w1")), 0); err != nil {
		t.Fatal(err)
	}
	testHook = func(p string, _ *os.File, tmp string) error {
		if p == pointSync && filepath.Base(filepath.Dir(tmp)) == "e-"+num(1) {
			return errCrash
		}
		return nil
	}
	err := s.StartEpoch(testItem, 1, 1, []byte("def-1"))
	testHook = nil
	if !errors.Is(err, errCrash) {
		t.Fatalf("hook not reached: %v", err)
	}
	s.Close()
	s = open(t, dir, k)
	defer s.Close()
	if _, _, ok := s.InProgress(testItem, 1); ok {
		t.Fatal("an epoch without its def is in progress")
	}
	if n := s.NextEpoch(testItem, 1); n != 2 {
		t.Fatalf("next epoch %d", n)
	}
	if _, err := os.Stat(s.epochDir(testItem, 1, 1)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the half-started epoch's directory is kept: %v", err)
	}
}

// completeEpochs completes epochs 1 to last of version 1 in turn, each
// with senders A and B and holders C and D.
func completeEpochs(t *testing.T, s *Store, last uint32) {
	t.Helper()
	for e := uint32(1); e <= last; e++ {
		if e > 1 {
			if err := s.StartEpoch(testItem, 1, e, []byte(fmt.Sprintf("def-%d", e))); err != nil {
				t.Fatal(err)
			}
		}
		fillEpoch(t, s, e)
		if err := s.CompleteEpoch(testItem, 1, e); err != nil {
			t.Fatal(err)
		}
	}
}

// checkOnlyCurrent: epoch cur's records are served and its sub-shares are
// gone; every older epoch (0 included) serves no record and keeps only
// its def and senders; the version file holds no epoch-0 record.
func checkOnlyCurrent(t *testing.T, s *Store, cur uint32) {
	t.Helper()
	for _, sender := range [][32]byte{keyA, keyB} {
		if _, err := os.Stat(s.subSharePath(testItem, 1, cur, sender)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("epoch %d sub-shares kept: %v", cur, err)
		}
	}
	if _, r, err := s.ShareRecord(testItem, 1, cur, keyD); err != nil || string(r) != "rec-d" {
		t.Fatalf("epoch %d record %q %v", cur, r, err)
	}
	for e := uint32(0); e < cur; e++ {
		if _, _, err := s.ShareRecord(testItem, 1, e, keyC); !errors.Is(err, ErrNotFound) {
			t.Fatalf("epoch %d record served: %v", e, err)
		}
		if _, err := s.EpochDef(testItem, 1, e); err != nil {
			t.Fatalf("epoch %d def: %v", e, err)
		}
		if e == 0 {
			continue
		}
		fs, err := names(s.epochDir(testItem, 1, e))
		if err != nil || !reflect.DeepEqual(fs, []string{"def", "senders"}) {
			t.Fatalf("epoch %d keeps %v (%v)", e, fs, err)
		}
		if got := s.Senders(testItem, 1, e); !reflect.DeepEqual(got, [][32]byte{keyA, keyB}) {
			t.Fatalf("epoch %d senders %x", e, got)
		}
	}
	if ver, err := s.GetVersion(testItem, 1); err != nil || len(ver.Shares) != 0 || len(ver.Def) == 0 {
		t.Fatalf("version: %d epoch-0 records, %v", len(ver.Shares), err)
	}
}

// TestCleanupAcrossEpochs: after epochs 1, 2 and 3 complete in turn, only
// epoch 3's records are served and every older epoch keeps only its def
// and senders, also after a reopen. Keeping an older epoch's def must not
// stop the cleanup of the others.
func TestCleanupAcrossEpochs(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := startedEpoch(t, dir, k)
	defer func() { s.Close() }() // the store open at the end
	completeEpochs(t, s, 3)
	checkOnlyCurrent(t, s, 3)
	s.Close()
	s = open(t, dir, k)
	checkOnlyCurrent(t, s, 3)
}

// TestOpenHealsCleanup: a store left with old share material on disk (as
// an interrupted or faulty cleanup leaves it: the current epoch's
// sub-shares, older epochs' records and sub-shares, and the epoch-0
// records in the version file) is cleaned by Open.
func TestOpenHealsCleanup(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := startedEpoch(t, dir, k)
	defer func() { s.Close() }()
	completeEpochs(t, s, 3)
	for e := uint32(1); e <= 3; e++ {
		for _, f := range []string{s.subSharePath(testItem, 1, e, keyA), s.recordPath(testItem, 1, e, keyC)} {
			if e == 3 && f == s.recordPath(testItem, 1, e, keyC) {
				continue // the current epoch's records stay
			}
			if err := writeAtomic(f, []byte("stale")); err != nil {
				t.Fatal(err)
			}
		}
	}
	s.mu.Lock()
	ver, sw, err := s.readVersionLocked(testItem, 1)
	if err == nil {
		ver.Shares = version(1, nil).Shares
		err = writeAtomic(s.versionPath(testItem, 1), encodeVersionFile(ver, sw))
	}
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, k)
	checkOnlyCurrent(t, s, 3)
}

// TestDecodeSubSharesStrict (final review, T7 m-4): a stored sub-share
// list holds 1 to MaxShares signed sub-shares, none of them empty.
func TestDecodeSubSharesStrict(t *testing.T) {
	if l, err := decodeSubShares(encodeSubShares([][]byte{{1, 2}, {3}})); err != nil || len(l) != 2 {
		t.Fatalf("a good list: %v %v", l, err)
	}
	for name, l := range map[string][][]byte{
		"none":        nil,
		"empty entry": {{1}, {}},
		"only empty":  {{}},
	} {
		if _, err := decodeSubShares(encodeSubShares(l)); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
