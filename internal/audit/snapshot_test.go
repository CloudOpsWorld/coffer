package audit

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// A snapshot reads only its prefix; entries appended later are not read
// and the prefix verifies against the head of its time.
func TestSnapshotReadsPrefix(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	key := make([]byte, 32)
	l, err := Open(p, []byte("vault"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	hs, hm, err := l.Append(key, Event{Kind: KindReveal, Item: "a", ItemID: "id1"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := OpenSnapshot(p)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	if _, _, err := l.Append(key, Event{Kind: KindReveal, Item: "a", ItemID: "id1"}); err != nil {
		t.Fatal(err)
	}
	rep, err := snap.VerifyReport([]byte("vault"), [][]byte{key}, hs, hm, nil)
	if err != nil || rep.Entries != 1 {
		t.Fatalf("snapshot verify: %+v, %v", rep, err)
	}
	h, err := snap.ItemHistory([]byte("vault"), [][]byte{key}, hs, hm, "id1", time.Time{}, 0, nil)
	n := 0
	for _, r := range h.Records {
		if r.Event != nil {
			n++
		}
	}
	if err != nil || n != 1 {
		t.Fatalf("snapshot history: %d events (want 1): %+v, %v", n, h, err)
	}
}

// A stop error ends a snapshot read at its next read, with that error.
func TestSnapshotStops(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	key := make([]byte, 32)
	l, err := Open(p, []byte("vault"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	hs, hm, err := l.Append(key, Event{Kind: KindReveal, Item: "a", ItemID: "id1"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := OpenSnapshot(p)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	errStop := errors.New("stopped")
	stop := func() error { return errStop }
	if _, err := snap.VerifyReport([]byte("vault"), [][]byte{key}, hs, hm, stop); !errors.Is(err, errStop) {
		t.Fatalf("verify = %v, want the stop error", err)
	}
	if _, err := snap.ItemHistory([]byte("vault"), [][]byte{key}, hs, hm, "id1", time.Time{}, 0, stop); !errors.Is(err, errStop) {
		t.Fatalf("history = %v, want the stop error", err)
	}
	// A missing log: an empty snapshot, empty with no head, tampered with one.
	empty, err := OpenSnapshot(filepath.Join(dir, "none.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	if _, err := empty.VerifyReport([]byte("vault"), [][]byte{key}, 0, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := empty.VerifyReport([]byte("vault"), [][]byte{key}, hs, hm, nil); !errors.Is(err, ErrTampered) {
		t.Fatalf("missing log with a head = %v", err)
	}
}

// A stopped Open, Seal or Quarantine returns the stop error, never
// ErrTampered (a stopped read must never lead to a quarantine), and a
// stopped Quarantine moves nothing.
func TestOpenSealQuarantineStop(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	key := make([]byte, 32)
	l, err := Open(p, []byte("vault"))
	if err != nil {
		t.Fatal(err)
	}
	hs, hm, err := l.Append(key, Event{Kind: KindReveal, Item: "a", ItemID: "id1"})
	l.Close()
	if err != nil {
		t.Fatal(err)
	}
	errStop := errors.New("stopped")
	stopNow := false
	stop := func() error {
		if stopNow {
			return errStop
		}
		return nil
	}
	l, err = OpenStop(p, []byte("vault"), stop)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	stopNow = true
	if _, _, err := l.Seal([][]byte{key}, hs, hm); !errors.Is(err, errStop) || errors.Is(err, ErrTampered) {
		t.Fatalf("stopped Seal = %v", err)
	}
	if _, err := OpenStop(p, []byte("vault"), stop); !errors.Is(err, errStop) || errors.Is(err, ErrTampered) {
		t.Fatalf("stopped Open = %v", err)
	}
	if _, err := QuarantineStop(p, stop); !errors.Is(err, errStop) {
		t.Fatalf("stopped Quarantine = %v", err)
	}
	if sides, err := SideLogs(p); err != nil || len(sides) != 0 {
		t.Fatalf("a stopped Quarantine moved the log: %v, %v", sides, err)
	}
	stopNow = false
	if _, _, err := l.Seal([][]byte{key}, hs, hm); err != nil {
		t.Fatalf("Seal: %v", err)
	}
}
