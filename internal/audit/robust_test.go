package audit

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

// A-05: one oversized entry (a 200 KB item name of '<', six bytes each
// once JSON-escaped) must not make the log unreadable.
func TestLongFieldsAreCapped(t *testing.T) {
	l, p := newLog(t)
	long := strings.Repeat("<", 200000)
	seq, mac, err := l.Append(key1, Event{Kind: KindDenied, Item: long, Method: strings.Repeat("é", 10000)})
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	l2, err := Open(p, vid)
	if err != nil {
		t.Fatalf("reopen after a long entry: %v", err)
	}
	l2.Close()
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	b, _ := os.ReadFile(p)
	if len(b) > 64<<10 {
		t.Fatalf("entry is %d bytes", len(b))
	}
	evs := entries(t, p)
	e := evs[0]
	if !strings.HasSuffix(e.Item, truncMark) || len(e.Item) > maxField+len(truncMark) {
		t.Fatalf("item not capped and marked: %d bytes, suffix %q", len(e.Item), e.Item[len(e.Item)-20:])
	}
	if !utf8.ValidString(e.Method) || !strings.HasSuffix(e.Method, truncMark) {
		t.Fatal("method not capped on a rune boundary")
	}
}

// A-06: a failed write leaves no partial or unaccounted entry behind: the
// file is cut back, the next entry chains correctly, and the log verifies.
func TestFailedWriteIsRolledBack(t *testing.T) {
	l, p := newLog(t)
	if _, _, err := l.Append(key1, ev(KindUnlock)); err != nil {
		t.Fatal(err)
	}
	defer func() { syncFile = (*os.File).Sync }()
	syncFile = func(*os.File) error { return errors.New("EIO") }
	if _, _, err := l.Append(key1, ev(KindReveal)); err == nil {
		t.Fatal("Append succeeded with a failing fsync")
	}
	syncFile = (*os.File).Sync
	seq, mac, err := l.Append(key1, ev(KindLock))
	if err != nil {
		t.Fatal(err)
	}
	if seq != 2 {
		t.Fatalf("seq %d after a rolled-back write, want 2", seq)
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// A-06: if the file cannot be cut back, the Log refuses further appends
// rather than chain onto bytes it does not account for.
func TestFailedRollbackBreaksLog(t *testing.T) {
	l, _ := newLog(t)
	defer func() { syncFile, truncateFile = (*os.File).Sync, os.Truncate }()
	syncFile = func(*os.File) error { return errors.New("EIO") }
	truncateFile = func(string, int64) error { return errors.New("EIO") }
	if _, _, err := l.Append(key1, ev(KindReveal)); err == nil {
		t.Fatal("Append succeeded with a failing fsync")
	}
	syncFile, truncateFile = (*os.File).Sync, os.Truncate
	if _, _, err := l.Append(key1, ev(KindLock)); err == nil {
		t.Fatal("Append on a broken log succeeded")
	}
	if err := l.AppendLocked(lockedEv(KindLock)); err == nil {
		t.Fatal("AppendLocked on a broken log succeeded")
	}
}

// A-07: a log with no keyed entry yet (not rebased) starts on keys[0], so
// Seal refuses to start one under a vault holding retired keys it cannot
// hand over through (more than one rotation behind); the caller
// quarantines and rebases, which names the key, and the result verifies.
func TestFreshLogWithRetiredKeys(t *testing.T) {
	keys := [][]byte{key1, key2, key3}
	l, p := newLog(t)
	if _, _, err := l.Seal(keys, 0, nil); !errors.Is(err, ErrTampered) {
		t.Fatalf("Seal on a fresh log with 3 keys = %v, want ErrTampered", err)
	}
	if b, _ := os.ReadFile(p); len(b) != 0 {
		t.Fatal("refused Seal wrote")
	}
	l.Close()
	if _, err := Quarantine(p); err != nil {
		t.Fatal(err)
	}
	l, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, _, err := l.Rebase(keys, 0, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Seal(keys, 0, nil); err != nil {
		t.Fatal(err)
	}
	seq, mac, err := l.Append(key3, ev(KindUnlock))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, keys, seq, mac); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	// Two keys (a pending rotation) still start a fresh log: the hand-off
	// entry under the old key, then the new one.
	l2, p2 := newLog(t)
	seq, mac, err = l2.Seal([][]byte{key1, key2}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(p2, vid, [][]byte{key1, key2}, seq, mac); err != nil {
		t.Fatal(err)
	}
}

func entries(t *testing.T, p string) []Event {
	t.Helper()
	var out []Event
	for _, ln := range lines(t, p) {
		var e Event
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}
