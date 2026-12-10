package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var (
	key1 = bytes.Repeat([]byte{1}, 32)
	key2 = bytes.Repeat([]byte{2}, 32)
	key3 = bytes.Repeat([]byte{3}, 32)
)

func ev(kind string) Event {
	return Event{Kind: kind, Item: "github", ItemID: "id1", Requester: "ssh", PID: 42, Decision: "allow", Method: "touch"}
}

func newLog(t *testing.T) (*Log, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, p
}

func lines(t *testing.T, p string) []string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func writeLines(t *testing.T, p string, ls []string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(strings.Join(ls, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fill(t *testing.T, l *Log, n int) (uint64, []byte) {
	t.Helper()
	var seq uint64
	var mac []byte
	var err error
	for i := 0; i < n; i++ {
		if seq, mac, err = l.Append(key1, ev("reveal")); err != nil {
			t.Fatal(err)
		}
	}
	return seq, mac
}

func wantTampered(t *testing.T, err error, seq uint64) {
	t.Helper()
	if !errors.Is(err, ErrTampered) {
		t.Fatalf("err = %v, want ErrTampered", err)
	}
	var te *TamperError
	if !errors.As(err, &te) || te.Seq != seq {
		t.Fatalf("err = %v, want tamper at seq %d", err, seq)
	}
}

func TestAppendVerify(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 5)
	if seq != 5 || len(mac) != 32 {
		t.Fatalf("seq=%d mac=%d", seq, len(mac))
	}
	if err := Verify(p, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
	// reopen continues the chain
	l.Close()
	l2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	seq, mac, err = l2.Append(key1, ev("lock"))
	if err != nil || seq != 6 {
		t.Fatalf("seq=%d err=%v", seq, err)
	}
	if err := Verify(p, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, [][]byte{key2}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("wrong key: %v", err)
	}
}

func TestEditMiddleDetected(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 5)
	ls := lines(t, p)
	ls[2] = strings.Replace(ls[2], `"allow"`, `"deny"`, 1)
	writeLines(t, p, ls)
	wantTampered(t, Verify(p, [][]byte{key1}, seq, mac), 3)
}

func TestTruncateTailDetected(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 5)
	ls := lines(t, p)
	writeLines(t, p, ls[:4])
	err := Verify(p, [][]byte{key1}, seq, mac)
	if !errors.Is(err, ErrTampered) {
		t.Fatalf("err = %v", err)
	}
	writeLines(t, p, nil)
	if err := Verify(p, [][]byte{key1}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("empty: %v", err)
	}
	os.Remove(p)
	if err := Verify(p, [][]byte{key1}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("missing: %v", err)
	}
}

func TestRebuiltChainWithoutKeyDetected(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 5)
	// attacker rebuilds the whole log with a key they guessed
	p2 := filepath.Join(t.TempDir(), "forged.log")
	f, err := Open(p2)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := 0; i < 5; i++ {
		if _, _, err = f.Append(key2, ev("reveal")); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(p2)
	os.WriteFile(p, b, 0o600)
	if err := Verify(p, [][]byte{key1}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("err = %v", err)
	}
	// rebuilt with unkeyed SHA chain only
	p3 := filepath.Join(t.TempDir(), "unkeyed.log")
	u, _ := Open(p3)
	defer u.Close()
	for i := 0; i < 5; i++ {
		if err := u.AppendLocked(ev("reveal")); err != nil {
			t.Fatal(err)
		}
	}
	b, _ = os.ReadFile(p3)
	os.WriteFile(p, b, 0o600)
	if err := Verify(p, [][]byte{key1}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("unkeyed rebuild: %v", err)
	}
}

func TestLockedEventsSealed(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 1)
	if err := l.AppendLocked(ev("unlock-failed")); err != nil {
		t.Fatal(err)
	}
	if err := l.AppendLocked(ev("unlock-failed")); err != nil {
		t.Fatal(err)
	}
	// before sealing, the anchored prefix still verifies
	if err := Verify(p, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
	seq, mac, err := l.Seal(key1)
	if err != nil {
		t.Fatal(err)
	}
	if seq != 4 {
		t.Fatalf("seal seq = %d, want 4", seq)
	}
	if err := Verify(p, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
	ls := lines(t, p)
	if len(ls) != 4 || strings.Count(strings.Join(ls, "\n"), `"unlock-failed"`) != 2 {
		t.Fatalf("log = %v", ls)
	}
	// editing a sealed unkeyed event is caught
	ls[1] = strings.Replace(ls[1], `"allow"`, `"deny"`, 1)
	writeLines(t, p, ls)
	wantTampered(t, Verify(p, [][]byte{key1}, seq, mac), 2)
	// Seal with nothing pending is a no-op returning the head
	l2, p2 := newLog(t)
	s1, m1 := fill(t, l2, 2)
	s2, m2, err := l2.Seal(key1)
	if err != nil || s1 != s2 || !bytes.Equal(m1, m2) {
		t.Fatalf("idle seal: %d %d %v", s1, s2, err)
	}
	_ = p2
}

func TestNoSecretFieldInEvent(t *testing.T) {
	rt := reflect.TypeOf(Event{})
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		if f.Type.Kind() == reflect.Slice || f.Type.Kind() == reflect.Array {
			t.Fatalf("Event.%s is a %s", f.Name, f.Type)
		}
	}
}

func rotatedLog(t *testing.T) (string, uint64, []byte) {
	l, p := newLog(t)
	fill(t, l, 2)
	if _, _, err := l.RotateKey(key1, key2); err != nil {
		t.Fatal(err)
	}
	var seq uint64
	var mac []byte
	var err error
	for i := 0; i < 2; i++ {
		if seq, mac, err = l.Append(key2, ev("rekey")); err != nil {
			t.Fatal(err)
		}
	}
	return p, seq, mac
}

func TestVerifyAcrossRotation(t *testing.T) {
	p, seq, mac := rotatedLog(t)
	if seq != 5 {
		t.Fatalf("seq = %d", seq)
	}
	if err := Verify(p, [][]byte{key1, key2}, seq, mac); err != nil {
		t.Fatal(err)
	}
	// second rotation
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, _, err := l.RotateKey(key2, key3); err != nil {
		t.Fatal(err)
	}
	seq, mac, err = l.Append(key3, ev("lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, [][]byte{key1, key2, key3}, seq, mac); err != nil {
		t.Fatal(err)
	}
	// the entry commits to the new key, never contains it
	b, _ := os.ReadFile(p)
	if bytes.Contains(b, key2) || strings.Contains(string(b), "0202020202") {
		t.Fatal("raw key in log")
	}
	// a rotation that commits to a different key than the one supplied fails
	if err := Verify(p, [][]byte{key1, key3, key3}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("wrong commit: %v", err)
	}
}

func TestRotationEntryWithoutOldKeyFails(t *testing.T) {
	p, seq, mac := rotatedLog(t)
	// only the current key: the old-key MACs (and the rotation entry) cannot verify
	if err := Verify(p, [][]byte{key2}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("err = %v", err)
	}
	// old key only: rotation has no successor key
	err := Verify(p, [][]byte{key1}, 0, nil)
	wantTampered(t, err, 3)
	// a rotation entry MAC'd under the new key (not the old) is rejected
	l, p2 := newLog(t)
	fill(t, l, 1)
	if _, _, err := l.RotateKey(key2, key2); err != nil { // wrong "old" key
		t.Fatal(err)
	}
	wantTampered(t, Verify(p2, [][]byte{key1, key2}, 0, nil), 2)
}
