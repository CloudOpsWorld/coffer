package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// bigLog writes a file of n bytes at p (no newline: a whole-file read of
// it would have to read every byte).
func bigLog(t *testing.T, p string, n int) {
	t.Helper()
	if err := os.WriteFile(p, bytes.Repeat([]byte("x"), n), 0o600); err != nil {
		t.Fatal(err)
	}
}

// OpenFresh refuses a log over MaxFreshLog by its size, before reading it.
func TestOpenFreshCapped(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	bigLog(t, p, MaxFreshLog+1)
	if _, err := OpenFresh(p, nil); !errors.Is(err, ErrFreshLogTooLarge) {
		t.Fatalf("OpenFresh on a large file = %v, want ErrFreshLogTooLarge", err)
	}
	// A small fresh log opens and seals, rebases as usual.
	q := filepath.Join(dir, "q.log")
	if err := os.WriteFile(q, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Quarantine(q); err != nil {
		t.Fatal(err)
	}
	l, err := OpenFresh(q, []byte("vault"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	key := make([]byte, 32)
	if _, _, err := l.Rebase([][]byte{key}, 0, nil); err != nil {
		t.Fatal(err)
	}
}

// A file put at the log path right after Quarantine's move is not read
// beyond MaxFreshLog: Quarantine fails with ErrFreshLogTooLarge.
func TestQuarantineFreshLogCapped(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(p, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	real := renameLog
	renameLog = func(o, n string) error {
		if err := real(o, n); err != nil {
			return err
		}
		bigLog(t, o, MaxFreshLog+1)
		return nil
	}
	t.Cleanup(func() { renameLog = real })
	if _, err := Quarantine(p); !errors.Is(err, ErrFreshLogTooLarge) {
		t.Fatalf("Quarantine with a large file planted = %v, want ErrFreshLogTooLarge", err)
	}
}

// A fresh log that grows past the cap after it was opened is refused by
// Seal and Rebase too (their reads are capped as well).
func TestFreshLogSealCapped(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(p, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Quarantine(p); err != nil {
		t.Fatal(err)
	}
	l, err := OpenFresh(p, []byte("vault"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(strings.Repeat("y", MaxFreshLog))
	f.Close()
	key := make([]byte, 32)
	if _, _, err := l.Rebase([][]byte{key}, 0, nil); !errors.Is(err, ErrFreshLogTooLarge) {
		t.Fatalf("Rebase of a grown fresh log = %v", err)
	}
	if _, _, err := l.Seal([][]byte{key}, 0, nil); !errors.Is(err, ErrFreshLogTooLarge) {
		t.Fatalf("Seal of a grown fresh log = %v", err)
	}
}

// A tail-only Log writes no keyed entry (it has no vault id, and was not
// checked).
func TestOpenTailNoKeyed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	l, err := OpenTail(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	key := make([]byte, 32)
	if _, _, err := l.Append(key, Event{Kind: KindLock}); err == nil {
		t.Fatal("tail-only Log appended a keyed entry")
	}
	if _, _, err := l.RotateKey(key, key); err == nil {
		t.Fatal("tail-only Log rotated the key")
	}
}

// OpenTail on a log larger than its read window, with a last line over
// maxLine, and with a malformed last line.
func TestOpenTailEdges(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	// Larger than the window: many entries, then OpenTail continues.
	p := filepath.Join(dir, "big.log")
	l, err := Open(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	pad := strings.Repeat("p", maxField)
	for i := 0; i < 300; i++ { // ~1.3 MiB
		if err := l.AppendLocked(Event{Kind: KindLock, Method: pad}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	if fi, _ := os.Stat(p); fi.Size() <= maxLine {
		t.Fatalf("log only %d bytes", fi.Size())
	}
	tl, err := OpenTail(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tl.AppendLocked(Event{Kind: KindLock}); err != nil {
		t.Fatal(err)
	}
	tl.Close()
	if err := Verify(p, nil, [][]byte{key}, 0, nil); err != nil {
		t.Fatalf("verify after tail append to a large log: %v", err)
	}
	// A last line over maxLine.
	q := filepath.Join(dir, "long.log")
	if err := os.WriteFile(q, append(bytes.Repeat([]byte("z"), maxLine+10), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenTail(q, nil); err == nil {
		t.Fatal("OpenTail accepted a last line over maxLine")
	}
	// A malformed last line.
	if err := os.WriteFile(q, []byte("{\"kind\":\"lock\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenTail(q, nil); !errors.Is(err, ErrTampered) {
		t.Fatalf("OpenTail on a non-canonical last line = %v", err)
	}
}
