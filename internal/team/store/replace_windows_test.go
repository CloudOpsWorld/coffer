//go:build windows

package store

import (
	"bytes"
	"path/filepath"
	"testing"
)

// TestReadDuringReplace: a reader of a store file never fails while a
// writer replaces it. On Windows MoveFileEx's replace opens the target
// exclusively for a moment, and an open then fails with a sharing
// violation: coffer-server witness-code read the knock file during the
// server's first knock rotation that way (TestWitnessCommands, windows CI).
func TestReadDuringReplace(t *testing.T) {
	p := filepath.Join(t.TempDir(), "knock")
	a, b := bytes.Repeat([]byte{'a'}, 512), bytes.Repeat([]byte{'b'}, 512)
	if err := writeAtomic(p, a); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			d := a
			if i%2 == 1 {
				d = b
			}
			if err := writeAtomic(p, d); err != nil {
				done <- err
				return
			}
		}
	}()
	for i := 0; i < 3000; i++ {
		got, err := readFile(p, 4096)
		if err != nil {
			close(stop)
			<-done
			t.Fatalf("read %d during a replace: %v", i, err)
		}
		if !bytes.Equal(got, a) && !bytes.Equal(got, b) {
			close(stop)
			<-done
			t.Fatalf("read %d: torn contents", i)
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatalf("writer: %v", err)
	}
}
