package vault

import (
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"coffer/internal/hw/soft"
)

// endless is a never-ending, slow file: what a FIFO, a device or a huge
// file at the vault path looks like to a reader that reads until EOF.
type endless struct{ read *int64 }

func (r endless) Read(p []byte) (int, error) {
	time.Sleep(time.Millisecond)
	clear(p)
	*r.read += int64(len(p))
	return len(p), nil
}
func (endless) Close() error { return nil }

// Save's on-disk check reads only the prefix and header of the file at the
// vault path, so whatever is there (a FIFO, a huge file) cannot hold a
// Save (and so an agent lock, which saves its audit head) for long.
func TestSaveOnDiskCheckBounded(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, rk := e.create(t)
	rk.Wipe()
	defer v.Close()
	var read int64
	real := openOnDisk
	openOnDisk = func(string) (io.ReadCloser, error) { return endless{&read}, nil }
	t.Cleanup(func() { openOnDisk = real })
	done := make(chan error, 1)
	go func() { done <- v.Save() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Save: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Save kept reading the file at the vault path (%d bytes so far)", read)
	}
	if read > int64(prefixLen+maxHeaderLen+4) {
		t.Fatalf("Save read %d bytes of the file at the vault path", read)
	}
}

// A non-regular file at the vault path fails Save (fail closed) instead of
// being read or replaced.
func TestSaveRefusesNonRegularVaultPath(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, rk := e.create(t)
	rk.Wipe()
	defer v.Close()
	if err := os.Remove(e.path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(e.path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Save with a directory at the vault path = %v", err)
	}
}
