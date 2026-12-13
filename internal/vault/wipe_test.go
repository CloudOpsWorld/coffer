package vault

import (
	"errors"
	"io"
	"testing"
	"time"

	"coffer/internal/hw/soft"
)

// secretsGone reports, under the secret lock only, whether v's key buffer
// is all zero and its decrypted state dropped.
func secretsGone(v *Vault) bool {
	v.sec.Lock()
	defer v.sec.Unlock()
	for _, b := range v.keys {
		if b != 0 {
			return false
		}
	}
	return v.wiped && v.items == nil && v.oldLogKeys == nil && !v.hasKEK && !v.hasPrevLog
}

// stallOnDisk makes Save's on-disk check block (a stalled filesystem)
// until release is closed; entered is closed once it blocks.
func stallOnDisk(t *testing.T) (entered, release chan struct{}) {
	t.Helper()
	entered, release = make(chan struct{}), make(chan struct{})
	real := openOnDisk
	openOnDisk = func(p string) (io.ReadCloser, error) {
		close(entered)
		<-release
		return real(p)
	}
	t.Cleanup(func() { openOnDisk = real })
	return entered, release
}

// Wipe never waits for a Save that is stuck in file I/O: the key buffer is
// zero and the decrypted items are gone when it returns, and the stuck
// Save then fails closed (it never seals with wiped keys).
func TestWipeDuringStalledSave(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, rk := e.create(t)
	rk.Wipe()
	if err := v.Put(tokenItem("a"), tokenValue("s3cret")); err != nil {
		t.Fatal(err)
	}
	entered, release := stallOnDisk(t)
	saved := make(chan error, 1)
	go func() { saved <- v.Save() }()
	<-entered
	wiped := make(chan struct{})
	go func() { v.Wipe(); close(wiped) }()
	select {
	case <-wiped:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("Wipe waited for a Save stuck in file I/O")
	}
	if !secretsGone(v) {
		t.Fatal("secrets still in memory after Wipe")
	}
	if !v.Wiped() {
		t.Fatal("Wiped() = false after Wipe")
	}
	close(release)
	if err := <-saved; !errors.Is(err, ErrClosed) {
		t.Fatalf("stuck Save after Wipe = %v, want ErrClosed", err)
	}
	if _, err := v.Get("a"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Get after Wipe = %v, want ErrClosed", err)
	}
	if k := v.LogKey(); k != nil {
		t.Fatal("LogKey after Wipe returned a key")
	}
	v.Close() // still works after a Wipe
}

// A Save that has sealed its body before the Wipe still writes it (the
// ciphertext holds no plaintext); the wipe does not wait for that write.
func TestWipeDuringStalledWrite(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, rk := e.create(t)
	rk.Wipe()
	entered, release := make(chan struct{}), make(chan struct{})
	real := writeAtomic
	writeAtomic = func(p string, b []byte) error {
		close(entered)
		<-release
		return real(p, b)
	}
	t.Cleanup(func() { writeAtomic = real })
	saved := make(chan error, 1)
	go func() { saved <- v.Save() }()
	<-entered
	wiped := make(chan struct{})
	go func() { v.Wipe(); close(wiped) }()
	select {
	case <-wiped:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("Wipe waited for a Save stuck in its write")
	}
	if !secretsGone(v) {
		t.Fatal("secrets still in memory after Wipe")
	}
	close(release)
	if err := <-saved; err != nil {
		t.Fatalf("Save sealed before the Wipe = %v", err)
	}
	v.Close()
	if _, err := Open(e.path, pass, e.be, e.ctr); err != nil {
		t.Fatalf("the file written after the Wipe does not open: %v", err)
	}
}
