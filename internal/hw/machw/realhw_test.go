//go:build darwin && cgo && realhw

// Not yet compiled or run — see scripts/mac-test.sh. (Written on a machine
// without a macOS SDK; run that script on a Mac before relying on it.)

package machw

// Real Secure Enclave / LocalAuthentication / Keychain tests. They raise
// Touch ID or password dialogs, so they run only with build tag realhw AND
// COFFER_REAL_HW=1, with the user at the Mac (global constraints, R21).
// Every key or item they create carries a test name (coffer-vault-test-…,
// coffer-counter-test-…) and is deleted in t.Cleanup, failure paths
// included. They never touch the real "coffer-counter" item.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"coffer/internal/hw"
)

func needRealHW(t *testing.T) {
	t.Helper()
	if os.Getenv("COFFER_REAL_HW") != "1" {
		t.Skip("set COFFER_REAL_HW=1 (and be at the Mac) to run real Secure Enclave / Touch ID tests")
	}
}

// TestSERoundTrip — prompts: 2 (approve both) + none after Delete.
func TestSERoundTrip(t *testing.T) {
	needRealHW(t)
	t.Logf("MACHW_MODE=%s", Mode())
	t.Logf("MACHW_SE_AVAILABLE=%v", SecureEnclaveAvailable())
	b := newSecureEnclave(VaultKeyPrefix + "test-")
	id := make([]byte, vaultIDLen)
	rand.Read(id)
	// Test-only: a peer point whose scalar the test knows, so it can
	// check the SE's ECDH. Production Enroll uses newPeerPoint (no scalar).
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := b.enroll(id, eph.PublicKey().Bytes())
	if errors.Is(err, errMissingEntitlement) {
		t.Logf("MACHW_PERSISTENT_SE=refused (%v); continuing with a process-lifetime SE key", err)
		b.allowEphemeral = true
		h, err = b.enroll(id, eph.PublicKey().Bytes())
	} else if err == nil {
		t.Log("MACHW_PERSISTENT_SE=ok")
	}
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	t.Logf("handle %s", h)
	deleted := false
	t.Cleanup(func() {
		if deleted {
			return
		}
		if err := b.Delete(h); err != nil {
			t.Errorf("LEFTOVER: Secure Enclave key %s not deleted: %v (Keychain Access cannot show SE keys; delete with a SecItemDelete on that tag)", h, err)
		}
	})
	ph, err := parseHandle(h, b.prefix)
	if err != nil {
		t.Fatalf("own handle does not parse: %v", err)
	}
	// Expected secret from the software side: ECDH(eph, SE public key).
	sePub, err := eph.Curve().NewPublicKey(ph.sePub)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := eph.ECDH(sePub)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hkdf.Key(sha256.New, raw, id, secretInfo, 32)
	if err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	for i := 1; i <= 2; i++ {
		t.Logf("PROMPT %d/2: approve 'coffer: unlock test vault %d for realhw test' with Touch ID or your password", i, i)
		s, err := b.Secret(h, hw.Prompt{Reason: "unlock", Item: "test vault " + string(rune('0'+i)), Requester: "realhw test"})
		if err != nil {
			t.Fatalf("Secret %d: %v", i, err)
		}
		got = append(got, s)
	}
	if !bytes.Equal(got[0], got[1]) || !bytes.Equal(got[0], want) {
		t.Fatalf("SE ECDH secret mismatch: %x / %x, want %x", got[0], got[1], want)
	}
	if err := b.Delete(h); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	deleted = true
	if _, err := b.Secret(h, hw.Prompt{Reason: "unlock"}); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("Secret after Delete: %v, want ErrHardwareGone (no prompt expected)", err)
	}
	if err := b.Delete(h); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("second Delete: %v, want ErrHardwareGone", err)
	}
}

// TestSECancel — prompt: 1 (CANCEL it).
func TestSECancel(t *testing.T) {
	needRealHW(t)
	b := newSecureEnclave(VaultKeyPrefix + "test-")
	b.allowEphemeral = Mode() == ModeEphemeralDev
	id := make([]byte, vaultIDLen)
	rand.Read(id)
	h, err := b.Enroll(id)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	t.Cleanup(func() {
		if err := b.Delete(h); err != nil {
			t.Errorf("LEFTOVER: Secure Enclave key %s not deleted: %v", h, err)
		}
	})
	t.Log("PROMPT 1/1: CANCEL 'coffer: CANCEL this …'")
	if _, err := b.Secret(h, hw.Prompt{Reason: "CANCEL", Item: "this", Requester: "realhw test"}); !errors.Is(err, hw.ErrDenied) {
		t.Fatalf("cancelled Secret: %v, want ErrDenied", err)
	}
}

// TestLAPresence — prompts: 3 (approve, cancel, leave the third alone:
// it is dismissed by the test after 3 s).
func TestLAPresence(t *testing.T) {
	needRealHW(t)
	p := NewLAPresence()
	ctx := func(d time.Duration) context.Context {
		c, cancel := context.WithTimeout(context.Background(), d)
		t.Cleanup(cancel)
		return c
	}
	t.Log("PROMPT 1/3: approve 'coffer: APPROVE this (presence test 1) for realhw test'")
	if err := p.Confirm(ctx(2*time.Minute), hw.Prompt{Reason: "APPROVE", Item: "this (presence test 1)", Requester: "realhw test"}); err != nil {
		t.Fatalf("approved Confirm: %v", err)
	}
	t.Log("PROMPT 2/3: CANCEL 'coffer: CANCEL this (presence test 2) …'")
	if err := p.Confirm(ctx(2*time.Minute), hw.Prompt{Reason: "CANCEL", Item: "this (presence test 2)", Requester: "realhw test"}); !errors.Is(err, hw.ErrDenied) {
		t.Fatalf("cancelled Confirm: %v, want ErrDenied", err)
	}
	t.Log("PROMPT 3/3: do NOT answer 'coffer: IGNORE this (presence test 3) …'; it must close by itself within 3 s")
	start := time.Now()
	err := p.Confirm(ctx(3*time.Second), hw.Prompt{Reason: "IGNORE", Item: "this (presence test 3)", Requester: "realhw test"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timed-out Confirm: %v, want context.DeadlineExceeded", err)
	}
	if d := time.Since(start); d > 3*time.Second+laCancelGrace {
		t.Fatalf("timed-out Confirm took %v", d)
	}
}

// TestRealKeychainCounter uses its own item; the real "coffer-counter" is
// never read or written. It may raise the Keychain access dialog once.
func TestRealKeychainCounter(t *testing.T) {
	needRealHW(t)
	rnd := make([]byte, 6)
	rand.Read(rnd)
	kv := keychainStore{service: "coffer-counter-test-" + hex.EncodeToString(rnd), account: counterAccount}
	t.Cleanup(func() {
		if err := kv.delete(); err != nil {
			t.Errorf("LEFTOVER: Keychain item %s not deleted: %v", kv.service, err)
		}
	})
	c := newCounter(kv)
	if v, err := c.Read(); err != nil || v != 0 {
		t.Fatalf("Read on a new item = %d, %v", v, err)
	}
	for want := uint64(1); want <= 2; want++ {
		if v, err := c.Increment(); err != nil || v != want {
			t.Fatalf("Increment = %d, %v; want %d", v, err, want)
		}
	}
	if v, err := newCounter(kv).Read(); err != nil || v != 2 {
		t.Fatalf("Read from a new instance = %d, %v", v, err)
	}
	// Tampered content is refused.
	if err := kv.Put([]byte("not a counter"), true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(); err == nil {
		t.Fatal("Read accepted a tampered item")
	}
}

// TestWatchStartClose registers and unregisters the sources (IOKit power,
// the observers); nothing prompts. It runs only here (realhw, with the
// user at the Mac): registering the AppKit observers from a test
// goroutine is off the main thread, which AppKit does not support, so it
// must never run in a plain `go test` (final-review Mac item).
func TestWatchStartClose(t *testing.T) {
	needRealHW(t)
	w, err := WatchLockEvents()
	if err != nil {
		t.Fatalf("WatchLockEvents: %v", err)
	}
	done := make(chan struct{})
	go func() { w.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Close hung")
	}
	for range w.C() { // closed after Close
	}
	w.Close() // idempotent
}

// TestWatchCloseWithLeakedWriteEnd: a duplicate of the pipe's write end
// (as a child process that inherited it would hold) does not make Close
// hang (audit E-11). No prompt.
func TestWatchCloseWithLeakedWriteEnd(t *testing.T) {
	needRealHW(t)
	w, err := WatchLockEvents()
	if err != nil {
		t.Fatalf("WatchLockEvents: %v", err)
	}
	dup, err := syscall.Dup(w.wfd)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(dup)
	start := time.Now()
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Close took %v with the write end still open elsewhere", d)
	}
}

// TestRealLockEvents (manual, COFFER_MANUAL_LOCK=1): lock the screen
// (Ctrl-Cmd-Q) within 60 s, then unlock.
func TestRealLockEvents(t *testing.T) {
	needRealHW(t)
	if os.Getenv("COFFER_MANUAL_LOCK") != "1" {
		t.Skip("set COFFER_MANUAL_LOCK=1 to check screen-lock events by hand")
	}
	w, err := WatchLockEvents()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	t.Log("LOCK THE SCREEN NOW (Ctrl-Cmd-Q), then unlock")
	select {
	case ev := <-w.C():
		if ev != EventScreenLock {
			t.Fatalf("event %q, want %q", ev, EventScreenLock)
		}
		t.Log("MACHW_LOCK_EVENT=ok")
	case <-time.After(60 * time.Second):
		t.Fatal("no screen-lock event within 60 s")
	}
}
