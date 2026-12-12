//go:build windows

package winhw

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/hw"
)

// Audit E-04: a presence prompt abandoned by its caller keeps the prompt
// semaphore until Windows returns from NCryptDecrypt (the spike saw 1 h 48
// min). Its owner window is closed at once, and the device-key operations
// wait for the semaphore only for promptWait, then fail with a clear error
// instead of hanging.
func TestAbandonedPromptDoesNotBlockForever(t *testing.T) {
	old := promptWait
	promptWait = 100 * time.Millisecond
	defer func() { promptWait = old }()

	f := newFake()
	tb := f.table()
	var released atomic.Int32
	tb.window = func() (uintptr, func(), error) {
		return 0x1234, func() { released.Add(1) }, nil
	}
	b := newHello(tb, VaultKeyPrefix)
	h, err := b.Enroll(vid(0x41))
	if err != nil {
		t.Fatal(err)
	}
	pr := newPresence(tb, presenceKeyName)
	// The presence key exists before the blocked prompt (its creation is
	// not what this test is about).
	if err := pr.Confirm(context.Background(), hw.Prompt{}); err != nil {
		t.Fatal(err)
	}
	released.Store(0)

	block := make(chan struct{})
	defer close(block)
	f.mu.Lock()
	f.decBlock = block
	f.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := pr.Confirm(ctx, hw.Prompt{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("abandoned Confirm: %v", err)
	}
	// The abandoned prompt's owner window is released although the
	// decryption has not returned.
	deadline := time.Now().Add(2 * time.Second)
	for released.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the abandoned prompt's owner window was not released")
		}
		time.Sleep(5 * time.Millisecond)
	}

	start := time.Now()
	_, err = b.Secret(h, hw.Prompt{})
	if err == nil || !strings.Contains(err.Error(), "another Windows Hello prompt") {
		t.Fatalf("Secret behind an abandoned prompt: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Secret waited %v", d)
	}
	if _, err := b.Enroll(vid(0x42)); err == nil || !strings.Contains(err.Error(), "another Windows Hello prompt") {
		t.Fatalf("Enroll behind an abandoned prompt: %v", err)
	}
	if err := b.Delete(h); err == nil || !strings.Contains(err.Error(), "another Windows Hello prompt") {
		t.Fatalf("Delete behind an abandoned prompt: %v", err)
	}
}
