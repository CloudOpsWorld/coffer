//go:build windows && realhw

package winhw

// Real Windows Hello tests. They raise Windows Hello prompts, so they run
// only with build tag realhw AND COFFER_REAL_HW=1, and only by the
// controller with the user present (global constraints, R21). Every key
// they create is named coffer-vault-test-… / coffer-presence-test-… and is
// deleted in t.Cleanup, failure paths included.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"coffer/internal/hw"
)

func needRealHW(t *testing.T) {
	t.Helper()
	if os.Getenv("COFFER_REAL_HW") != "1" {
		t.Skip("set COFFER_REAL_HW=1 (and have the user present) to run real Windows Hello tests")
	}
}

func randHex(t *testing.T, n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// Prompts: 1 (create) + 2 (two signatures). Approve all three.
func TestRealHelloEnrollSecretDelete(t *testing.T) {
	needRealHW(t)
	b := newHello(realNCrypt, VaultKeyPrefix+"test-")
	t.Logf("Strength: %s (TPM 2.0 via TBS: %v)", hw.StrengthName(b.Strength()), realNCrypt.tpm20())
	id := make([]byte, vaultIDLen)
	rand.Read(id)
	t.Log("PROMPT 1/3: approve 'coffer: create the Windows Hello key for this vault'")
	h, err := b.Enroll(id)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	t.Logf("handle %s (owner window foreground: %v)", h, lastForeground.Load())
	deleted := false
	t.Cleanup(func() {
		if deleted {
			return
		}
		if err := b.Delete(h); err != nil {
			t.Errorf("LEFTOVER: Windows Hello key %s not deleted: %v (delete with certutil -csp \"Microsoft Passport Key Storage Provider\" -user -delkey)", h, err)
		}
	})
	var secrets [][]byte
	for i := 1; i <= 2; i++ {
		t.Logf("PROMPT %d/3: approve 'coffer: unlock test vault %d for realhw test'", i+1, i)
		start := time.Now()
		s, err := b.Secret(h, hw.Prompt{Item: "test vault", Requester: "realhw test", Reason: "unlock"})
		if err != nil {
			t.Fatalf("Secret %d: %v", i, err)
		}
		t.Logf("Secret %d: %d bytes after %v (owner window foreground: %v)", i, len(s), time.Since(start).Round(time.Millisecond), lastForeground.Load())
		secrets = append(secrets, s)
	}
	if len(secrets[0]) != 32 || !bytes.Equal(secrets[0], secrets[1]) {
		t.Fatal("Windows Hello signatures are not deterministic: the two secrets differ (R17 fallback applies)")
	}
	if err := b.Delete(h); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	deleted = true
	if _, err := b.Secret(h, hw.Prompt{Reason: "unlock"}); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("Secret after Delete: %v, want ErrHardwareGone (no prompt expected)", err)
	}
}

// Prompts: 1 (create the presence key) + 3 (approve, cancel, approve).
func TestRealHelloPresence(t *testing.T) {
	needRealHW(t)
	dom := presenceKeyName + "-test-" + randHex(t, 8)
	p := newPresence(realNCrypt, dom)
	t.Cleanup(func() {
		if err := deleteChecked(realNCrypt, dom); err != nil && !errors.Is(err, hw.ErrHardwareGone) {
			t.Errorf("LEFTOVER: Windows Hello key %s not deleted: %v", dom, err)
		}
	})
	// One ctx per Confirm: the probe's create prompt alone took 4 minutes.
	ctx := func() context.Context {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		t.Cleanup(cancel)
		return c
	}
	t.Log("PROMPTS 1-2/4: approve the key creation, then 'coffer: APPROVE this (presence test 1) …'")
	if err := p.Confirm(ctx(), hw.Prompt{Item: "this (presence test 1)", Requester: "realhw test", Reason: "APPROVE"}); err != nil {
		t.Fatalf("approved Confirm: %v", err)
	}
	t.Log("PROMPT 3/4: CANCEL 'coffer: CANCEL this (presence test 2) …'")
	if err := p.Confirm(ctx(), hw.Prompt{Item: "this (presence test 2)", Requester: "realhw test", Reason: "CANCEL"}); !errors.Is(err, hw.ErrDenied) {
		t.Fatalf("cancelled Confirm: %v, want ErrDenied", err)
	}
	t.Log("PROMPT 4/4: approve 'coffer: APPROVE this (presence test 3) …' (gesture must be asked again: no caching)")
	if err := p.Confirm(ctx(), hw.Prompt{Item: "this (presence test 3)", Requester: "realhw test", Reason: "APPROVE"}); err != nil {
		t.Fatalf("second approved Confirm: %v", err)
	}
	t.Logf("owner window foreground on last prompt: %v", lastForeground.Load())
}
