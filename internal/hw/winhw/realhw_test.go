//go:build windows && realhw

package winhw

// Real Windows Hello tests. They raise Windows Hello prompts, so they run
// only with build tag realhw AND COFFER_REAL_HW=1, and only by the
// controller with the user present (global constraints, R21). Every key
// they create is named coffer-vault-test-… / coffer-enroll-test-… /
// coffer-presence-test-… and is deleted in t.Cleanup, failure paths
// included.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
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

// Prompts: 1 (create) + 2 (two decryptions). Approve all three. Only if
// the first OAEP decryption fails for a reason other than a cancel, a
// fourth prompt follows: a PKCS#1 v1.5 decryption on the same key, so one
// run tells which padding the Passport KSP accepts.
func TestRealHelloEnrollSecretDelete(t *testing.T) {
	needRealHW(t)
	prefix := VaultKeyPrefix + "test-"
	b := newHello(realNCrypt, prefix)
	t.Logf("Strength: %s (TPM 2.0 via TBS: %v)", hw.StrengthName(b.Strength()), realNCrypt.tpm20())
	id := make([]byte, vaultIDLen)
	rand.Read(id)
	t.Log("PROMPT 1/3: approve 'coffer: create the Windows Hello key for this vault'")
	h, err := b.Enroll(id)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	hd, err := parseHandle(h, prefix)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("key %s, padding %d, %d-byte handle (owner window foreground: %v)", hd.dom, hd.pad, len(h), lastForeground.Load())
	deleted := false
	t.Cleanup(func() {
		if deleted {
			return
		}
		if err := b.Delete(h); err != nil {
			t.Errorf("LEFTOVER: Windows Hello key %s not deleted: %v (delete with certutil -csp \"Microsoft Passport Key Storage Provider\" -user -delkey)", hd.dom, err)
		}
	})
	var secrets [][]byte
	for i := 1; i <= 2; i++ {
		t.Logf("PROMPT %d/3: approve 'coffer: unlock test vault for realhw test'", i+1)
		start := time.Now()
		s, err := b.Secret(h, hw.Prompt{Item: "test vault", Requester: "realhw test", Reason: "unlock"})
		if err != nil {
			if i == 1 && !errors.Is(err, hw.ErrDenied) {
				probePKCS1(t, hd.dom)
			}
			t.Fatalf("Secret %d (padding %d): %v", i, hd.pad, err)
		}
		t.Logf("Secret %d: %d bytes after %v (owner window foreground: %v)", i, len(s), time.Since(start).Round(time.Millisecond), lastForeground.Load())
		secrets = append(secrets, s)
	}
	if len(secrets[0]) != 32 || !bytes.Equal(secrets[0], secrets[1]) {
		t.Fatal("the two Windows Hello decryptions gave different secrets")
	}
	if err := b.Delete(h); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	deleted = true
	if _, err := b.Secret(h, hw.Prompt{Reason: "unlock"}); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("Secret after Delete: %v, want ErrHardwareGone (no prompt expected)", err)
	}
}

// Prompts: 1 (create an enrollment-request key). DeleteRequestKey then
// deletes it without a prompt, after refusing a vault key's handle without
// touching NCrypt.
func TestRealHelloRequestKey(t *testing.T) {
	needRealHW(t)
	prefix := VaultKeyPrefix + "test-"
	b := newHello(realNCrypt, prefix)
	t.Log("PROMPT 1/1: approve 'coffer: create the Windows Hello key for an enrollment request'")
	h, err := b.Enroll(hw.PendingEnrollKeyID())
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	dom, err := b.KeyID(h)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("request key %s (owner window foreground: %v)", dom, lastForeground.Load())
	deleted := false
	t.Cleanup(func() {
		if !deleted {
			if err := b.DeleteRequestKey(h); err != nil {
				t.Errorf("LEFTOVER: Windows Hello key %s not deleted: %v", dom, err)
			}
		}
	})
	if !strings.HasPrefix(dom, RequestKeyPrefix+"test-") {
		t.Fatalf("request key domain %q", dom)
	}
	vaultHandle := mkTestHandle(prefix + strings.Repeat("ab", 16) + "-" + strings.Repeat("cd", 8))
	if err := b.DeleteRequestKey(vaultHandle); !errors.Is(err, hw.ErrNotRequestKey) {
		t.Fatalf("DeleteRequestKey(vault handle) = %v, want ErrNotRequestKey", err)
	}
	if err := b.DeleteRequestKey(h); err != nil {
		t.Fatalf("DeleteRequestKey: %v", err)
	}
	deleted = true
}

// mkTestHandle is a v2 handle for dom with a dummy ciphertext.
func mkTestHandle(dom string) []byte {
	h := append([]byte{handleVersion, byte(padOAEPSHA256)}, dom...)
	return append(h, make([]byte, rsaModLen)...)
}

// probePKCS1 decrypts a PKCS#1 v1.5 ciphertext with the key dom (one
// Windows Hello prompt) and logs the outcome: the data the padding
// decision (usePadding) needs if OAEP was refused.
func probePKCS1(t *testing.T, dom string) {
	t.Helper()
	t.Log("PROMPT 4 (diagnostic): approve 'coffer: PKCS#1 v1.5 probe for realhw test'")
	t.Logf("PKCS#1 v1.5 probe: %v", func() error {
		tb := realNCrypt
		sid, err := tb.userSID()
		if err != nil {
			return err
		}
		prov, err := tb.openProvider()
		if err != nil {
			return err
		}
		defer tb.free(prov)
		key, err := tb.openKey(prov, keyName(sid, dom), false)
		if err != nil {
			return err
		}
		defer tb.free(key)
		pub, err := publicKey(tb, key)
		if err != nil {
			return err
		}
		m := make([]byte, secretLen)
		rand.Read(m)
		ct, err := encryptTo(pub, m, padPKCS1v15)
		if err != nil {
			return err
		}
		var pt []byte
		err = withPrompt(tb, key, "coffer: PKCS#1 v1.5 probe for realhw test", true, nil, func() error {
			var err error
			pt, err = tb.decrypt(key, ct, padPKCS1v15)
			return err
		})
		if err != nil {
			return fmt.Errorf("FAILED: %w", err)
		}
		if !bytes.Equal(pt, m) {
			return errors.New("FAILED: wrong plaintext")
		}
		return errors.New("OK: PKCS#1 v1.5 decryption works; set usePadding = padPKCS1v15")
	}())
}

// Prompts: 1 (create the presence key) + 3 (approve, cancel, approve); each
// confirmation is a decryption of a fresh random challenge.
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
	start := time.Now()
	if err := p.Confirm(ctx(), hw.Prompt{Item: "this (presence test 1)", Requester: "realhw test", Reason: "APPROVE"}); err != nil {
		t.Fatalf("approved Confirm after %v (owner window foreground: %v): %v", time.Since(start).Round(time.Millisecond), lastForeground.Load(), err)
	}
	t.Logf("presence test 1 approved after %v (owner window foreground: %v)", time.Since(start).Round(time.Millisecond), lastForeground.Load())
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
