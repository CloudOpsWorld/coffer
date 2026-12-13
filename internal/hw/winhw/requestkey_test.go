//go:build windows

package winhw

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"coffer/internal/hw"
)

var _ hw.RequestKeyDeleter = (*Hello)(nil)

// F-A handoff (A-02 hardening): enrollment-request keys (vault id
// hw.PendingEnrollKeyID) are named "coffer-enroll-…", apart from vault keys,
// and DeleteRequestKey deletes only such a key, so a planted
// pending-enroll.key can never name a vault key for deletion.
func TestRequestKeysApartFromVaultKeys(t *testing.T) {
	for _, prefix := range []string{VaultKeyPrefix, VaultKeyPrefix + "test-"} {
		f := newFake()
		b := newHello(f.table(), prefix)
		reqPrefix := RequestKeyPrefix + strings.TrimPrefix(prefix, VaultKeyPrefix)

		vh, err := b.Enroll(vid(0x51))
		if err != nil {
			t.Fatal(err)
		}
		rh, err := b.Enroll(hw.PendingEnrollKeyID())
		if err != nil {
			t.Fatal(err)
		}
		rdom := reqPrefix + hex.EncodeToString(hw.PendingEnrollKeyID()) + "-"
		if !strings.HasPrefix(string(rh[2:]), rdom) {
			t.Fatalf("request key handle %q, want domain prefix %q", rh[2:2+len(rdom)+16], rdom)
		}
		if !strings.HasPrefix(string(vh[2:]), prefix) {
			t.Fatalf("vault key handle %q", vh[2:])
		}
		if !strings.Contains(f.useCtx[len(f.useCtx)-1], "enrollment request") {
			t.Fatalf("request key creation prompt %q", f.useCtx[len(f.useCtx)-1])
		}
		// The request key opens (the pending seed) and has an identity.
		if _, err := b.Secret(rh, hw.Prompt{}); err != nil {
			t.Fatalf("Secret(request key): %v", err)
		}
		if id, err := b.KeyID(rh); err != nil || !strings.HasPrefix(id, rdom) {
			t.Fatalf("KeyID(request key) = %q, %v", id, err)
		}

		// A vault key is never deleted by DeleteRequestKey, and NCrypt is
		// not even asked.
		n := f.ncalls()
		if err := b.DeleteRequestKey(vh); !errors.Is(err, hw.ErrNotRequestKey) {
			t.Fatalf("DeleteRequestKey(vault key) = %v, want ErrNotRequestKey", err)
		}
		if f.ncalls() != n {
			t.Fatalf("DeleteRequestKey(vault key) reached NCrypt: %v", f.calls[n:])
		}
		if _, err := b.Secret(vh, hw.Prompt{}); err != nil {
			t.Fatalf("vault key unusable after a refused request-key delete: %v", err)
		}
		// Delete (vault keys) does not delete a request key.
		n = f.ncalls()
		if err := b.Delete(rh); err == nil {
			t.Fatal("Delete accepted a request key handle")
		}
		if f.ncalls() != n {
			t.Fatalf("Delete(request key) reached NCrypt: %v", f.calls[n:])
		}
		// A request-prefix handle for any other vault id is no request key.
		forged := mkHandle(padOAEPSHA256, reqPrefix+strings.Repeat("ab", 16)+"-"+strings.Repeat("cd", 8), rh[len(rh)-rsaModLen:])
		if err := b.DeleteRequestKey(forged); !errors.Is(err, hw.ErrNotRequestKey) {
			t.Fatalf("DeleteRequestKey(forged request handle) = %v", err)
		}
		if _, err := b.Secret(forged, hw.Prompt{}); err == nil {
			t.Fatal("Secret accepted a request-prefix handle with another vault id")
		}
		for _, h := range [][]byte{nil, []byte("unknown"), rh[:len(rh)-1], append(bytes.Clone(rh), 0)} {
			if err := b.DeleteRequestKey(h); !errors.Is(err, hw.ErrNotRequestKey) {
				t.Fatalf("DeleteRequestKey(%q) = %v", h, err)
			}
		}

		if err := b.DeleteRequestKey(rh); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Secret(rh, hw.Prompt{}); !errors.Is(err, hw.ErrHardwareGone) {
			t.Fatalf("Secret after DeleteRequestKey: %v", err)
		}
		if _, err := b.Secret(vh, hw.Prompt{}); err != nil {
			t.Fatalf("vault key: %v", err)
		}
	}
}
