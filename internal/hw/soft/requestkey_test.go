package soft_test

import (
	"bytes"
	"errors"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
)

// F-A handoff (A-02 hardening): keys enrolled for an enrollment request
// (hw.PendingEnrollKeyID) are told apart from vault keys, so deleting a
// request key can never delete a vault key, whatever handle a planted
// pending-enroll.key names.
func TestRequestKeyDeleteRefusesVaultKeys(t *testing.T) {
	f := soft.NewFakeHardware()
	var d hw.RequestKeyDeleter = f
	vault, err := f.Enroll(bytes.Repeat([]byte{7}, 16))
	if err != nil {
		t.Fatal(err)
	}
	req, err := f.Enroll(hw.PendingEnrollKeyID())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteRequestKey(vault); !errors.Is(err, hw.ErrNotRequestKey) {
		t.Fatalf("DeleteRequestKey(vault key) = %v, want ErrNotRequestKey", err)
	}
	if _, err := f.Secret(vault, hw.Prompt{}); err != nil {
		t.Fatalf("vault key gone after a refused request-key delete: %v", err)
	}
	if err := d.DeleteRequestKey(req); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Secret(req, hw.Prompt{}); err == nil {
		t.Fatal("request key still usable after DeleteRequestKey")
	}
	if err := d.DeleteRequestKey([]byte("unknown")); !errors.Is(err, hw.ErrNotRequestKey) {
		t.Fatalf("unknown handle: %v", err)
	}
	if len(hw.PendingEnrollKeyID()) != 16 {
		t.Fatal("PendingEnrollKeyID must stay 16 bytes (transfer's pendingKeyID)")
	}
}
