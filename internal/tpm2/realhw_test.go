//go:build realhw

package tpm2

import (
	"os"
	"testing"
)

// TestRealGetCapability reads TPM properties from the machine's real TPM.
// It is read-only (TPM2_GetCapability only: no authorization, no objects,
// no NV) and runs only with build tag realhw AND COFFER_REAL_HW=1. Per
// ruling R21 only the controller runs it, after telling the user.
func TestRealGetCapability(t *testing.T) {
	if os.Getenv("COFFER_REAL_HW") != "1" {
		t.Skip("set COFFER_REAL_HW=1 to touch the real TPM (read-only GetCapability)")
	}
	tr, err := OpenDevice()
	if err != nil {
		t.Fatalf("OpenDevice: %v", err)
	}
	tp := New(tr)
	t.Cleanup(func() { _ = tp.Close() })
	m, err := tp.GetCapabilityProperties()
	if err != nil {
		t.Fatal(err)
	}
	fam, ok := m[0x100] // TPM_PT_FAMILY_INDICATOR: "2.0\0"
	if !ok || fam != 0x322E3000 {
		t.Fatalf("TPM_PT_FAMILY_INDICATOR = 0x%08X (present %v), want \"2.0\"", fam, ok)
	}
	perm, ok := m[0x200] // TPM_PT_PERMANENT
	if !ok {
		t.Fatal("no TPM_PT_PERMANENT")
	}
	t.Logf("%d properties; TPM_PT_MANUFACTURER=0x%08X TPMA_PERMANENT=0x%08X (ownerAuthSet=%d inLockout=%d) LOCKOUT_COUNTER=%d MAX_AUTH_FAIL=%d",
		len(m), m[0x105], perm, perm&1, (perm>>9)&1, m[0x20E], m[0x20F])
}
