package main_test

import (
	"os"
	"regexp"
	"strconv"
	"testing"

	"coffer/internal/hw/tpmhw"
	"coffer/internal/tpm2"
)

// C-18: cmd/cofferprobe (built only with tag realhw) defines and removes a
// test NV index; it must lie outside coffer's per-user block
// 0x01AC0000-0x01AC0FFF, so a probe leftover never takes a user's slot.
// Read from the source: the probe package is not built without realhw.
func TestProbeNVIndexOutsideCofferBlock(t *testing.T) {
	b, err := os.ReadFile("cmd/cofferprobe/probe_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^const probeNVIndex = (0x[0-9A-Fa-f]+)`).FindSubmatch(b)
	if m == nil {
		t.Fatal("probeNVIndex not found")
	}
	v, err := strconv.ParseUint(string(m[1]), 0, 32)
	if err != nil {
		t.Fatal(err)
	}
	idx := tpm2.Handle(v)
	if tpmhw.InNVRange(idx) || idx == tpm2.CofferNVIndex {
		t.Fatalf("probe NV index 0x%08X is inside coffer's block", v)
	}
	if idx < 0x01000000 || idx > 0x01BFFFFF {
		t.Fatalf("probe NV index 0x%08X is not an owner NV index", v)
	}
}
