//go:build testhooks && !linux

package main

import (
	"fmt"
	"os"
	"runtime"

	"coffer/internal/hw"
)

// testTPMSelection: COFFER_TEST_TPM_SOCKET is Linux-only (swtpm).
func testTPMSelection(string, string) hw.Selection {
	fmt.Fprintf(os.Stderr, "coffer: COFFER_TEST_TPM_SOCKET is not supported on %s\n", runtime.GOOS)
	os.Exit(2)
	return hw.Selection{}
}
