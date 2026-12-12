//go:build windows

package winhw

import (
	"os"
	"strings"
	"testing"
)

// callProc receives pointers as uintptr(unsafe.Pointer(...)) arguments; without
// //go:uintptrescapes they are neither kept alive nor pinned across the
// syscall (audit E-01).
func TestCallProcKeepsUintptrEscapes(t *testing.T) {
	src, err := os.ReadFile("ncrypt.go")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(src), "\r\n", "\n")
	if !strings.Contains(s, "//go:uintptrescapes\nfunc callProc(") {
		t.Fatal("callProc must be directly preceded by //go:uintptrescapes")
	}
}
