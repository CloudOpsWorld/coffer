//go:build realhw && !windows

package main

import "fmt"

// runProbe: this spike covers Windows only (Plan 2 Task 1). The Linux TPM
// and macOS backends have their own realhw tests.
func runProbe(options) int {
	fmt.Println("cofferprobe: Windows only")
	return 2
}
