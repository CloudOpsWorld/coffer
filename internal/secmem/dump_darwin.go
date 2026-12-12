//go:build darwin

package secmem

import "golang.org/x/sys/unix"

// DisableCoreDumps sets the core-file size limit (soft and hard) to 0, so
// a crash of this process writes no core file (audit finding A-09).
// ReportCrash crash reports carry no memory contents.
func DisableCoreDumps() {
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
}
