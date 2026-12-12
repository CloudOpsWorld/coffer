//go:build windows

package secmem

import "golang.org/x/sys/windows"

// DisableCoreDumps keeps a crash from showing the Windows Error Reporting
// fault dialog (SetErrorMode SEM_NOGPFAULTERRORBOX, as the Go runtime
// already sets unless GOTRACEBACK=wer). Windows has no per-process switch
// that stops every dump: locked secret buffers are additionally excluded
// from WER dumps by Lock (audit finding A-09); a debugger or a dump taken
// by an administrator or the same user still sees the process memory.
func DisableCoreDumps() {
	const want = windows.SEM_FAILCRITICALERRORS | windows.SEM_NOGPFAULTERRORBOX
	windows.SetErrorMode(windows.SetErrorMode(want) | want)
}
