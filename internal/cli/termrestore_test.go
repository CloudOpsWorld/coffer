package cli

import (
	"os"
	"syscall"
	"testing"

	"golang.org/x/term"
)

// C-08: Ctrl-C or SIGTERM while a passphrase is read with echo off puts
// the terminal back as it was before the process exits (130).
func TestSecretReadRestoresTerminalOnSignal(t *testing.T) {
	oldSig, oldGet, oldRestore, oldExit := copySignals, getTermState, restoreTermState, exitProcess
	t.Cleanup(func() { copySignals, getTermState, restoreTermState, exitProcess = oldSig, oldGet, oldRestore, oldExit })
	sig := make(chan os.Signal, 1)
	copySignals = func() (<-chan os.Signal, func()) { return sig, func() {} }
	state := &term.State{}
	getTermState = func(int) (*term.State, error) { return state, nil }
	restored := false
	restoreTermState = func(_ int, st *term.State) error { restored = st == state; return nil }
	exited := make(chan int, 1)
	exitProcess = func(code int) { exited <- code }
	_, err := readSecretRestoring(0, func(int) ([]byte, error) {
		sig <- syscall.SIGINT
		code := <-exited // the process would end here
		if !restored || code != 130 {
			t.Errorf("on SIGINT: restored=%v exit=%d", restored, code)
		}
		return nil, os.ErrClosed
	})
	if err == nil {
		t.Fatal("no error after the interrupted read")
	}
	// No signal: the read's result comes back, nothing restored by us.
	restored = false
	b, err := readSecretRestoring(0, func(int) ([]byte, error) { return []byte("pw"), nil })
	if err != nil || string(b) != "pw" || restored {
		t.Fatalf("plain read: %q %v restored=%v", b, err, restored)
	}
}
