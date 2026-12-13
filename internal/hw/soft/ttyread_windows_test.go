//go:build windows

package soft

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"coffer/internal/hw"
)

var (
	procWriteConsoleInput = modkernel32.NewProc("WriteConsoleInputW")
	procGetConsoleWindow  = modkernel32.NewProc("GetConsoleWindow")
)

// injectKeys queues key presses (down and up) for s on the console input
// handle h, as if typed.
func injectKeys(t *testing.T, h windows.Handle, s string) {
	t.Helper()
	var recs []inputRecord
	for _, c := range s {
		for _, down := range []int32{1, 0} {
			r := inputRecord{EventType: windows.KEY_EVENT}
			k := (*struct {
				KeyDown         int32
				RepeatCount     uint16
				VirtualKeyCode  uint16
				VirtualScanCode uint16
				UnicodeChar     uint16
				ControlKeyState uint32
			})(unsafe.Pointer(&r.Event[0]))
			k.KeyDown, k.RepeatCount, k.UnicodeChar = down, 1, uint16(c)
			recs = append(recs, r)
		}
	}
	var n uint32
	if r, _, err := procWriteConsoleInput.Call(uintptr(h), uintptr(unsafe.Pointer(&recs[0])), uintptr(len(recs)),
		uintptr(unsafe.Pointer(&n))); r == 0 || int(n) != len(recs) {
		t.Fatalf("WriteConsoleInput: %v (%d of %d)", err, n, len(recs))
	}
}

// V-CDE-01 (Windows): a passphrase prompt cancelled while it waits for
// console input leaves no reader behind: the next prompt gets the whole
// line, and the console mode is put back each time. The test runs in a
// child process with its own windowless console (CREATE_NO_WINDOW), so
// the keys it injects never reach a console the user types in.
func TestPassphrasePromptCancelLeavesNoReaderConsole(t *testing.T) {
	if os.Getenv("COFFER_TEST_CONSOLE_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPassphrasePromptCancelLeavesNoReaderConsole$", "-test.v")
		cmd.Env = append(os.Environ(), "COFFER_TEST_CONSOLE_CHILD=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
		out, err := cmd.CombinedOutput()
		if err == nil && strings.Contains(string(out), "--- SKIP") {
			t.Skipf("child skipped:\n%s", out)
		}
		if err != nil || !strings.Contains(string(out), "--- PASS") {
			t.Fatalf("child: %v\n%s", err, out)
		}
		return
	}
	if w, _, _ := procGetConsoleWindow.Call(); w != 0 {
		t.Skip("the child has a console window (keys would reach a console the user sees)")
	}
	conin, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no console: %v", err)
	}
	defer conin.Close()
	h := windows.Handle(conin.Fd())
	var mode0 uint32
	if err := windows.GetConsoleMode(h, &mode0); err != nil {
		t.Fatal(err)
	}
	resetBackoff()
	var seen []string
	verify := func(p []byte) error {
		seen = append(seen, string(p))
		if string(p) == "secret" {
			return nil
		}
		return errors.New("wrong passphrase")
	}
	pr := hw.Prompt{Item: "x"}
	g0 := runtime.NumGoroutine()

	// Prompt 1 (the default openTTY: this console): cancelled while waiting.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- NewPassphrasePresence(verify).Confirm(ctx, pr) }()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled prompt: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled prompt did not return")
	}
	var mode uint32
	if windows.GetConsoleMode(h, &mode); mode != mode0 {
		t.Fatalf("console mode %#x after a cancelled prompt, want %#x", mode, mode0)
	}

	// Prompt 2: keys typed while it waits, with a backspace, reach it whole.
	go func() { done <- NewPassphrasePresence(verify).Confirm(context.Background(), pr) }()
	time.Sleep(200 * time.Millisecond)
	injectKeys(t, h, "secrx\bet\r")
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("second prompt: %v (verifier saw %q)", err, seen)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("second prompt hangs; verifier saw %q", seen)
	}
	if len(seen) != 1 || seen[0] != "secret" {
		t.Fatalf("verifier saw %q, want exactly [secret]", seen)
	}
	if windows.GetConsoleMode(h, &mode); mode != mode0 {
		t.Fatalf("console mode %#x after the prompt, want %#x", mode, mode0)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > g0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines left behind", runtime.NumGoroutine()-g0)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
