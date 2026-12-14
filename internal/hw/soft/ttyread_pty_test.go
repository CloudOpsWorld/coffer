//go:build linux || darwin

package soft

import (
	"bytes"
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"coffer/internal/hw"
)

// slaveEcho reports whether ECHO is set on the pty slave.
func slaveEcho(t *testing.T, path string) bool {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), ioctlReadTermios)
	if err != nil {
		t.Fatal(err)
	}
	return tio.Lflag&unix.ECHO != 0
}

// drain reads what the pty has written to the master so far: until
// nothing more arrives for 100ms. It waits with select(2), which works on
// terminals on macOS too, rather than a read deadline (that needs the
// master in kqueue).
func drain(t *testing.T, m *os.File) string {
	t.Helper()
	fd := int(m.Fd())
	var out bytes.Buffer
	buf := make([]byte, 4096)
	for {
		var r unix.FdSet
		r.Set(fd)
		tv := unix.NsecToTimeval((100 * time.Millisecond).Nanoseconds())
		n, err := unix.Select(fd+1, &r, nil, nil, &tv)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n == 0 {
			return out.String()
		}
		n, err = unix.Read(fd, buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if err != nil || n <= 0 {
			return out.String()
		}
	}
}

// V-CDE-01: a passphrase prompt cancelled while it waits for input (client
// gone, timeout) leaves no reader behind on the terminal: the next prompt
// reads the whole line, with echo off, and the terminal is put back as it
// was each time, on a real pseudo-terminal.
func TestPassphrasePromptCancelLeavesNoReaderPTY(t *testing.T) {
	resetBackoff()
	m, slave := openPTY(t)
	// Hold the slave open all along, as the shell does on a real terminal.
	// Otherwise each prompt's own close is the slave's last close, and
	// macOS then discards the output the master has not read yet (and the
	// master reads end of file): the prompt text would never be seen.
	hold, err := os.OpenFile(slave, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hold.Close() })
	oldOpen := openTTY
	t.Cleanup(func() { openTTY = oldOpen })
	openTTY = func() (*os.File, *os.File, error) {
		in, err := os.OpenFile(slave, os.O_RDWR|unix.O_NOCTTY, 0)
		if err != nil {
			return nil, nil, err
		}
		out, err := os.OpenFile(slave, os.O_RDWR|unix.O_NOCTTY, 0)
		if err != nil {
			in.Close()
			return nil, nil, err
		}
		return in, out, nil
	}
	if !slaveEcho(t, slave) {
		t.Fatal("pty starts with echo off")
	}
	waitEchoOff := func() {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for slaveEcho(t, slave) {
			if time.Now().After(deadline) {
				t.Fatal("the prompt never turned echo off")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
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

	// Prompt 1: cancelled while reading.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- NewPassphrasePresence(verify).Confirm(ctx, pr) }()
	waitEchoOff()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled prompt: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled prompt did not return")
	}
	if !slaveEcho(t, slave) {
		t.Fatal("echo not restored after a cancelled prompt")
	}
	drain(t, m)

	// Prompt 2: the whole line reaches it, nothing is echoed.
	go func() { done <- NewPassphrasePresence(verify).Confirm(context.Background(), pr) }()
	waitEchoOff()
	if _, err := m.Write([]byte("secret\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("second prompt: %v (verifier saw %q)", err, seen)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("second prompt hangs (a stale reader took its input?); verifier saw %q", seen)
	}
	if len(seen) != 1 || seen[0] != "secret" {
		t.Fatalf("verifier saw %q, want exactly [secret]", seen)
	}
	if out := drain(t, m); strings.Contains(out, "secret") || !strings.Contains(out, "Type the vault passphrase") {
		t.Fatalf("passphrase echoed, or the prompt not seen: %q", out)
	} else {
		t.Logf("terminal output: %q", out)
	}
	if !slaveEcho(t, slave) {
		t.Fatal("echo not restored after the prompt")
	}
	// No reader goroutine (and so no OS thread blocked in read) is left.
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > g0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines left behind", runtime.NumGoroutine()-g0)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
