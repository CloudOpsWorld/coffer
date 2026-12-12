package cli

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"coffer/internal/agent"
)

// `coffer device pin`: asks the PIN twice (must match, at least 6
// characters), checks the passphrase and presence through the agent,
// enrolls through the selection's EnrollPIN and records device-pin.
func TestDevicePIN(t *testing.T) {
	var mu sync.Mutex
	var enrolled []string
	h := newHarnessOpt(t, func(s *agent.Server) {
		s.EnrollPIN = func(pin []byte) error {
			mu.Lock()
			enrolled = append(enrolled, string(pin))
			mu.Unlock()
			return nil
		}
	})
	h.initUnlocked()
	var pins []string
	askPIN := func(string) ([]byte, error) {
		if len(pins) == 0 {
			return nil, errors.New("test: no PIN queued")
		}
		p := pins[0]
		pins = pins[1:]
		return []byte(p), nil
	}
	run := func(want int, ps ...string) string {
		t.Helper()
		pins = ps
		e := h.env()
		e.AskPIN = askPIN
		h.out.Reset()
		h.errb.Reset()
		if code := Run([]string{"device", "pin"}, e); code != want {
			t.Fatalf("device pin %q: exit %d, want %d: %s", ps, code, want, h.errb.String())
		}
		return h.out.String() + h.errb.String()
	}
	h.secrets = []string{testPass}
	if out := run(ExitError, "123456", "654321"); !strings.Contains(out, "do not match") {
		t.Fatalf("mismatch: %s", out)
	}
	h.secrets = []string{testPass}
	if out := run(ExitError, "12345"); !strings.Contains(out, "6 to 64 characters") {
		t.Fatalf("short: %s", out)
	}
	h.secrets = []string{"wrong passphrase"}
	if out := run(ExitError, "123456", "123456"); !strings.Contains(out, "wrong passphrase") {
		t.Fatalf("wrong passphrase: %s", out)
	}
	h.presence.deny.Store(true)
	h.secrets = []string{testPass}
	run(ExitDenied, "123456", "123456")
	h.presence.deny.Store(false)
	if len(enrolled) != 0 {
		t.Fatalf("a refused request enrolled: %q", enrolled)
	}
	h.secrets = []string{testPass}
	run(0, "246810", "246810")
	if len(enrolled) != 1 || enrolled[0] != "246810" {
		t.Fatalf("enrolled %q", enrolled)
	}
	h.mustRun("audit", "show", "--last", "1")
	if out := h.out.String(); !strings.Contains(out, " device-pin ") || strings.Contains(out, "(unkeyed)") {
		t.Fatalf("audit: %s", out)
	}

	// Without a presence PIN on this OS (AskPIN nil): nothing to do.
	e := h.env()
	e.AskPIN = nil
	h.out.Reset()
	if code := Run([]string{"device", "pin"}, e); code != 0 || !strings.Contains(h.out.String(), "not needed on this OS") {
		t.Fatalf("no PIN on this OS: exit %d, %s", code, h.out.String())
	}
}

// An agent whose selection has no presence PIN refuses device-pin.
func TestDevicePINUnsupported(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	e := h.env()
	n := 0
	e.AskPIN = func(string) ([]byte, error) { n++; return []byte("123456"), nil }
	h.secrets = []string{testPass}
	if code := Run([]string{"device", "pin"}, e); code == 0 || !strings.Contains(h.errb.String(), "no presence PIN") {
		t.Fatalf("exit %d, %s", code, h.errb.String())
	}
}
