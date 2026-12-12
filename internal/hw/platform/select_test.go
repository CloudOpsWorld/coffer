package platform

// Selection is tested with simulated probes: plain go test never touches
// Windows Hello, the TPM, the Keychain or D-Bus.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
)

type fakePresence struct {
	err   error
	calls *int
}

func (f fakePresence) Confirm(context.Context, hw.Prompt) error {
	if f.calls != nil {
		*f.calls++
	}
	return f.err
}

func failing(why string) error { return fmt.Errorf("%w: %s", hw.ErrUnavailable, why) }

// Every probe fails: every component is the soft one, each fallback is
// described, and a permission problem yields the setup hint.
func TestSelectFallsBackToSoft(t *testing.T) {
	dir := t.TempDir()
	permErr := fmt.Errorf("tpm2: /dev/tpmrm0: permission denied: %w", fs.ErrPermission)
	sel := choose(dir, probe{
		backendName: "the TPM",
		backend:     func() (hw.Backend, error) { return nil, permErr },
		hint: func(err error) string {
			if errors.Is(err, fs.ErrPermission) {
				return "add yourself to group tss"
			}
			return ""
		},
		presence:    func() (hw.Presence, string, error) { return nil, "", failing("no provider") },
		counter:     func() (hw.Counter, error) { return nil, failing("no NV") },
		counterKind: "tpm-nv",
	})
	if sel.Backend.Name() != "none" || sel.Backend.Strength() != hw.StrengthNone || sel.Fallback != nil {
		t.Errorf("backend %s (fallback %v), want none", sel.Backend.Name(), sel.Fallback)
	}
	if !hw.NeedsTerminal(sel.Presence) || sel.PresenceName != terminalPresenceName {
		t.Errorf("presence %q is not the terminal prompt", sel.PresenceName)
	}
	// C-01: the terminal prompt asks for the vault passphrase, not y/N.
	if strings.Contains(sel.PresenceName, "y/N") || !strings.Contains(sel.PresenceName, "passphrase") {
		t.Errorf("presence name %q does not say it asks for the passphrase", sel.PresenceName)
	}
	if hw.CounterKind(sel.Counter) != "" || sel.Counter.Strength() != hw.StrengthSoftware {
		t.Errorf("counter %s, want the soft counter", hw.DescribeCounter(sel.Counter))
	}
	if sel.HardwareAvailable() {
		t.Error("HardwareAvailable with every probe failing")
	}
	if len(sel.Notes) != 3 {
		t.Fatalf("notes %q, want one per fallback", sel.Notes)
	}
	for i, want := range []string{"device key: the TPM", "presence: no OS prompt", "rollback counter: the tpm-nv counter"} {
		if !strings.HasPrefix(sel.Notes[i], want) {
			t.Errorf("note %d = %q, want prefix %q", i, sel.Notes[i], want)
		}
	}
	if !strings.Contains(sel.Hint, "group tss") {
		t.Errorf("hint %q", sel.Hint)
	}
	// No TPM at all (e.g. WSL): no tss hint.
	sel = choose(dir, probe{backend: func() (hw.Backend, error) { return nil, errors.New("tpm2: no TPM") },
		hint: func(err error) string {
			if errors.Is(err, fs.ErrPermission) {
				return "add yourself to group tss"
			}
			return ""
		}})
	if sel.Hint != "" {
		t.Errorf("hint without a permission problem: %q", sel.Hint)
	}
	// A platform without hardware support: all soft, no fallback notes.
	if sel := choose(dir, probe{}); len(sel.Notes) != 0 || sel.Events != nil || sel.Backend.Name() != "none" {
		t.Errorf("empty probe: %+v", sel)
	}
}

// Every probe succeeds: the hardware components are used, the counter
// carries its kind and succeeds the soft counter of the same directory.
func TestSelectUsesHardware(t *testing.T) {
	dir := t.TempDir()
	fake := soft.NewFakeHardware()
	hwCtr := soft.NewCounter(t.TempDir())
	sel := choose(dir, probe{
		backend:     func() (hw.Backend, error) { return fake, nil },
		presence:    func() (hw.Presence, string, error) { return fakePresence{}, "Fake Hello", nil },
		counter:     func() (hw.Counter, error) { return hwCtr, nil },
		counterKind: "fake-nv",
		events:      func() (hw.Events, func(), error) { return make(chan string), func() {}, nil },
	})
	if sel.Backend != hw.Backend(fake) || sel.Fallback == nil || sel.Fallback.Name() != "none" || !sel.HardwareAvailable() {
		t.Errorf("backend %s fallback %v", sel.Backend.Name(), sel.Fallback)
	}
	if hw.NeedsTerminal(sel.Presence) || sel.PresenceName != "Fake Hello" {
		t.Errorf("presence %q", sel.PresenceName)
	}
	if len(sel.Notes) != 0 || sel.Events == nil {
		t.Errorf("notes %q, events %v", sel.Notes, sel.Events != nil)
	}
	if got := hw.CounterKind(sel.Counter); got != "fake-nv" {
		t.Fatalf("counter kind %q", got)
	}
	sc, ok := sel.Counter.(hw.SuccessorCounter)
	if !ok || hw.CounterKind(sc.Previous()) != "" {
		t.Fatal("the platform counter does not succeed the soft counter")
	}
	// The predecessor is the soft counter of this data directory.
	if _, err := sc.Previous().Increment(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "counter2.json")); err != nil {
		t.Fatalf("predecessor is not dir's soft counter: %v", err)
	}
	// Not set up until provisioned (ruling T11 I2: the store is created,
	// by a first increment, before any vault file names the counter).
	if used, err := hw.CounterInUse(sel.Counter); used || !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("InUse before setup = %v, %v", used, err)
	}
	pc, err := hw.PrepareCounter(sel.Counter)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := pc.Read(); v != 1 {
		t.Fatalf("set up at %d, want 1", v)
	}
	if used, err := hw.CounterInUse(pc); !used || err != nil {
		t.Fatalf("InUse after setup = %v, %v", used, err)
	}
	if _, err := hw.PrepareCounter(pc); err != nil {
		t.Fatal(err)
	}
	if v, _ := pc.Read(); v != 1 {
		t.Fatalf("a second setup stepped the counter: %d", v)
	}
	// Plan 1 counters are read through the soft counter (ruling T10).
	id := []byte("0123456789abcdef")
	b, _ := json.Marshal(map[string]uint64{hex.EncodeToString(id): 9})
	if err := os.WriteFile(filepath.Join(dir, "counter.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := sel.Counter.(hw.LegacyCounter).ReadLegacy(id); v != 9 || err != nil {
		t.Fatalf("ReadLegacy = %d, %v", v, err)
	}
}

// The presence chain moves on only when a link cannot ask.
func TestChainPresence(t *testing.T) {
	var a, b, c int
	ch := chain{fakePresence{err: failing("no reader"), calls: &a}, fakePresence{err: hw.ErrDenied, calls: &b},
		fakePresence{calls: &c}}
	if err := ch.Confirm(context.Background(), hw.Prompt{}); !errors.Is(err, hw.ErrDenied) || a != 1 || b != 1 || c != 0 {
		t.Fatalf("denied link: %v (%d %d %d)", err, a, b, c)
	}
	lock := &hw.LockoutError{}
	if err := (chain{fakePresence{err: lock}, fakePresence{}}).Confirm(context.Background(), hw.Prompt{}); !errors.As(err, &lock) {
		t.Fatalf("lockout: %v", err)
	}
	err := (chain{fakePresence{err: failing("a")}, fakePresence{err: failing("b")}}).Confirm(context.Background(), hw.Prompt{})
	if !errors.Is(err, hw.ErrUnavailable) || !strings.Contains(err.Error(), "a") || !strings.Contains(err.Error(), "b") {
		t.Fatalf("all unavailable: %v", err)
	}
	if err := (chain{fakePresence{err: failing("a")}, fakePresence{}}).Confirm(context.Background(), hw.Prompt{}); err != nil {
		t.Fatalf("fallback link approves: %v", err)
	}
	var _ hw.Presence = chain{}
	if hw.NeedsTerminal(chain{soft.NewPresence(false)}) {
		t.Fatal("a chain must not block auto-spawn")
	}
}
