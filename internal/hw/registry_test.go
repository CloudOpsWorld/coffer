package hw

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type stubBackend struct{ name, dir string }

func (b stubBackend) Name() string                        { return b.name }
func (stubBackend) Strength() Strength                    { return StrengthNone }
func (stubBackend) Enroll([]byte) ([]byte, error)         { return nil, nil }
func (stubBackend) Secret([]byte, Prompt) ([]byte, error) { return nil, nil }
func (stubBackend) Delete([]byte) error                   { return nil }

func TestLookupUnknownBackend(t *testing.T) {
	_, err := Lookup("no-such-backend-xyz", t.TempDir())
	if !errors.Is(err, ErrUnknownBackend) {
		t.Fatalf("err = %v, want ErrUnknownBackend", err)
	}
	if !strings.Contains(err.Error(), `"no-such-backend-xyz"`) {
		t.Fatalf("error %q does not name the backend", err)
	}
}

func TestRegisterLookup(t *testing.T) {
	Register("stub-registry-test", func(dir string) (Backend, error) {
		return stubBackend{name: "stub-registry-test", dir: dir}, nil
	})
	be, err := Lookup("stub-registry-test", "/some/dir")
	if err != nil {
		t.Fatal(err)
	}
	if sb := be.(stubBackend); sb.dir != "/some/dir" {
		t.Fatalf("constructor got dir %q", sb.dir)
	}
	// A constructor that returns a backend under another name is refused:
	// the slot would then be opened by a backend it does not belong to.
	Register("stub-liar", func(string) (Backend, error) { return stubBackend{name: "other"}, nil })
	if _, err := Lookup("stub-liar", ""); err == nil {
		t.Fatal("Lookup accepted a backend whose Name differs from the registered name")
	}
	// A constructor error is passed on, naming the backend.
	Register("stub-fails", func(string) (Backend, error) { return nil, ErrHardwareGone })
	if _, err := Lookup("stub-fails", ""); !errors.Is(err, ErrHardwareGone) || !strings.Contains(err.Error(), "stub-fails") {
		t.Fatalf("constructor error: %v", err)
	}
}

func TestSanitizePrompt(t *testing.T) {
	p := SanitizePrompt(Prompt{Item: "a", Requester: "b", Reason: "c"}, strings.ToUpper)
	if p != (Prompt{Item: "A", Requester: "B", Reason: "C"}) {
		t.Fatalf("SanitizePrompt = %+v", p)
	}
}

func TestCleanText(t *testing.T) {
	if got := CleanText("a\x1b[2J‮b c\n"); got != "a?[2J?b c?" {
		t.Fatalf("CleanText = %q", got)
	}
	if got := CleanText(strings.Repeat("x", 300)); len([]rune(got)) != 256 {
		t.Fatalf("CleanText length %d", len([]rune(got)))
	}
}

func TestLockoutError(t *testing.T) {
	var err error = &LockoutError{RetryAfter: 90 * time.Minute}
	var le *LockoutError
	if !errors.As(err, &le) || le.RetryAfter != 90*time.Minute {
		t.Fatalf("errors.As: %v", err)
	}
	if !strings.Contains(err.Error(), "1h30m") {
		t.Fatalf("message %q lacks the wait", err)
	}
}
