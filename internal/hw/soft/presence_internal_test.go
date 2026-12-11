package soft

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"coffer/internal/hw"
)

// A presence prompt without a terminal is ErrUnavailable (never ErrDenied)
// and carries the cause, and the interactive presence says it needs one.
func TestPresenceWithoutTerminal(t *testing.T) {
	old := openTTY
	t.Cleanup(func() { openTTY = old })
	openTTY = func() (*os.File, *os.File, error) {
		return nil, nil, errors.New("open /dev/tty: no such device or address")
	}
	err := NewPresence(false).Confirm(context.Background(), hw.Prompt{Item: "x"})
	if !errors.Is(err, hw.ErrUnavailable) || errors.Is(err, hw.ErrDenied) {
		t.Fatalf("Confirm without a terminal = %v, want ErrUnavailable", err)
	}
	if !strings.Contains(err.Error(), "no such device or address") {
		t.Fatalf("Confirm error %q drops the cause", err)
	}
	if !hw.NeedsTerminal(NewPresence(false)) {
		t.Fatal("interactive presence: NeedsTerminal = false")
	}
	if hw.NeedsTerminal(NewPresence(true)) || hw.NeedsTerminal(NewDenyingPresence()) {
		t.Fatal("automatic / denying presence: NeedsTerminal = true")
	}
}
