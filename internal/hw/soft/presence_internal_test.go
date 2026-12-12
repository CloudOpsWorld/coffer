package soft

import (
	"context"
	"errors"
	"io"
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

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("input/output error") }

// M-new-1: end of input (Ctrl-D, terminal closed) at the y/N question is a
// "no"; only a real read error means the prompt could not be answered.
func TestReadAnswer(t *testing.T) {
	cases := []struct {
		name string
		in   io.Reader
		want error
	}{
		{"eof", strings.NewReader(""), hw.ErrDenied},
		{"yes", strings.NewReader("y\n"), nil},
		{"yes-word-no-newline", strings.NewReader("YES"), nil},
		{"no", strings.NewReader("n\n"), hw.ErrDenied},
		{"empty-line", strings.NewReader("\n"), hw.ErrDenied},
		{"read-error", errReader{}, hw.ErrUnavailable},
	}
	for _, c := range cases {
		err := readAnswer(c.in)
		if c.want == nil {
			if err != nil {
				t.Errorf("%s: %v, want nil", c.name, err)
			}
			continue
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if c.want == hw.ErrDenied && errors.Is(err, hw.ErrUnavailable) {
			t.Errorf("%s: %v is also ErrUnavailable", c.name, err)
		}
	}
}
