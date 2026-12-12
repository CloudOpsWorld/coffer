//go:build linux

package linuxhw

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"coffer/internal/hw"
)

// The test binary doubles as a fake pinentry: with COFFER_FAKE_PINENTRY
// set it speaks the server side of the dialog on stdin/stdout instead of
// running tests, so nothing here ever shows a real dialog.
func TestMain(m *testing.M) {
	if mode := os.Getenv("COFFER_FAKE_PINENTRY"); mode != "" {
		os.Exit(fakePinentry(mode, os.Stdin, os.Stdout))
	}
	os.Exit(m.Run())
}

// fakePinentry: modes "ok" (PIN "1%2\n3" sent percent-encoded over two D
// lines), "empty" (no D line), "cancel" (GPG_ERR_CANCELED), "fail" (an
// unknown error), "die" (exits at once). SETDESC's argument is written to
// $COFFER_FAKE_PINENTRY_LOG.
func fakePinentry(mode string, in io.Reader, out io.Writer) int {
	if mode == "die" {
		return 2
	}
	fmt.Fprintln(out, "OK Pleased to meet you")
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		cmd, arg, _ := strings.Cut(sc.Text(), " ")
		switch cmd {
		case "SETDESC":
			if p := os.Getenv("COFFER_FAKE_PINENTRY_LOG"); p != "" {
				os.WriteFile(p, []byte(arg), 0o600)
			}
			fmt.Fprintln(out, "OK")
		case "GETPIN":
			switch mode {
			case "ok":
				fmt.Fprintln(out, "# a comment")
				fmt.Fprintln(out, "S PASSWORD_FROM_CACHE")
				fmt.Fprintln(out, "D 1%252")
				fmt.Fprintln(out, "D %0A3")
				fmt.Fprintln(out, "OK")
			case "empty":
				fmt.Fprintln(out, "OK")
			case "cancel":
				fmt.Fprintln(out, "ERR 83886179 Operation cancelled <Pinentry>")
			default:
				fmt.Fprintln(out, "ERR 83886254 Something else <Pinentry>")
			}
		case "BYE":
			fmt.Fprintln(out, "OK closing connection")
			return 0
		default:
			fmt.Fprintln(out, "OK")
		}
	}
	return 0
}

func TestAssuanDecode(t *testing.T) {
	for in, want := range map[string]string{
		"":             "",
		"abc":          "abc",
		"a%0Ab":        "a\nb",
		"a%0ab":        "a\nb",
		"100%25":       "100%",
		"%25%250A":     "%%0A",
		"%0D%0A%00":    "\r\n\x00",
		"%E2%82%AC":    "€",
		"plain+space ": "plain+space ",
	} {
		got, err := assuanDecode(make([]byte, 0, 64), []byte(in))
		if err != nil || string(got) != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"%", "%2", "a%2", "%zz", "%2g", "%%", "%-1"} {
		if _, err := assuanDecode(make([]byte, 0, 64), []byte(in)); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	// Never grows past the caller's capacity.
	if _, err := assuanDecode(make([]byte, 0, 2), []byte("abc")); err == nil {
		t.Error("overflow accepted")
	}
}

func TestAssuanEscape(t *testing.T) {
	if got := assuanEscape("50% off\r\nnext\x01", 100); got != "50%25 off%0D%0Anext%01" {
		t.Fatal(got)
	}
	// Cut at a rune boundary, never splitting an escape.
	if got := assuanEscape("ab%cd", 4); got != "ab" {
		t.Fatal(got)
	}
	if got := assuanEscape("a€b", 3); got != "a" {
		t.Fatal(got)
	}
}

// fakeServer runs fakePinentry over pipes for assuanGetPIN.
func runAssuan(t *testing.T, mode, desc string) ([]byte, error) {
	t.Helper()
	cr, sw := io.Pipe() // server -> client
	sr, cw := io.Pipe() // client -> server
	go func() {
		fakePinentry(mode, sr, sw)
		sw.Close()
	}()
	pin, err := assuanGetPIN(cr, cw, desc, time.Minute)
	cw.Close()
	return pin, err
}

func TestAssuanGetPIN(t *testing.T) {
	pin, err := runAssuan(t, "ok", "coffer: unlock x")
	if err != nil || string(pin) != "1%2\n3" {
		t.Fatalf("%q %v", pin, err)
	}
	pin, err = runAssuan(t, "empty", "d")
	if err != nil || len(pin) != 0 {
		t.Fatalf("%q %v", pin, err)
	}
	if _, err := runAssuan(t, "cancel", "d"); !errors.Is(err, hw.ErrDenied) {
		t.Fatal(err)
	}
	if _, err := runAssuan(t, "fail", "d"); !errors.Is(err, hw.ErrUnavailable) {
		t.Fatal(err)
	}
}

// Refused server responses: malformed escape, an over-long PIN, an
// over-long line, INQUIRE, early EOF. None of them is echoed.
func TestAssuanRefusesGarbage(t *testing.T) {
	for name, script := range map[string]string{
		"bad escape": "OK\nOK\nOK\nOK\nOK\nOK\nD 12%3\nOK\n",
		"long pin":   "OK\nOK\nOK\nOK\nOK\nOK\nD " + strings.Repeat("9", maxPIN+1) + "\nOK\n",
		"long line":  "OK\nOK\nOK\nOK\nOK\nOK\n" + strings.Repeat("D", 3*assuanMaxLine) + "\n",
		"inquire":    "OK\nOK\nOK\nOK\nOK\nOK\nINQUIRE PIN\n",
		"eof":        "OK\nOK\nOK\n",
		"no greet":   "ERR 1 nope\n",
	} {
		os.Unsetenv("GPG_TTY")
		t.Setenv("TERM", "xterm") // one OPTION line
		pin, err := assuanGetPIN(strings.NewReader(script), io.Discard, "d", time.Minute)
		if !errors.Is(err, hw.ErrUnavailable) || pin != nil {
			t.Errorf("%s: %q %v", name, pin, err)
		}
		if err != nil && strings.Contains(err.Error(), "999") {
			t.Errorf("%s: error echoes data: %v", name, err)
		}
	}
}

func usePinentry(t *testing.T, mode string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	old := pinentryPaths
	pinentryPaths = []string{exe}
	t.Cleanup(func() { pinentryPaths = old })
	t.Setenv("COFFER_FAKE_PINENTRY", mode)
	log := t.TempDir() + "/desc"
	t.Setenv("COFFER_FAKE_PINENTRY_LOG", log)
	return log
}

func TestPinentryAskProcess(t *testing.T) {
	log := usePinentry(t, "ok")
	pin, err := PinentryAsk("coffer: unlock 50% of\nit")
	if err != nil || string(pin) != "1%2\n3" {
		t.Fatalf("%q %v", pin, err)
	}
	desc, _ := os.ReadFile(log)
	if string(desc) != "coffer: unlock 50%25 of%0Ait" {
		t.Fatalf("SETDESC %q", desc)
	}
	usePinentry(t, "cancel")
	if _, err := PinentryAsk("d"); !errors.Is(err, hw.ErrDenied) {
		t.Fatal(err)
	}
	usePinentry(t, "die")
	if _, err := PinentryAsk("d"); !errors.Is(err, hw.ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestPinentryMissing(t *testing.T) {
	old := pinentryPaths
	pinentryPaths = []string{t.TempDir() + "/nope", t.TempDir()} // missing; a directory
	t.Cleanup(func() { pinentryPaths = old })
	_, err := PinentryAsk("d")
	if !errors.Is(err, hw.ErrUnavailable) || !strings.Contains(err.Error(), "install pinentry (OS package)") {
		t.Fatal(err)
	}
}

// The default search list is absolute paths only (no $PATH lookup).
func TestPinentryPathsAbsolute(t *testing.T) {
	for _, p := range pinentryPaths {
		if !strings.HasPrefix(p, "/") {
			t.Errorf("%q is not absolute", p)
		}
	}
}
