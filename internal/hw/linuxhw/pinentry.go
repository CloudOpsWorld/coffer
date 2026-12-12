//go:build linux

package linuxhw

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"coffer/internal/hw"
	"coffer/internal/secmem"
)

// pinentryPaths are the absolute paths tried, in order. coffer never
// searches $PATH for pinentry: a directory early in PATH (often user
// writable, e.g. ~/.local/bin) could otherwise plant a fake dialog that
// sees every PIN. The program runs directly, never through a shell.
var pinentryPaths = []string{
	"/usr/bin/pinentry",
	"/usr/local/bin/pinentry",
	"/run/current-system/sw/bin/pinentry", // NixOS
}

// pinentryTimeout is passed to pinentry (SETTIMEOUT); the process is
// killed pinentryGrace later if it is still running.
var pinentryTimeout = 60 * time.Second

const pinentryGrace = 10 * time.Second

const (
	assuanMaxLine = 1000 // Assuan line limit, including the command
	maxPIN        = 256  // bytes, after percent-decoding
)

// GPG error codes (low 16 bits of an Assuan ERR code) that mean the user
// declined: GPG_ERR_TIMEOUT, GPG_ERR_CANCELED, GPG_ERR_NOT_CONFIRMED.
var pinentryDeclined = map[uint32]bool{62: true, 99: true, 114: true}

// PinentryAsk shows desc in the OS pinentry dialog and returns the PIN
// typed (empty if none). It speaks Assuan over the program's stdin and
// stdout: SETDESC, SETPROMPT, GETPIN. The caller must wipe the result.
// Cancelling or the dialog timing out is hw.ErrDenied; a missing or
// failing pinentry is hw.ErrUnavailable.
func PinentryAsk(desc string) ([]byte, error) {
	path := findPinentry()
	if path == "" {
		return nil, fmt.Errorf("%w: install pinentry (OS package)", hw.ErrUnavailable)
	}
	cmd := exec.Command(path)
	cmd.Env = os.Environ()
	cmd.Stderr = nil // discarded
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("%w: pinentry: %v", hw.ErrUnavailable, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("%w: pinentry: %v", hw.ErrUnavailable, err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%w: pinentry: %v", hw.ErrUnavailable, err)
	}
	kill := time.AfterFunc(pinentryTimeout+pinentryGrace, func() { cmd.Process.Kill() })
	defer kill.Stop()
	pin, err := assuanGetPIN(stdout, stdin, desc, pinentryTimeout)
	io.WriteString(stdin, "BYE\n")
	stdin.Close()
	// Only the dialog result matters: a pinentry that fails after
	// answering does not void the answer.
	cmd.Wait()
	return pin, err
}

// findPinentry returns the first pinentryPaths entry that is an
// executable regular file.
func findPinentry() string {
	for _, p := range pinentryPaths {
		fi, err := os.Stat(p)
		if err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// assuanGetPIN runs the client side of the pinentry dialog on r/w.
func assuanGetPIN(r io.Reader, w io.Writer, desc string, timeout time.Duration) ([]byte, error) {
	lr := &assuanReader{r: r}
	defer lr.wipe()
	fail := func(err error) ([]byte, error) {
		if errors.Is(err, hw.ErrDenied) || errors.Is(err, hw.ErrUnavailable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: pinentry: %v", hw.ErrUnavailable, err)
	}
	// Greeting.
	if _, err := lr.expectOK(nil); err != nil {
		return fail(err)
	}
	cmds := []string{}
	if tty := os.Getenv("GPG_TTY"); tty != "" {
		cmds = append(cmds, "OPTION ttyname="+assuanEscape(tty, assuanMaxLine))
	}
	if term := os.Getenv("TERM"); term != "" {
		cmds = append(cmds, "OPTION ttytype="+assuanEscape(term, assuanMaxLine))
	}
	for _, c := range cmds {
		if err := assuanSend(w, c); err != nil {
			return fail(err)
		}
		lr.expectOK(nil) // options a pinentry does not know are not fatal
	}
	for _, c := range []string{
		"SETTITLE coffer",
		"SETDESC " + assuanEscape(desc, assuanMaxLine-len("SETDESC ")-1),
		"SETPROMPT PIN:",
		"SETTIMEOUT " + strconv.Itoa(int(timeout/time.Second)),
	} {
		if err := assuanSend(w, c); err != nil {
			return fail(err)
		}
		if _, err := lr.expectOK(nil); err != nil {
			return fail(err)
		}
	}
	if err := assuanSend(w, "GETPIN"); err != nil {
		return fail(err)
	}
	pin := make([]byte, 0, maxPIN)
	pin, err := lr.expectOK(pin)
	if err != nil {
		secmem.Wipe(pin[:cap(pin)])
		return fail(err)
	}
	return pin, nil
}

func assuanSend(w io.Writer, line string) error {
	_, err := io.WriteString(w, line+"\n")
	return err
}

// assuanEscape percent-escapes '%', CR, LF and every other control byte,
// cutting s (at a rune boundary) so the result fits max bytes.
func assuanEscape(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		var enc string
		if r < 0x20 || r == '%' || r == 0x7f {
			enc = fmt.Sprintf("%%%02X", r)
		} else {
			enc = string(r)
		}
		if b.Len()+len(enc) > max {
			break
		}
		b.WriteString(enc)
	}
	return b.String()
}

// assuanDecode appends the percent-decoding of src to dst. A '%' must be
// followed by two hex digits; the result may not exceed cap(dst) (so dst
// never reallocates and leaves no copy of a PIN behind).
func assuanDecode(dst, src []byte) ([]byte, error) {
	for i := 0; i < len(src); i++ {
		c := src[i]
		if c == '%' {
			if i+2 >= len(src) {
				return dst, errors.New("malformed percent escape")
			}
			hi, ok1 := unhexByte(src[i+1])
			lo, ok2 := unhexByte(src[i+2])
			if !ok1 || !ok2 {
				return dst, errors.New("malformed percent escape")
			}
			c = hi<<4 | lo
			i += 2
		}
		if len(dst) == cap(dst) {
			return dst, errors.New("data too long")
		}
		dst = append(dst, c)
	}
	return dst, nil
}

func unhexByte(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// assuanReader reads Assuan lines into a buffer it owns (no bufio, whose
// buffer would keep a copy of the PIN line), wiped by wipe.
type assuanReader struct {
	r          io.Reader
	buf        [2 * assuanMaxLine]byte
	start, end int
}

func (a *assuanReader) wipe() { secmem.Wipe(a.buf[:]) }

// line returns the next line without its '\n'; the slice is valid until
// the next call.
func (a *assuanReader) line() ([]byte, error) {
	for {
		if i := bytes.IndexByte(a.buf[a.start:a.end], '\n'); i >= 0 {
			l := a.buf[a.start : a.start+i]
			a.start += i + 1
			return l, nil
		}
		if a.end-a.start > assuanMaxLine {
			return nil, errors.New("line too long")
		}
		if a.start > 0 {
			n := copy(a.buf[:], a.buf[a.start:a.end])
			secmem.Wipe(a.buf[n:a.end])
			a.start, a.end = 0, n
		}
		n, err := a.r.Read(a.buf[a.end:])
		a.end += n
		if n == 0 && err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
}

// expectOK reads lines up to OK or ERR. D lines are percent-decoded into
// data (nil: D lines are refused); comments and status lines are skipped.
func (a *assuanReader) expectOK(data []byte) ([]byte, error) {
	for {
		l, err := a.line()
		if err != nil {
			return data, err
		}
		switch {
		case bytes.Equal(l, []byte("OK")) || bytes.HasPrefix(l, []byte("OK ")):
			return data, nil
		case bytes.HasPrefix(l, []byte("ERR ")) || bytes.Equal(l, []byte("ERR")):
			return data, assuanErr(string(l))
		case bytes.HasPrefix(l, []byte("D ")):
			if data == nil {
				return data, errors.New("unexpected data line")
			}
			data, err = assuanDecode(data, l[2:])
			if err != nil {
				return data, err
			}
		case bytes.HasPrefix(l, []byte("#")), bytes.HasPrefix(l, []byte("S ")), bytes.Equal(l, []byte("S")):
		default:
			// INQUIRE and anything else: pinentry never asks coffer for
			// data. The line is not echoed (it could hold a PIN).
			return data, errors.New("unexpected pinentry response")
		}
	}
}

// assuanErr maps "ERR <code> <text>": a declined dialog is hw.ErrDenied.
func assuanErr(line string) error {
	f := strings.Fields(line)
	if len(f) >= 2 {
		if code, err := strconv.ParseUint(f[1], 10, 32); err == nil && pinentryDeclined[uint32(code)&0xffff] {
			return fmt.Errorf("%w: PIN entry cancelled", hw.ErrDenied)
		}
	}
	text := line
	if len(text) > 120 {
		text = text[:120]
	}
	if !utf8.ValidString(text) {
		text = "ERR (unprintable)"
	}
	return fmt.Errorf("%w: pinentry: %s", hw.ErrUnavailable, hw.CleanText(text))
}
