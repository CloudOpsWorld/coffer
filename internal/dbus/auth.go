package dbus

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// maxAuthLine bounds one SASL line from the server.
const maxAuthLine = 512

// ErrAuth reports a failed SASL handshake.
var ErrAuth = errors.New("dbus: authentication failed")

// authExternal runs the client side of SASL EXTERNAL (D-Bus spec,
// "Authentication Protocol"): a NUL byte, then "AUTH EXTERNAL <hex>" where
// <hex> is the hex encoding of the ASCII decimal uid; the server's kernel
// peer credentials must match it. Unix fd passing is never negotiated.
// It returns the server GUID.
func authExternal(rw io.ReadWriter, uid int) (string, error) {
	if uid < 0 {
		return "", fmt.Errorf("%w: no unix uid on this platform", ErrAuth)
	}
	id := hex.EncodeToString([]byte(strconv.Itoa(uid)))
	if _, err := io.WriteString(rw, "\x00AUTH EXTERNAL "+id+"\r\n"); err != nil {
		return "", err
	}
	line, err := readAuthLine(rw)
	if err != nil {
		return "", err
	}
	cmd, arg, _ := strings.Cut(line, " ")
	switch cmd {
	case "OK":
		if len(arg) != 32 {
			return "", fmt.Errorf("%w: malformed server GUID", ErrAuth)
		}
		if _, err := hex.DecodeString(arg); err != nil {
			return "", fmt.Errorf("%w: malformed server GUID", ErrAuth)
		}
	case "REJECTED":
		return "", fmt.Errorf("%w: EXTERNAL rejected (server offers %q)", ErrAuth, arg)
	default:
		return "", fmt.Errorf("%w: unexpected server reply %q", ErrAuth, cmd)
	}
	if _, err := io.WriteString(rw, "BEGIN\r\n"); err != nil {
		return "", err
	}
	return arg, nil
}

// readAuthLine reads one CRLF-terminated line byte by byte (so nothing past
// it is consumed), at most maxAuthLine bytes, printable ASCII only.
func readAuthLine(r io.Reader) (string, error) {
	var b []byte
	var c [1]byte
	for {
		if _, err := io.ReadFull(r, c[:]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return "", fmt.Errorf("%w: %v", ErrAuth, err)
		}
		if c[0] == '\n' {
			if len(b) == 0 || b[len(b)-1] != '\r' {
				return "", fmt.Errorf("%w: line not CRLF-terminated", ErrAuth)
			}
			return string(b[:len(b)-1]), nil
		}
		if c[0] != '\r' && (c[0] < 0x20 || c[0] > 0x7e) {
			return "", fmt.Errorf("%w: non-ASCII byte in server line", ErrAuth)
		}
		if len(b) >= maxAuthLine {
			return "", fmt.Errorf("%w: server line longer than %d bytes", ErrAuth, maxAuthLine)
		}
		b = append(b, c[0])
	}
}
