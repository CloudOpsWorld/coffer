//go:build !windows

package cli

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"runtime"

	"coffer/internal/secmem"
)

// systemClipboard drives the platform clipboard tool (spec §11.2): pbcopy /
// pbpaste on macOS; wl-copy / wl-paste under Wayland, else xclip on Linux
// and other Unix. Its token is an HMAC of the content under a random key,
// so Holds can compare a read-back without keeping the secret.
type systemClipboard struct{}

type clipTool struct {
	copy, paste, clear []string
}

func findClipTool() (clipTool, error) {
	have := func(n string) bool { _, err := exec.LookPath(n); return err == nil }
	if runtime.GOOS == "darwin" {
		return clipTool{copy: []string{"pbcopy"}, paste: []string{"pbpaste"}}, nil
	}
	if os.Getenv("WAYLAND_DISPLAY") != "" && have("wl-copy") {
		return clipTool{copy: []string{"wl-copy"}, paste: []string{"wl-paste", "--no-newline"},
			clear: []string{"wl-copy", "--clear"}}, nil
	}
	if have("xclip") {
		return clipTool{copy: []string{"xclip", "-selection", "clipboard", "-in"},
			paste: []string{"xclip", "-selection", "clipboard", "-out"}}, nil
	}
	if have("wl-copy") {
		return clipTool{copy: []string{"wl-copy"}, paste: []string{"wl-paste", "--no-newline"},
			clear: []string{"wl-copy", "--clear"}}, nil
	}
	return clipTool{}, errors.New("no clipboard tool found: install wl-clipboard (Wayland) or xclip (X11)")
}

type clipToken struct{ key, mac []byte }

func macOf(key, b []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return m.Sum(nil)
}

func runWithInput(argv []string, in []byte) error {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = bytes.NewReader(in)
	return cmd.Run()
}

func (systemClipboard) Write(secret []byte) (any, error) {
	t, err := findClipTool()
	if err != nil {
		return nil, err
	}
	if err := runWithInput(t.copy, secret); err != nil {
		return nil, errors.New("clipboard tool " + t.copy[0] + " failed: " + err.Error())
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return clipToken{key: key, mac: macOf(key, secret)}, nil
}

func (systemClipboard) Holds(tok any) bool {
	ct, ok := tok.(clipToken)
	if !ok {
		return false
	}
	t, err := findClipTool()
	if err != nil {
		return false
	}
	var out bytes.Buffer
	cmd := exec.Command(t.paste[0], t.paste[1:]...)
	cmd.Stdout = &out
	err = cmd.Run()
	b := out.Bytes()
	defer secmem.Wipe(b)
	return err == nil && hmac.Equal(macOf(ct.key, b), ct.mac)
}

func (systemClipboard) Clear() error {
	t, err := findClipTool()
	if err != nil {
		return err
	}
	if t.clear != nil {
		return exec.Command(t.clear[0], t.clear[1:]...).Run()
	}
	return runWithInput(t.copy, nil)
}

// Available reports whether a clipboard tool exists (checked before the
// secret is fetched).
func (systemClipboard) Available() error {
	_, err := findClipTool()
	return err
}
