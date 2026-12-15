package cli

import (
	"errors"
	"strings"
	"testing"
)

// fakeTTY is a terminal the user answers in bursts: one typed answer, or
// one paste of several lines. A burst arrives when coffer reads and
// nothing is waiting; DiscardInput drops what is waiting.
type fakeTTY struct {
	bursts   [][]string
	buf      []string
	discards int
	dropped  []string
}

func (f *fakeTTY) readLine() (string, error) {
	if len(f.buf) == 0 {
		if len(f.bursts) == 0 {
			return "", errors.New("test: no input")
		}
		f.buf, f.bursts = f.bursts[0], f.bursts[1:]
	}
	l := f.buf[0]
	f.buf = f.buf[1:]
	return l, nil
}

func (f *fakeTTY) discard() bool {
	f.discards++
	f.dropped = append(f.dropped, f.buf...)
	n := len(f.buf)
	f.buf = nil
	return n > 0
}

// paste is s as one burst of lines.
func paste(s string) []string { return strings.Split(strings.TrimSuffix(s, "\n"), "\n") }

// left fails the test if the terminal holds input coffer did not read
// (it would reach the next prompt or the shell).
func (f *fakeTTY) left(t *testing.T) {
	t.Helper()
	if len(f.buf) != 0 || len(f.bursts) != 0 {
		t.Fatalf("input left unread: %q, then %q", f.buf, f.bursts)
	}
}

// A pasted armored key at an interactive prompt is read whole, up to its
// END line: the next prompt gets the next answer, and nothing is left for
// the shell. Input pasted after the END line is dropped, with a note.
func TestPromptReadsPastedArmorWhole(t *testing.T) {
	priv := testArmor("PGP PRIVATE KEY BLOCK", 0xc5)
	pub := testArmor("PGP PUBLIC KEY BLOCK", 0xc6)
	h := newHarness(t)
	h.initUnlocked()
	// Template order: private-key, passphrase, public-key, fingerprint,
	// user-id, expires.
	tty := &fakeTTY{bursts: [][]string{paste(priv), {"pgp-PASSPHRASE"}, append(paste(pub), "trailing junk"),
		{"0123 4567"}, {"Ann <ann@example.test>"}, {""}}}
	h.tty = tty
	h.prompts = nil
	h.mustRun("add", "k", "--type", "pgp-key")
	tty.left(t)
	// The secret key is one echo-off read: one prompt for all its lines.
	if len(h.prompts) < 2 || !strings.HasPrefix(h.prompts[0], "private-key (pgp-private-key, secret)") ||
		!strings.HasPrefix(h.prompts[1], "passphrase (") {
		t.Fatalf("prompts %q", h.prompts)
	}
	if len(tty.dropped) != 1 || tty.dropped[0] != "trailing junk" {
		t.Fatalf("dropped %q", tty.dropped)
	}
	if !strings.Contains(h.errb.String(), "ignored the input after the value of public-key") {
		t.Fatalf("stderr %q", h.errb.String())
	}
	h.tty = nil
	for field, want := range map[string]string{"private-key": strings.TrimSuffix(priv, "\n"), "passphrase": "pgp-PASSPHRASE",
		"public-key": strings.TrimSuffix(pub, "\n"), "fingerprint": "0123 4567", "user-id": "Ann <ann@example.test>"} {
		h.mustRun("get", "k", "--field", field)
		if h.out.String() != want {
			t.Fatalf("%s = %q, want %q", field, h.out.String(), want)
		}
	}
	if m := h.show("k"); len(m.Fields) != 5 {
		t.Fatalf("fields %+v", m.Fields)
	}

	// edit --secret reads the new private key the same way.
	priv2 := testArmor("PGP PRIVATE KEY BLOCK", 0x95) // legacy packet header
	tty = &fakeTTY{bursts: [][]string{paste(priv2)}}
	h.tty = tty
	h.mustRun("edit", "k", "--secret")
	tty.left(t)
	h.tty = nil
	h.mustRun("get", "k")
	if h.out.String() != strings.TrimSuffix(priv2, "\n") {
		t.Fatalf("get after edit = %q", h.out.String())
	}
}

// An age-keygen key file (three lines) pasted at the multiline key prompt
// goes entirely into key, ended by the "." line; the next prompt gets the
// next answer.
func TestPromptReadsMultilineUpToDot(t *testing.T) {
	age := "# created: 2026-12-15T10:00:00Z\n# public key: age1exampleexampleexample\nAGE-SECRET-KEY-1EXAMPLEEXAMPLE"
	h := newHarness(t)
	h.initUnlocked()
	// Template order: algorithm, key-id, key, purpose.
	tty := &fakeTTY{bursts: [][]string{{"age"}, {""}, paste(age), {"."}, {"backups"}}}
	h.tty = tty
	h.prompts = nil
	h.mustRun("add", "a", "--type", "encryption-key")
	tty.left(t)
	if len(h.prompts) != 4 { // algorithm, key-id, key (one read, up to "."), purpose
		t.Fatalf("prompts %q", h.prompts)
	}
	if len(tty.dropped) != 0 || tty.discards == 0 {
		t.Fatalf("dropped %q, discards %d", tty.dropped, tty.discards)
	}
	if !strings.Contains(strings.Join(h.prompts, "\n"), `end it with a line holding only "."`) {
		t.Fatalf("prompts %q", h.prompts)
	}
	h.tty = nil
	h.mustRun("get", "a")
	if h.out.String() != age {
		t.Fatalf("key = %q", h.out.String())
	}
	h.mustRun("get", "a", "--field", "purpose")
	if h.out.String() != "backups" {
		t.Fatalf("purpose = %q", h.out.String())
	}
	h.mustRun("get", "a", "--field", "algorithm")
	if h.out.String() != "age" {
		t.Fatalf("algorithm = %q", h.out.String())
	}
}

// A multi-line paste into a one-line prompt is refused: nothing is
// stored, and the rest of the paste is dropped, not left for the next
// prompt or the shell.
func TestPromptRefusesPasteIntoOneLineField(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	tty := &fakeTTY{bursts: [][]string{{"ann", "hunter2", "https://example.test"}, {"never-read"}}}
	h.tty = tty
	if code := h.run("add", "l", "--type", "login"); code == 0 ||
		!strings.Contains(h.errb.String(), `more lines followed the value of "username"`) {
		t.Fatalf("exit %d, stderr %q", code, h.errb.String())
	}
	if len(tty.buf) != 0 || len(tty.dropped) != 2 {
		t.Fatalf("buf %q, dropped %q", tty.buf, tty.dropped)
	}
	h.tty = nil
	if _, err := h.client().Show("l"); err == nil {
		t.Fatal("an item was stored")
	}
}

// A lone "." (or an empty line) at a multiline prompt skips the field; a
// note typed line by line ends at its "." line.
func TestPromptMultilineSkipAndTyped(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	// Template order: username, password, url, totp, notes.
	tty := &fakeTTY{bursts: [][]string{{"ann"}, {"hunter2"}, {""}, {""}, {"."}}}
	h.tty = tty
	h.mustRun("add", "l", "--type", "login")
	tty.left(t)
	h.tty = nil
	if m := h.show("l"); len(m.Fields) != 2 {
		t.Fatalf("fields %+v", m.Fields)
	}
	tty = &fakeTTY{bursts: [][]string{{"line one"}, {""}, {"line three"}, {"."}}}
	h.tty = tty
	h.mustRun("add", "n", "--type", "secure-note")
	tty.left(t)
	h.tty = nil
	h.mustRun("get", "n")
	if h.out.String() != "line one\n\nline three" {
		t.Fatalf("body = %q", h.out.String())
	}
}
