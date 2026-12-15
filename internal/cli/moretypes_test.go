package cli

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// testArmor is an ASCII-armored block of label around packet-looking
// bytes (first octet tag), with a header and lines of 64.
func testArmor(label string, tag byte) string {
	data := append([]byte{tag, 0x80}, bytes.Repeat([]byte{0x04, 0x5a, 0x11, 0xee}, 50)...)
	enc := base64.StdEncoding.EncodeToString(data)
	var b strings.Builder
	b.WriteString("-----BEGIN " + label + "-----\nComment: cli test\n\n")
	for len(enc) > 64 {
		b.WriteString(enc[:64] + "\n")
		enc = enc[64:]
	}
	b.WriteString(enc + "\n-----END " + label + "-----\n")
	return b.String()
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Each later type: add (the main field from --stdin, the prompt or
// --file, plain fields from --field, multi-line and file fields from
// --file, other secrets prompted), show (plain values, no secret), get (the main field) and
// get --field for a plain and a secret field.
func TestAddShowGetLaterTypes(t *testing.T) {
	priv := testArmor("PGP PRIVATE KEY BLOCK", 0xc5)
	pub := testArmor("PGP PUBLIC KEY BLOCK", 0xc6)
	cases := []struct {
		typ, main string
		stdin     bool // main from --stdin (then nothing is asked); else from args or the prompt
		args      []string
		secrets   []string          // prompted secret fields, in template order
		plain     map[string]string // plain fields and their stored value
		secret    map[string]string // a secret field to get --field
	}{
		{"pgp-key", priv, false,
			[]string{"--file", "private-key=" + writeTemp(t, "key.asc", priv), "--file", "public-key=" + writeTemp(t, "pub.asc", pub), "--field", "fingerprint=0123 4567 89AB CDEF",
				"--field", "user-id=Ann <ann@example.test>", "--field", "expires=2030-01-31"},
			[]string{"pgp-PASSPHRASE"},
			map[string]string{"public-key": pub, "fingerprint": "0123 4567 89AB CDEF", "user-id": "Ann <ann@example.test>", "expires": "2030-01-31"},
			map[string]string{"passphrase": "pgp-PASSPHRASE"}},
		{"cloud-credential", "cloud-SECRET-KEY", true,
			[]string{"--field", "provider=aws", "--field", "account=123456789012", "--field", "key-id=AKIAEXAMPLE",
				"--field", "region=eu-west-1", "--file", "key-file=" + writeTemp(t, "sa.json", `{"type":"service_account"}`)},
			nil,
			map[string]string{"provider": "aws", "account": "123456789012", "key-id": "AKIAEXAMPLE", "region": "eu-west-1"},
			map[string]string{"key-file": `{"type":"service_account"}`}},
		{"oauth-client", "oauth-CLIENT-SECRET", true,
			[]string{"--field", "issuer=https://id.example.test", "--field", "client-id=client-1",
				"--field", "redirect-uri=https://app.example.test/cb", "--field", "scopes=openid email"},
			nil,
			map[string]string{"issuer": "https://id.example.test", "client-id": "client-1", "redirect-uri": "https://app.example.test/cb", "scopes": "openid email"},
			nil},
		{"encryption-key", "AGE-SECRET-KEY-1EXAMPLE\n# created: today", true,
			[]string{"--field", "algorithm=age", "--field", "key-id=age1example", "--field", "purpose=backups"},
			nil,
			map[string]string{"algorithm": "age", "key-id": "age1example", "purpose": "backups"},
			nil},
		{"disk-recovery-key", "111111-222222-333333-444444-555555-666666-777777-888888", true,
			[]string{"--field", "device=laptop", "--field", "system=BitLocker", "--field", "key-id=ABCD-1234"},
			nil,
			map[string]string{"device": "laptop", "system": "BitLocker", "key-id": "ABCD-1234"},
			nil},
		{"vpn", "vpn-PASSWORD", false,
			[]string{"--field", "server=vpn.example.test", "--field", "username=ann",
				"--file", "config=" + writeTemp(t, "wg0.conf", "[Interface]\nPrivateKey = x\n")},
			[]string{"vpn-PASSWORD", "vpn-PSK"},
			map[string]string{"server": "vpn.example.test", "username": "ann"},
			map[string]string{"pre-shared-key": "vpn-PSK", "config": "[Interface]\nPrivateKey = x\n"}},
	}
	h := newHarness(t)
	h.initUnlocked()
	for _, c := range cases {
		name := "it-" + c.typ
		args := append([]string{"add", name, "--type", c.typ}, c.args...)
		if c.stdin {
			h.stdin = c.main + "\n"
			args = append(args, "--stdin")
		}
		h.secrets = c.secrets
		h.mustRun(args...)
		m := h.show(name)
		if m.Type != c.typ {
			t.Fatalf("%s stored as %s", c.typ, m.Type)
		}
		for k, v := range c.plain {
			if f := mustField(t, m, k); f.Level != "plain" || f.Value != v {
				t.Fatalf("%s/%s = %+v, want plain %q", c.typ, k, f, v)
			}
		}
		h.mustRun("show", name)
		out := h.out.String()
		for _, s := range append([]string{c.main}, values(c.secret)...) {
			if strings.Contains(out, s) {
				t.Fatalf("%s: show printed a secret:\n%s", c.typ, out)
			}
		}
		if !strings.Contains(out, "type:") || !strings.Contains(out, c.typ) {
			t.Fatalf("%s: show:\n%s", c.typ, out)
		}
		h.mustRun("get", name)
		if h.out.String() != c.main {
			t.Fatalf("%s: get = %q, want %q", c.typ, h.out.String(), c.main)
		}
		for k, v := range c.plain {
			h.mustRun("get", name, "--field", k)
			if h.out.String() != v {
				t.Fatalf("%s: get --field %s = %q, want %q", c.typ, k, h.out.String(), v)
			}
		}
		for k, v := range c.secret {
			h.mustRun("get", name, "--field", k)
			if h.out.String() != v {
				t.Fatalf("%s: get --field %s = %q, want %q", c.typ, k, h.out.String(), v)
			}
		}
	}
}

func values(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// A pgp-key private key or public key that is not an armored OpenPGP
// block is refused, and nothing is stored.
func TestAddPGPKeyRefusesBadArmor(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.stdin = testArmor("PGP PUBLIC KEY BLOCK", 0xc6) // a public block as the private key
	if code := h.run("add", "k", "--type", "pgp-key", "--stdin"); code == 0 ||
		!strings.Contains(h.errb.String(), "OpenPGP private key") {
		t.Fatalf("public block as private key: exit %d, stderr %q", code, h.errb.String())
	}
	h.stdin = testArmor("PGP PRIVATE KEY BLOCK", 0xc5)
	bad := strings.Replace(testArmor("PGP PUBLIC KEY BLOCK", 0xc6), "-----END PGP PUBLIC", "-----END PGP PRIVATE", 1)
	if code := h.run("add", "k", "--type", "pgp-key", "--stdin", "--file", "public-key="+writeTemp(t, "bad.asc", bad)); code == 0 ||
		!strings.Contains(h.errb.String(), "OpenPGP public key") {
		t.Fatalf("mismatched END: exit %d, stderr %q", code, h.errb.String())
	}
	if _, err := h.client().Show("k"); err == nil {
		t.Fatal("an item was stored")
	}
}

// crypto-wallet's recovery phrase is locked by default, like card pin
// (items-v2 Q4): add asks for a lock password with the I understand
// confirmation, get --field recovery-phrase asks for the lock password,
// and --no-lock stores it secret, below its template level. The main
// field is the password: a plain get never gives the phrase.
func TestCryptoWalletLockedDefault(t *testing.T) {
	h := newHarnessOpt(t, cheapLocks)
	h.initUnlocked()
	phrase := "abandon ability able about above absent\nabsorb abstract absurd abuse access accident"
	phraseFile := writeTemp(t, "phrase.txt", phrase)
	// The phrase from a file; the password prompted; then the lock.
	h.lines = []string{iUnderstand}
	h.secrets = []string{"wallet-PASSWORD", lockPassA, lockPassA}
	h.mustRun("add", "w", "--type", "crypto-wallet", "--file", "recovery-phrase="+phraseFile,
		"--field", "wallet=hardware", "--field", "address=bc1qexample")
	m := h.show("w")
	if f := mustField(t, m, "recovery-phrase"); f.Level != "locked" || f.Kind != "multiline" || !m.Locked {
		t.Fatalf("recovery-phrase %+v, item locked %v", f, m.Locked)
	}
	if f := mustField(t, m, "password"); f.Level != "secret" {
		t.Fatalf("password %+v", f)
	}
	h.mustRun("show", "w")
	if out := h.out.String(); strings.Contains(out, "abandon") || !regexp.MustCompile(`recovery-phrase \(locked\): \(locked\)`).MatchString(out) {
		t.Fatalf("show:\n%s", out)
	}
	// get: the password (the main field), no lock password asked.
	h.prompts, h.secrets = nil, nil
	h.mustRun("get", "w")
	if h.out.String() != "wallet-PASSWORD" || len(h.prompts) != 0 {
		t.Fatalf("get = %q, prompts %q", h.out.String(), h.prompts)
	}
	h.secrets = []string{lockPassA}
	h.mustRun("get", "w", "--field", "recovery-phrase")
	if h.out.String() != phrase {
		t.Fatalf("get --field recovery-phrase = %q", h.out.String())
	}
	if len(h.prompts) != 1 || h.prompts[0] != "Lock password for w: " {
		t.Fatalf("prompts %q", h.prompts)
	}
	h.secrets = []string{lockPassB}
	if code := h.run("get", "w", "--field", "recovery-phrase"); code == 0 || strings.Contains(h.out.String(), "abandon") {
		t.Fatalf("wrong lock password: exit %d, out %q", code, h.out.String())
	}

	// Without the exact confirmation nothing is stored.
	h.stdin = "wallet-PASSWORD\n"
	h.lines = []string{"i understand"}
	h.secrets = []string{lockPassA, lockPassA} // --stdin: only the lock password is asked
	if code := h.run("add", "w2", "--type", "crypto-wallet", "--stdin", "--file", "recovery-phrase="+phraseFile); code == 0 {
		t.Fatal("add without the exact confirmation succeeded")
	}
	if _, err := h.client().Show("w2"); err == nil {
		t.Fatal("an item was stored")
	}

	// --no-lock: stored secret, below its template level; get needs no
	// lock password.
	h.stdin = "wallet-PASSWORD\n"
	h.lines, h.secrets = nil, nil
	h.mustRun("add", "w3", "--type", "crypto-wallet", "--stdin", "--file", "recovery-phrase="+phraseFile, "--no-lock")
	m = h.show("w3")
	if f := mustField(t, m, "recovery-phrase"); f.Level != "secret" || !f.BelowTemplate || m.Locked {
		t.Fatalf("--no-lock recovery-phrase %+v, locked %v", f, m.Locked)
	}
	h.mustRun("show", "w3")
	if !strings.Contains(h.out.String(), "below its template level (locked)") {
		t.Fatalf("show:\n%s", h.out.String())
	}
	h.prompts = nil
	h.mustRun("get", "w3", "--field", "recovery-phrase")
	if h.out.String() != phrase || len(h.prompts) != 0 {
		t.Fatalf("get = %q, prompts %q", h.out.String(), h.prompts)
	}
}

// types lists the later types with their kinds and levels.
func TestTypesListsLaterTypes(t *testing.T) {
	h := newHarness(t)
	h.mustRun("types")
	out := h.out.String()
	for _, want := range []string{"pgp-key (main field: private-key)", "cloud-credential (main field: secret-key)",
		"oauth-client (main field: client-secret)", "encryption-key (main field: key)",
		"disk-recovery-key (main field: recovery-key)", "crypto-wallet (main field: password)", "vpn (main field: password)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("types lacks %q:\n%s", want, out)
		}
	}
	for _, re := range []string{`(?m)^\s+private-key\s+pgp-private-key\s+secret\s*$`, `(?m)^\s+public-key\s+pgp-public-key\s+plain\s*$`,
		`(?m)^\s+recovery-phrase\s+multiline\s+locked\s*$`} {
		if !regexp.MustCompile(re).MatchString(out) {
			t.Fatalf("types lacks %s:\n%s", re, out)
		}
	}
}

// The help names every field kind for --custom, and how a multi-line value
// is given.
func TestHelpNamesKindsAndMultiline(t *testing.T) {
	h := newHarness(t)
	if code := h.run("add", "--help"); code != 0 && code != ExitUsage {
		t.Fatalf("add --help: exit %d", code)
	}
	all := h.out.String() + h.errb.String()
	for _, want := range []string{"pgp-private-key", "pgp-public-key", "ssh-private-key", "card-number"} {
		if !strings.Contains(all, want) {
			t.Fatalf("add --help lacks the kind %q:\n%s", want, all)
		}
	}
	h.mustRun("help")
	if !strings.Contains(h.out.String(), "a multi-line value") {
		t.Fatalf("help does not say how a multi-line value is given:\n%s", h.out.String())
	}
}
