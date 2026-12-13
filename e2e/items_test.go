//go:build e2e

// End-to-end tests of vault items v2: typed items, field levels, TOTP, item
// locks, per-item history and a v1 vault opened by this binary.

package e2e

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// randPass returns a random test passphrase; it is never logged.
func randPass(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "e2e-" + hex.EncodeToString(b)
}

// newUnlocked returns a machine with a new vault, unlocked.
func newUnlocked(t *testing.T, name string) (*machine, string, string) {
	t.Helper()
	m := newMachine(t, name)
	pass := randPass(t)
	rk := m.initVault(pass)
	m.ok(pass+"\n", true, "unlock")
	return m, pass, rk
}

// showLine returns the line of `coffer show` output naming field f.
func showLine(t *testing.T, out, f string) string {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if fs := strings.Fields(l); len(fs) > 0 && strings.TrimSuffix(fs[0], ":") == f {
			return strings.TrimSpace(l)
		}
	}
	t.Fatalf("coffer show lists no field %q:\n%s", f, out)
	return ""
}

var totpCodeRE = regexp.MustCompile(`^\d{6}$`)

// TestTypedItemsEndToEnd: a login added with --field and --stdin, and a
// totp-seed item; show displays each field's level, get --field prints a
// plain field, and totp prints a 6-digit code.
func TestTypedItemsEndToEnd(t *testing.T) {
	m, _, _ := newUnlocked(t, "home")
	const loginPass = "e2e-login-password-value"

	m.ok(loginPass, false, "add", "site", "--type", "login", "--field", "username=e2e-user", "--field", "url=https://site.e2e.test", "--stdin")
	m.ok("JBSWY3DPEHPK3PXP", false, "add", "otp", "--type", "totp-seed", "--field", "issuer=E2E", "--stdin")

	r := m.ok("", true, "show", "site")
	if strings.Contains(r.stdout, loginPass) {
		t.Fatal("show printed the secret password")
	}
	for f, level := range map[string]string{"username": "plain", "url": "plain", "password": "secret"} {
		if l := showLine(t, r.stdout, f); !strings.Contains(l, level) {
			t.Fatalf("show site: field %s line %q does not say %s:\n%s", f, l, level, r.stdout)
		}
	}
	r = m.ok("", true, "show", "otp")
	if strings.Contains(r.stdout, "JBSWY3DPEHPK3PXP") {
		t.Fatal("show printed the TOTP seed")
	}
	if l := showLine(t, r.stdout, "seed"); !strings.Contains(l, "secret") {
		t.Fatalf("show otp: seed line %q does not say secret:\n%s", l, r.stdout)
	}

	r = m.ok("", true, "get", "site", "--field", "username")
	if strings.TrimSpace(r.stdout) != "e2e-user" {
		t.Fatalf("get site --field username: %q, want e2e-user", r.stdout)
	}
	m.getEquals("site", loginPass)

	r = m.ok("", false, "totp", "otp")
	if !totpCodeRE.MatchString(strings.TrimSpace(r.stdout)) {
		t.Fatalf("totp otp printed %d bytes, want a 6-digit code", len(r.stdout))
	}
	t.Log("totp otp: a 6-digit code")
	m.auditVerifyOK()
}

// TestItemLockEndToEnd: a card whose pin is locked; the pin is released
// only with the lock password, the password is changed (after which the
// old one is wrong: exit 3), and the item's history lists lock-set,
// lock-change and lock-failed.
func TestItemLockEndToEnd(t *testing.T) {
	m, _, _ := newUnlocked(t, "home")
	lp1, lp2 := randPass(t), randPass(t)

	// Prompt order: number, expiry, cvv, pin (cardholder comes from
	// --field), then the new lock password twice and "I understand".
	m.ok("4111111111111111\n12/29\n123\n0042\n"+lp1+"\n"+lp1+"\nI understand\n", false,
		"add", "c1", "--type", "card", "--field", "cardholder=E2E")

	r := m.ok("", true, "show", "c1")
	if l := showLine(t, r.stdout, "pin"); !strings.Contains(l, "locked") {
		t.Fatalf("show c1: pin line %q does not say locked:\n%s", l, r.stdout)
	}

	r = m.ok(lp1+"\n", false, "get", "c1", "--field", "pin")
	if strings.TrimRight(r.stdout, "\r\n") != "0042" {
		t.Fatalf("get c1 --field pin: the value differs from the stored one (%d bytes)", len(r.stdout))
	}
	t.Log("get c1 --field pin with the lock password: value matches")

	// Change the password before any failure: a failed attempt starts the
	// lock backoff (1 s), which would refuse the next attempts with exit 6,
	// and this suite does not wait on the wall clock.
	// Stdin: the current password, the new one twice, "I understand".
	m.ok(lp1+"\n"+lp2+"\n"+lp2+"\nI understand\n", true, "item-lock", "c1", "--change")
	r = m.ok(lp2+"\n", false, "get", "c1", "--field", "pin")
	if strings.TrimRight(r.stdout, "\r\n") != "0042" {
		t.Fatalf("get c1 --field pin with the new lock password: the value differs (%d bytes)", len(r.stdout))
	}
	t.Log("get c1 --field pin with the new lock password: value matches")

	// The old password is now a wrong one.
	r = m.run(lp1+"\n", "get", "c1", "--field", "pin")
	if r.code != 3 || strings.Contains(r.stdout, "0042") {
		t.Fatalf("get c1 --field pin with a wrong (the old) lock password: exit %d, want 3 and no value\nstderr:\n%s", r.code, r.stderr)
	}
	t.Logf("get with a wrong lock password: exit 3: %s", strings.TrimSpace(r.stderr))

	r = m.ok("", true, "history", "c1")
	for _, a := range []string{"lock-set", "lock-failed", "lock-change"} {
		if !strings.Contains(r.stdout, a) {
			t.Fatalf("history c1 lacks %s:\n%s", a, r.stdout)
		}
	}
	// (Not "0042": it may occur by chance in the requester's temp path.)
	for _, s := range []string{lp1, lp2, "4111111111111111"} {
		if strings.Contains(r.stdout, s) {
			t.Fatal("history c1 printed a secret value or lock password")
		}
	}
	t.Logf("history c1:\n%s", r.stdout)
	m.auditVerifyOK()
}

// TestLegacyCommandsKeepWorking: the v1 command forms (add --type token with
// --field username=..., get, gen-ssh-key, git-credential) still work.
func TestLegacyCommandsKeepWorking(t *testing.T) {
	m, _, _ := newUnlocked(t, "home")

	m.addToken("gh", tokenV)
	m.getEquals("gh", tokenV)

	pub := strings.TrimSpace(m.ok("", true, "gen-ssh-key", "deploy").stdout)
	if !strings.HasPrefix(pub, "ssh-ed25519 ") {
		t.Fatalf("gen-ssh-key printed %q, want an ssh-ed25519 public key", pub)
	}
	r := m.ok("", true, "show", "deploy")
	if l := showLine(t, r.stdout, "public-key"); !strings.Contains(l, "plain") {
		t.Fatalf("show deploy: public-key line %q does not say plain:\n%s", l, r.stdout)
	}

	// A token with a plain url answers git for that host.
	m.ok(tokenV, false, "add", "gt", "--type", "token", "--stdin", "--field", "username=e2e", "--field", "url=https://git.e2e.test")
	r = m.ok("", true, "show", "gt")
	if l := showLine(t, r.stdout, "type"); !strings.HasSuffix(l, "api-token") {
		t.Fatalf("show gt: type line %q, want api-token (the v1 name token is an alias):\n%s", l, r.stdout)
	}
	r = m.ok("protocol=https\nhost=git.e2e.test\n\n", false, "git-credential", "get")
	if !strings.Contains(r.stdout, "username=e2e\n") || !strings.Contains(r.stdout, "password="+tokenV+"\n") {
		t.Fatalf("git-credential get: the answer lacks the item's username or token (%d bytes)", len(r.stdout))
	}
	t.Log("git-credential get: username and token match")
	if r := m.ok("protocol=https\nhost=other.e2e.test\n\n", false, "git-credential", "get"); strings.Contains(r.stdout, "password=") {
		t.Fatal("git-credential get answered for a host no item names")
	}
	m.auditVerifyOK()
}

// TestMigratedV1VaultEndToEnd: the v1 fixture vault (passphrase-only slot,
// backend "none", soft counter at 2) opens with this binary; its items read
// as migrated v2 items. A mutation then saves the vault with this binary
// (the header generation moves past the fixture's), and after lock and
// unlock the saved vault still holds the migrated items and the new one.
func TestMigratedV1VaultEndToEnd(t *testing.T) {
	m := newMachine(t, "home")
	if err := os.MkdirAll(m.home, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"vault.coffer", "counter2.json"} {
		b, err := os.ReadFile(filepath.Join("..", "internal", "vault", "testdata", "v1", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(m.home, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if g := vaultGeneration(t, m.home); g != 2 {
		t.Fatalf("fixture vault generation %d, want 2", g)
	}
	m.ok("v1 fixture passphrase\n", true, "unlock")
	// The slot names backend "none" (passphrase only), found by name even
	// though this machine's default backend is the fake hardware key.
	if p := m.statusLine("protection"); !strings.HasPrefix(p, "none backend") {
		t.Fatalf("status protection %q, want the none backend", p)
	}
	r := m.ok("", true, "ls")
	for _, want := range []string{"web     login", "deploy  ssh-key", "memo    secure-note", "tok     api-token"} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("ls lacks %q (v1 types migrated):\n%s", want, r.stdout)
		}
	}
	r = m.ok("", false, "get", "web")
	if r.stdout != "fixture password" {
		t.Fatalf("get web: the value differs from the fixture's (%d bytes)", len(r.stdout))
	}
	t.Log("get web: fixture password")
	r = m.ok("", true, "show", "deploy")
	if l := showLine(t, r.stdout, "public-key"); !strings.Contains(l, "ssh-ed25519") {
		t.Fatalf("show deploy: public-key line %q lacks the key:\n%s", l, r.stdout)
	}
	r = m.ok("", true, "get", "web", "--field", "username")
	if strings.TrimSpace(r.stdout) != "alice" {
		t.Fatalf("get web --field username: %q, want alice", r.stdout)
	}

	// Save with this binary: the body is sealed, so what the file shows of
	// a save is the plaintext header's generation.
	gen := vaultGeneration(t, m.home)
	const n2Pass = "e2e-n2-password-value"
	m.ok(n2Pass, false, "add", "n2", "--type", "login", "--field", "username=e2e", "--stdin")
	if g := vaultGeneration(t, m.home); g <= gen {
		t.Fatalf("vault generation %d after add, want more than %d (not saved)", g, gen)
	}
	t.Logf("vault generation: fixture 2, %d after unlock and reads, %d after add", gen, vaultGeneration(t, m.home))

	// Reopen what was saved: lock, unlock, read old and new items.
	m.ok("", true, "lock")
	m.ok("v1 fixture passphrase\n", true, "unlock")
	r = m.ok("", true, "ls")
	for _, want := range []string{"n2      login", "web     login", "deploy  ssh-key", "memo    secure-note", "tok     api-token"} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("ls after lock and unlock lacks %q:\n%s", want, r.stdout)
		}
	}
	m.getEquals("n2", n2Pass)
	r = m.ok("", false, "get", "web")
	if r.stdout != "fixture password" {
		t.Fatalf("get web after lock and unlock: the value differs from the fixture's (%d bytes)", len(r.stdout))
	}
	r = m.ok("", true, "show", "deploy")
	if l := showLine(t, r.stdout, "public-key"); !strings.Contains(l, "ssh-ed25519") {
		t.Fatalf("show deploy after lock and unlock: public-key line %q lacks the key:\n%s", l, r.stdout)
	}
	m.auditVerifyOK()
}

// vaultGeneration returns the generation in the plaintext header of the
// vault file in home (the JSON object after the magic bytes).
func vaultGeneration(t *testing.T, home string) int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, "vault.coffer"))
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.IndexByte(b, '{')
	if !bytes.HasPrefix(b, []byte("COFFER")) || i < 0 {
		t.Fatal("vault.coffer: no COFFER header")
	}
	var h struct {
		Generation int `json:"generation"`
	}
	if err := json.NewDecoder(bytes.NewReader(b[i:])).Decode(&h); err != nil {
		t.Fatalf("vault.coffer header: %v", err)
	}
	return h.Generation
}

// TestHistoryAcrossRestore: a backup restored on a second machine; the
// item's history there starts with the restore gap marker.
func TestHistoryAcrossRestore(t *testing.T) {
	a, _, rk := newUnlocked(t, "a")
	b := newMachine(t, "b")
	bak := filepath.Join(t.TempDir(), "vault.cofferbak")

	a.addToken("gh", tokenV)
	a.getEquals("gh", tokenV)
	a.ok("", true, "backup", "--out", bak)

	passB := randPass(t)
	r := b.ok(rk+"\n"+passB+"\n"+passB+"\n", true, "restore", bak)
	if !strings.Contains(r.stdout, "Vault restored") {
		t.Fatalf("restore: unexpected output:\n%s", r.stdout)
	}
	b.ok(passB+"\n", true, "unlock")
	b.getEquals("gh", tokenV)

	r = b.ok("", true, "history", "gh")
	if !strings.Contains(r.stdout, "---- gap: log started fresh at a restore from backup") {
		t.Fatalf("history gh on the restored machine lacks the restore gap marker:\n%s", r.stdout)
	}
	t.Logf("history gh on b:\n%s", r.stdout)
	b.auditVerifyOK()
}
