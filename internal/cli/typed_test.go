package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"coffer/internal/agent"
	"coffer/internal/audit"
)

// lockPassA and lockPassB are item lock passwords used by the tests (at
// least 12 characters).
const (
	lockPassA = "orchid-tandem-42!"
	lockPassB = "velvet-harbour-77?"
)

// iUnderstand answers the no-escrow confirmation.
const iUnderstand = "I understand"

func (h *harness) client() *agent.Client {
	h.t.Helper()
	c, err := agent.Dial(h.sock)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { c.Close() })
	return c
}

func (h *harness) show(name string) agent.ItemMeta {
	h.t.Helper()
	m, err := h.client().Show(name)
	if err != nil {
		h.t.Fatalf("show %s: %v", name, err)
	}
	return m
}

// auditEvents returns the newest 1000 audit entries, oldest first.
func auditEvents(t *testing.T, h *harness) []audit.Event {
	t.Helper()
	evs, err := h.client().AuditShow(1000)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

// mustField returns the descriptor of field name of m, failing if absent.
func mustField(t *testing.T, m agent.ItemMeta, name string) agent.FieldMeta {
	t.Helper()
	f, ok := m.Field(name)
	if !ok {
		t.Fatalf("item %s has no field %q: %+v", m.Name, name, m.Fields)
	}
	return f
}

// add login prompts for each template field in template order: plain ones
// with ReadLine, secret ones with ReadSecret; an empty answer skips the
// field.
func TestAddLoginPrompts(t *testing.T) {
	h := newHarnessOpt(t, cheapLocks)
	h.initUnlocked()
	h.prompts = nil
	h.lines = []string{"alice", "https://example.test"} // username, url
	h.secrets = []string{"pw-LOGIN-1", "", ""}          // password, totp (skipped), notes (skipped)
	h.mustRun("add", "web", "--type", "login")
	want := []string{"username", "password", "url", "totp", "notes"}
	if len(h.prompts) != len(want) {
		t.Fatalf("prompts %q, want one per template field %v", h.prompts, want)
	}
	for i, w := range want {
		if !strings.Contains(h.prompts[i], w) {
			t.Fatalf("prompt %d = %q, want the %s field", i, h.prompts[i], w)
		}
	}
	m := h.show("web")
	if m.Type != "login" || m.Plain("username") != "alice" || m.Plain("url") != "https://example.test" {
		t.Fatalf("stored %+v", m)
	}
	if f := mustField(t, m, "password"); f.Level != "secret" || f.Kind != "password" {
		t.Fatalf("password field %+v", f)
	}
	if _, ok := m.Field("totp"); ok {
		t.Fatal("a skipped field was stored")
	}
	h.mustRun("get", "web")
	if h.out.String() != "pw-LOGIN-1" {
		t.Fatalf("get = %q", h.out.String())
	}
	if strings.Contains(h.errb.String(), "pw-LOGIN-1") {
		t.Fatal("secret on stderr")
	}
}

func TestAddLegacyTypeAlias(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123")
	if m := h.show("gh"); m.Type != "api-token" || mustField(t, m, "token").Level != "secret" {
		t.Fatalf("--type token stored %+v", m)
	}
}

// Ruling P6: --field with a name that is no template or custom field adds a
// plain text field (multiline if the value has a newline).
func TestFieldFlagCreatesPlainField(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123", "--field", "team=core", "--field", "motd=a\nb")
	m := h.show("gh")
	if f := mustField(t, m, "team"); f.Level != "plain" || f.Kind != "text" || f.Value != "core" {
		t.Fatalf("team %+v", f)
	}
	if f := mustField(t, m, "motd"); f.Level != "plain" || f.Kind != "multiline" {
		t.Fatalf("motd %+v", f)
	}
	// edit keeps its merge semantics: a new name adds, an empty value deletes.
	h.mustRun("edit", "gh", "--field", "team=", "--field", "site=eu")
	m = h.show("gh")
	if _, ok := m.Field("team"); ok || m.Plain("site") != "eu" {
		t.Fatalf("edit --field merge: %+v", m.Fields)
	}
}

// Secret values never come from flags.
func TestFieldFlagRefusesSecretField(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.stdin = "pw-1\n"
	if code := h.run("add", "web", "--type", "login", "--stdin", "--field", "password=hunter2"); code == 0 ||
		!strings.Contains(h.errb.String(), "use the prompt, --stdin or --set") {
		t.Fatalf("add --field password=: exit %d, stderr %q", code, h.errb.String())
	}
	if code := h.run("add", "c", "--type", "custom", "--custom", "pin:pin:secret", "--field", "pin=1234"); code == 0 ||
		!strings.Contains(h.errb.String(), "use the prompt, --stdin or --set") {
		t.Fatalf("add --field on a secret custom field: exit %d, stderr %q", code, h.errb.String())
	}
	h.stdin = "pw-1\n"
	h.mustRun("add", "web", "--type", "login", "--stdin")
	if code := h.run("edit", "web", "--field", "password=hunter2"); code == 0 ||
		!strings.Contains(h.errb.String(), "use the prompt, --stdin or --set") {
		t.Fatalf("edit --field password=: exit %d, stderr %q", code, h.errb.String())
	}
	if _, err := h.client().Show("c"); err == nil {
		t.Fatal("refused add stored an item")
	}
}

// --set asks for a field's new value; --level changes its level.
func TestEditSetAndLevel(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.stdin = "pw-1\n"
	h.mustRun("add", "web", "--type", "login", "--stdin", "--field", "username=bob")
	h.secrets = []string{"JBSWY3DPEHPK3PXP"}
	h.mustRun("edit", "web", "--set", "totp")
	if f := mustField(t, h.show("web"), "totp"); f.Level != "secret" || f.Kind != "totp" {
		t.Fatalf("--set totp added %+v", f)
	}
	h.mustRun("edit", "web", "--level", "username=secret", "--rename-field", "totp=otp")
	m := h.show("web")
	if f := mustField(t, m, "username"); f.Level != "secret" {
		t.Fatalf("--level: %+v", f)
	}
	mustField(t, m, "otp")
	h.mustRun("edit", "web", "--rm-field", "otp")
	if _, ok := h.show("web").Field("otp"); ok {
		t.Fatal("--rm-field kept the field")
	}
}

// A custom item: created with --custom fields (prompted), converted from
// another type keeping the old main value (same kind and level) as its
// "secret" field; get uses that field and writes no spurious denial.
func TestCustomItems(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.secrets = []string{"s3cr3t-value"}
	h.lines = []string{"blue"}
	h.mustRun("add", "c", "--type", "custom", "--custom", "secret:password", "--custom", "colour:text:plain")
	m := h.show("c")
	if f := mustField(t, m, "secret"); f.Level != "secret" || f.Kind != "password" {
		t.Fatalf("custom secret field %+v", f)
	}
	if m.Plain("colour") != "blue" {
		t.Fatalf("custom plain field: %+v", m.Fields)
	}
	h.stdin = "pw-convert\n"
	h.mustRun("add", "web", "--type", "login", "--stdin")
	h.mustRun("edit", "web", "--type", "custom")
	m = h.show("web")
	if f := mustField(t, m, "secret"); m.Type != "custom" || f.Kind != "password" || f.Level != "secret" {
		t.Fatalf("converted item %+v", m)
	}
	before := len(auditEvents(t, h))
	h.mustRun("get", "web")
	if h.out.String() != "pw-convert" {
		t.Fatalf("get of a converted custom item = %q", h.out.String())
	}
	h.mustRun("copy", "web", "--no-clear")
	if string(h.clip.data) != "pw-convert" {
		t.Fatalf("copy of a converted custom item = %q", h.clip.data)
	}
	for _, ev := range auditEvents(t, h)[before:] {
		if ev.Kind == "denied" {
			t.Fatalf("get of a custom item wrote a denial: %+v", ev)
		}
	}
}

func TestGetLockedFieldAsksPassword(t *testing.T) {
	h := newHarnessOpt(t, cheapLocks)
	h.initUnlocked()
	h.lines = []string{"Ann", iUnderstand}
	h.secrets = []string{"4111111111111111", "12/30", "123", "9876", lockPassA, lockPassA}
	h.mustRun("add", "visa", "--type", "card")
	if f := mustField(t, h.show("visa"), "pin"); f.Level != "locked" {
		t.Fatalf("pin %+v", f)
	}
	h.prompts = nil
	h.secrets = []string{lockPassA}
	h.mustRun("get", "visa", "--field", "pin")
	if h.out.String() != "9876" {
		t.Fatalf("get pin = %q", h.out.String())
	}
	if len(h.prompts) != 1 || h.prompts[0] != "Lock password for visa: " {
		t.Fatalf("prompts %q", h.prompts)
	}
	// The number (secret) needs no lock password.
	h.prompts = nil
	h.mustRun("get", "visa")
	if h.out.String() != "4111111111111111" || len(h.prompts) != 0 {
		t.Fatalf("get main = %q, prompts %q", h.out.String(), h.prompts)
	}
}

func TestWrongLockPasswordExitCode(t *testing.T) {
	// A frozen item-lock clock: the 1 s backoff after the wrong password
	// cannot run out between the two calls (review I2).
	frozen := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	h := newHarnessOpt(t, func(s *agent.Server) {
		cheapLocks(s)
		s.SetLockClock(func() time.Time { return frozen })
	})
	h.initUnlocked()
	addLockedCard(h)
	h.secrets = []string{"not-the-password"}
	if code := h.run("get", "visa", "--field", "pin"); code != ExitDenied ||
		!strings.Contains(h.errb.String(), "wrong lock password") || h.out.String() != "" {
		t.Fatalf("wrong lock password: exit %d, stdout %q, stderr %q", code, h.out.String(), h.errb.String())
	}
	// Ruling P8: the backoff keeps exit 6, and the message names the wait.
	h.secrets = []string{lockPassA}
	if code := h.run("get", "visa", "--field", "pin"); code != ExitLockedOut ||
		!strings.Contains(h.errb.String(), "wait 1s") {
		t.Fatalf("in backoff: exit %d, stderr %q", code, h.errb.String())
	}
}

// addLockedCard adds the card "visa" with its pin locked under lockPassA.
func addLockedCard(h *harness) {
	h.t.Helper()
	h.lines = []string{"Ann", iUnderstand}
	h.secrets = []string{"4111111111111111", "12/30", "123", "9876", lockPassA, lockPassA}
	h.mustRun("add", "visa", "--type", "card")
	h.lines, h.secrets = nil, nil
}

func TestAddCardLockNeedsIUnderstand(t *testing.T) {
	h := newHarnessOpt(t, cheapLocks)
	h.initUnlocked()
	h.prompts = nil
	h.lines = []string{"Ann", "i understand"}
	h.secrets = []string{"4111111111111111", "12/30", "123", "9876", lockPassA, lockPassA}
	if code := h.run("add", "visa", "--type", "card"); code == 0 {
		t.Fatal("add without the exact confirmation succeeded")
	}
	if _, err := h.client().Show("visa"); err == nil {
		t.Fatal("an item was stored")
	}
	if !strings.Contains(h.errb.String(), "Use a password different from the vault passphrase.") {
		t.Fatalf("stderr %q", h.errb.String())
	}
	last := h.prompts[len(h.prompts)-1]
	if last != "A forgotten lock password means these fields are lost for good. Type I understand to continue: " {
		t.Fatalf("confirmation prompt %q", last)
	}
	// Too short a lock password: refused before the confirmation.
	h.lines = []string{"Ann"}
	h.secrets = []string{"4111111111111111", "12/30", "123", "9876", "short-pw"}
	if code := h.run("add", "visa", "--type", "card"); code == 0 || !strings.Contains(h.errb.String(), "12") {
		t.Fatalf("short lock password: exit %d, stderr %q", code, h.errb.String())
	}
	// Mismatch.
	h.lines = []string{"Ann"}
	h.secrets = []string{"4111111111111111", "12/30", "123", "9876", lockPassA, lockPassB}
	if code := h.run("add", "visa", "--type", "card"); code == 0 {
		t.Fatal("mismatched lock passwords accepted")
	}
	if _, err := h.client().Show("visa"); err == nil {
		t.Fatal("an item was stored")
	}
}

func TestAddCardNoLockShowsBelowTemplate(t *testing.T) {
	h := newHarnessOpt(t, cheapLocks)
	h.initUnlocked()
	h.lines = []string{"Ann"}
	h.secrets = []string{"4111111111111111", "12/30", "123", "9876"}
	h.mustRun("add", "visa", "--type", "card", "--no-lock")
	m := h.show("visa")
	if f := mustField(t, m, "pin"); f.Level != "secret" || !f.BelowTemplate || m.Locked {
		t.Fatalf("pin %+v, locked %v", f, m.Locked)
	}
	h.mustRun("show", "visa")
	if !strings.Contains(h.out.String(), "below its template level (locked)") {
		t.Fatalf("show:\n%s", h.out.String())
	}
	if strings.Contains(h.out.String(), "9876") || strings.Contains(h.out.String(), "4111") {
		t.Fatalf("show printed a secret:\n%s", h.out.String())
	}
}

func TestGetSecretFieldRefusedOnTTY(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.stdin = "pw-TTY\n"
	h.mustRun("add", "web", "--type", "login", "--stdin", "--field", "username=bob")
	h.stdoutTTY = true
	before := len(auditEvents(t, h))
	if code := h.run("get", "web", "--field", "password"); code == 0 || strings.Contains(h.out.String(), "pw-TTY") {
		t.Fatalf("secret field to a TTY: exit %d, out %q", code, h.out.String())
	}
	if n := len(auditEvents(t, h)); n != before {
		t.Fatalf("the refusal released the field first (%d new entries)", n-before)
	}
	h.mustRun("get", "web", "--field", "username") // plain: fine
	if h.out.String() != "bob\n" {
		t.Fatalf("plain field = %q", h.out.String())
	}
	h.mustRun("get", "web", "--field", "password", "--reveal")
	if h.out.String() != "pw-TTY\n" {
		t.Fatalf("--reveal = %q", h.out.String())
	}
}

// get --copy and copy --field put a field on the clipboard through
// copy-field, audited as a copy (not a reveal).
func TestGetCopyField(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.stdin = "pw-COPY\n"
	h.mustRun("add", "web", "--type", "login", "--stdin", "--field", "username=bob")
	h.mustRun("get", "web", "--field", "password", "--copy", "--no-clear")
	if string(h.clip.data) != "pw-COPY" || strings.Contains(h.out.String(), "pw-COPY") {
		t.Fatalf("clipboard %q, stdout %q", h.clip.data, h.out.String())
	}
	evs := auditEvents(t, h)
	if last := evs[len(evs)-1]; last.Action != "copy" || last.Field != "password" || last.Decision != "allow" {
		t.Fatalf("last entry %+v", last)
	}
	h.mustRun("copy", "web")
	if h.clip.cleared == 0 {
		t.Fatal("copy did not clear the clipboard")
	}
	evs = auditEvents(t, h)
	if last := evs[len(evs)-1]; last.Action != "copy" || last.Field != "password" {
		t.Fatalf("copy recorded %+v", last)
	}
	h.mustRun("copy", "web", "--field", "username", "--no-clear")
	if string(h.clip.data) != "bob" {
		t.Fatalf("copy --field username: %q", h.clip.data)
	}
	if code := h.run("get", "web", "--reveal", "--copy"); code != ExitUsage {
		t.Fatalf("--reveal --copy: exit %d", code)
	}
}

func TestTOTPCommandOutput(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.stdin = "pw-1\n"
	h.mustRun("add", "web", "--type", "login", "--stdin")
	h.secrets = []string{"JBSWY3DPEHPK3PXP"}
	h.mustRun("edit", "web", "--set", "totp")
	h.mustRun("totp", "web")
	if !regexp.MustCompile(`^\d{6}$`).MatchString(h.out.String()) {
		t.Fatalf("totp to a pipe = %q", h.out.String())
	}
	h.stdoutTTY = true
	h.mustRun("totp", "web", "--field", "totp")
	if !regexp.MustCompile(`^\d{6} \(\d+ s left\)\n$`).MatchString(h.out.String()) {
		t.Fatalf("totp to a terminal = %q", h.out.String())
	}
	if strings.Contains(h.out.String()+h.errb.String(), "JBSWY3DPEHPK3PXP") {
		t.Fatal("seed printed")
	}
	evs := auditEvents(t, h)
	if last := evs[len(evs)-1]; last.Action != "totp" || last.Field != "totp" {
		t.Fatalf("totp recorded %+v", last)
	}
}

func TestTypesOutput(t *testing.T) {
	h := newHarness(t)
	h.mustRun("types")
	out := h.out.String()
	for _, want := range []string{"login", "card", "custom", "bank-account"} {
		if !strings.Contains(out, want) {
			t.Fatalf("types lacks %s:\n%s", want, out)
		}
	}
	if !regexp.MustCompile(`(?m)^\s+pin\s+pin\s+locked\s*$`).MatchString(out) ||
		!regexp.MustCompile(`(?m)^\s+username\s+text\s+plain\s*$`).MatchString(out) {
		t.Fatalf("types does not list kinds and levels:\n%s", out)
	}
}

func TestShowUnavailable(t *testing.T) {
	h := newHarnessOpt(t, cheapLocks)
	h.initUnlocked()
	h.put(agent.PutArgs{Name: "vaulted", Type: "login", Fields: []agent.FieldSpec{
		spec("username", "text", "plain"), spec("url", "url", "plain"), spec("password", "password", "locked"),
		spec("notes", "multiline", "secret")}},
		map[string][]byte{"username": []byte("erin"), "url": []byte("https://git.vault.example"),
			"password": []byte("pw-locked-9"), "notes": []byte("note-SECRET")}, lockPassA)
	h.mustRun("show", "vaulted")
	out := h.out.String()
	for _, want := range []string{"username (plain): erin", "password (locked): (locked)", "notes (secret): (secret)",
		"git: password is locked"} {
		if !strings.Contains(out, want) {
			t.Fatalf("show lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "pw-locked-9") || strings.Contains(out, "note-SECRET") {
		t.Fatalf("show printed a secret:\n%s", out)
	}
	h.mustRun("ls")
	if !regexp.MustCompile(`(?m)^NAME\s+TYPE\s+POLICY\s+LOCK\s+TAGS`).MatchString(h.out.String()) ||
		!regexp.MustCompile(`(?m)^vaulted\s+login\s+confirm\s+locked`).MatchString(h.out.String()) {
		t.Fatalf("ls:\n%s", h.out.String())
	}
}

// Two large files cannot travel in one put: refused before anything is
// sent, with the way out.
func TestEditTwoLargeFilesRefused(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.bin"), filepath.Join(dir, "b.bin")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, make([]byte, 900<<10), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h.lines = []string{"docs"}
	h.mustRun("add", "f", "--type", "file", "--file", "file="+a)
	if f := mustField(t, h.show("f"), "file"); f.FileName != "a.bin" || f.Size != 900<<10 {
		t.Fatalf("file field %+v", f)
	}
	before := len(auditEvents(t, h))
	if code := h.run("edit", "f", "--file", "file="+a, "--file", "extra="+b); code == 0 ||
		!strings.Contains(h.errb.String(), "add large files one per edit (`coffer edit NAME --file F=PATH`)") {
		t.Fatalf("two large files: exit %d, stderr %q", code, h.errb.String())
	}
	if n := len(auditEvents(t, h)); n != before {
		t.Fatal("the refused put reached the agent")
	}
	h.mustRun("edit", "f", "--file", "extra="+b)
	if f := mustField(t, h.show("f"), "extra"); f.Kind != "file" || f.FileName != "b.bin" {
		t.Fatalf("extra %+v", f)
	}
}

func TestUsageListsItemCommands(t *testing.T) {
	h := newHarness(t)
	h.mustRun("help")
	for _, want := range []string{"totp", "item-lock", "history", "types",
		"<name> --type T [--field f=v]... [--file f=PATH]... [--level f=plain|secret|locked]... [--custom f:kind[:level]]... [--stdin] [--no-lock] [--tag t]... [--grace N]"} {
		if !strings.Contains(h.out.String(), want) {
			t.Fatalf("help lacks %q", want)
		}
	}
	// The exit-code list names the item-lock cases (P8).
	for _, want := range []string{
		"3  denied (a confirmation was refused, wrong item lock password, or a locked field asked for over SSH or git)",
		"6  locked out after too many wrong attempts, or item lock backoff or block (the message says how long)",
	} {
		if !strings.Contains(h.out.String(), want) {
			t.Fatalf("help exit codes lack %q", want)
		}
	}
}

// Review I1: a --field value is judged against the field's FINAL level: a
// --level (or --custom) that raises it makes it a value from the command
// line for a secret or locked field, refused before anything is asked or
// stored.
func TestEditFieldThenRaiseLevelRefused(t *testing.T) {
	h := newHarnessOpt(t, cheapLocks)
	h.initUnlocked()
	h.stdin = "pw-1\n"
	h.mustRun("add", "web", "--type", "login", "--stdin", "--field", "username=bob")
	for _, args := range [][]string{
		{"edit", "web", "--field", "username=hunter2", "--level", "username=secret"},
		{"edit", "web", "--field", "username=hunter2", "--level", "username=locked"},
		{"edit", "web", "--field", "extra=hunter2", "--level", "extra=secret"},
		{"edit", "web", "--custom", "c1:text:plain", "--field", "c1=hunter2", "--level", "c1=secret"},
		{"edit", "web", "--custom", "c2:text:plain", "--field", "c2=hunter2", "--level", "c2=locked"},
	} {
		h.prompts = nil
		h.secrets = []string{lockPassA, lockPassA}
		h.lines = []string{iUnderstand}
		if code := h.run(args...); code == 0 || !strings.Contains(h.errb.String(), "use the prompt, --stdin or --set") {
			t.Fatalf("%v: exit %d, stderr %q", args, code, h.errb.String())
		}
		if len(h.prompts) != 0 {
			t.Fatalf("%v asked %q before refusing", args, h.prompts)
		}
		m := h.show("web")
		if m.Locked || m.Plain("username") != "bob" || mustField(t, m, "username").Level != "plain" {
			t.Fatalf("%v changed the item: %+v", args, m)
		}
		for _, n := range []string{"extra", "c1", "c2"} {
			if _, ok := m.Field(n); ok {
				t.Fatalf("%v stored field %s", args, n)
			}
		}
	}
	// Lowering to plain with a value is fine.
	h.mustRun("edit", "web", "--field", "note=x", "--level", "username=plain")
}

// --file refuses anything but a regular file (a FIFO would hang the read)
// before opening it; item-lock --fields refuses empty names.
func TestFileAndFieldsArgsChecked(t *testing.T) {
	h := newHarnessOpt(t, cheapLocks)
	h.initUnlocked()
	h.stdin = "pw-1\n"
	h.mustRun("add", "web", "--type", "login", "--stdin")
	if code := h.run("edit", "web", "--file", "blob="+t.TempDir()); code == 0 ||
		!strings.Contains(h.errb.String(), "not a regular file") {
		t.Fatalf("--file of a directory: exit %d, stderr %q", code, h.errb.String())
	}
	h.secrets = []string{lockPassA, lockPassA}
	h.lines = []string{iUnderstand}
	if code := h.run("item-lock", "web", "--fields", "password,,"); code != ExitUsage ||
		!strings.Contains(h.errb.String(), "empty field name") || len(h.secrets) != 2 {
		t.Fatalf("--fields with an empty name: exit %d, stderr %q", code, h.errb.String())
	}
	h.mustRun("item-lock", "web", "--fields", " password ")
	if f := mustField(t, h.show("web"), "password"); f.Level != "locked" {
		t.Fatalf("--fields with spaces: %+v", f)
	}
}
