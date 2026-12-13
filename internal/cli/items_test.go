package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"coffer/internal/agent"
)

func TestEditAndRm(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123", "--field", "username=alice")
	h.mustRun("edit", "gh", "--name", "github", "--field", "username=bob", "--tag", "x")
	h.mustRun("show", "github")
	if !strings.Contains(h.out.String(), "bob") || !strings.Contains(h.out.String(), "x") {
		t.Errorf("edit not applied:\n%s", h.out.String())
	}
	h.stdin = "tok-new\n"
	h.mustRun("edit", "github", "--stdin")
	h.mustRun("get", "github")
	if h.out.String() != "tok-new" {
		t.Errorf("secret not replaced: %q", h.out.String())
	}
	if code := h.run("add", "pw", "--type", "password", "--grace", "5", "--stdin"); code != 2 {
		t.Errorf("--grace on a non-ssh item: exit %d, want 2", code)
	}
	h.mustRun("rm", "github")
	if code := h.run("show", "github"); code != 1 {
		t.Errorf("show after rm: exit %d, want 1", code)
	}
}

func TestSSHKeys(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.mustRun("gen-ssh-key", "deploy", "--grace", "10")
	if !strings.HasPrefix(h.out.String(), "ssh-ed25519 ") {
		t.Errorf("gen-ssh-key output %q", h.out.String())
	}
	h.mustRun("show", "deploy")
	if !strings.Contains(h.out.String(), "grace 10") {
		t.Errorf("show deploy:\n%s", h.out.String())
	}
	// Export and re-import the generated key.
	h.mustRun("get", "deploy")
	pemFile := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(pemFile, h.out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	h.mustRun("import-ssh-key", "copy", pemFile)
	h.mustRun("show", "copy")
	if !strings.Contains(h.out.String(), "ssh-ed25519") {
		t.Errorf("imported key has no public field:\n%s", h.out.String())
	}
}

func TestCopyClearsClipboard(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123")
	h.mustRun("copy", "gh")
	if h.clip.writes != 1 || h.clip.cleared != 1 || len(h.clip.data) != 0 {
		t.Errorf("clipboard: writes=%d cleared=%d data=%q", h.clip.writes, h.clip.cleared, h.clip.data)
	}
	// Changed by someone else before the timeout: left alone.
	h.clip.overwriteAfterWrite = true
	h.mustRun("copy", "gh")
	if h.clip.cleared != 1 || string(h.clip.data) != "other" {
		t.Errorf("clipboard cleared although it changed: cleared=%d data=%q", h.clip.cleared, h.clip.data)
	}
	h.clip.overwriteAfterWrite = false
	h.mustRun("copy", "gh", "--no-clear")
	if h.clip.cleared != 1 {
		t.Error("--no-clear cleared the clipboard")
	}
}

// fakeClipboard records clipboard use.
type fakeClipboard struct {
	data                []byte
	writes, cleared     int
	gen                 int
	overwriteAfterWrite bool
}

func (c *fakeClipboard) Write(b []byte) (any, error) {
	c.writes++
	c.data = bytes.Clone(b)
	c.gen++
	if c.overwriteAfterWrite {
		c.data = []byte("other")
		c.gen++
		return c.gen - 1, nil
	}
	return c.gen, nil
}

func (c *fakeClipboard) Holds(tok any) bool { return tok == c.gen }

func (c *fakeClipboard) Clear() error {
	c.cleared++
	c.data = nil
	c.gen++
	return nil
}

// TestLongValuesShownInFull: display sanitising must not truncate (policy.Clean
// caps at 256 runes; clean works in chunks).
func TestLongValuesShownInFull(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	long := strings.Repeat("x", 400)
	h.addToken("gh", "tok-123", "--field", "note="+long)
	h.mustRun("show", "gh")
	if !strings.Contains(h.out.String(), long) {
		t.Errorf("show truncated a long field:\n%s", h.out.String())
	}
	h.stdoutTTY = true
	h.mustRun("get", "gh", "--field", "note")
	if got := h.out.String(); got != long+"\n" {
		t.Errorf("get --field to a TTY = %d bytes, want %d", len(got), len(long)+1)
	}
	if got := clean("a\x1b[31mb\u202e"); got != "a?[31mb?" {
		t.Errorf("clean = %q", got)
	}
}

// A new secret never lands in a plain field that has the Main field's name
// (a v1 item without a secret migrates such a key as plain): edit raises
// that field to secret.
func TestEditSecretNeverPlain(t *testing.T) {
	cur := agent.ItemMeta{Type: "api-token", Fields: []agent.FieldMeta{
		{Name: "token", Kind: "text", Level: "plain", Value: "old"}, {Name: "url", Kind: "text", Level: "plain"}}}
	specs, main, changed, err := editFields(cur, "", nil, true)
	if err != nil || main != "token" || !changed || len(specs) != 2 || specs[0].Level != "secret" || specs[1].Level != "plain" {
		t.Fatalf("editFields: %+v %q %v %v", specs, main, changed, err)
	}
	// Only a value change: the list is kept (Fields nil on the wire).
	cur.Fields[0].Level = "secret"
	if _, _, changed, err := editFields(cur, "", map[string]string{"url": "https://x.test"}, true); err != nil || changed {
		t.Fatalf("value-only edit: changed %v, %v", changed, err)
	}
	// --field never touches the secret Main field.
	if _, _, _, err := editFields(cur, "", map[string]string{"token": "x"}, false); err == nil {
		t.Fatal("--field set the Main field")
	}
}

// Review fix 2 (ruling a): a custom item keeps its secret in the field
// "secret" (as put stored it before typed fields, and as edit --type custom
// moves it), and get, copy and run still use it.
func TestCustomItemGetRunCopy(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	c, err := agent.Dial(h.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Put(agent.PutArgs{Name: "x", Type: "custom", Fields: []agent.FieldSpec{
		{Name: "secret", Kind: "text", Level: "secret"}}}, map[string][]byte{"secret": []byte("tok-custom")}, nil, nil); err != nil {
		t.Fatal(err)
	}
	h.mustRun("get", "x")
	if h.out.String() != "tok-custom" {
		t.Fatalf("get of a custom item: %q", h.out.String())
	}
	h.mustRun("copy", "x", "--no-clear")
	if string(h.clip.data) != "tok-custom" {
		t.Fatalf("copy of a custom item: %q", h.clip.data)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("COFFER_CLI_TEST_HELPER", "1")
	t.Setenv("TOKEN", "")
	h.mustRun("run", "--env", "TOKEN=x", "--", exe)
	sum := sha256.Sum256([]byte("tok-custom"))
	if !strings.Contains(h.out.String(), "present=true sha256="+hex.EncodeToString(sum[:])) {
		t.Fatalf("run with a custom item: %q", h.out.String())
	}
}

// Re-review fix: get refused for a missing item or a locked vault records
// the attempted action (reveal), not an unattributed show.
func TestGetRefusalsRecordAction(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123")
	if code := h.run("get", "nosuch"); code != 1 {
		t.Fatalf("get nosuch: exit %d", code)
	}
	h.mustRun("lock")
	if code := h.run("get", "gh"); code != ExitLocked {
		t.Fatalf("get while locked: exit %d", code)
	}
	h.secrets = []string{testPass}
	h.mustRun("unlock")
	c, err := agent.Dial(h.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	evs, err := c.AuditShow(50)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, ev := range evs {
		if ev.Kind != "denied" {
			continue
		}
		if ev.Action != "reveal" {
			t.Errorf("refusal without the attempted action: %+v", ev)
		}
		found[ev.Decision+" "+ev.Item] = true
	}
	if !found["not-found nosuch"] || !found["locked gh"] {
		t.Fatalf("refusals recorded: %v", found)
	}
}
