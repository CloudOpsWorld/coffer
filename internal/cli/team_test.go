package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"coffer/internal/agent"
	"coffer/internal/store"
	"coffer/internal/team/items"
	"coffer/internal/team/wire"
)

// teamCall is one op the team commands sent to the (fake) agent.
type teamCall struct {
	op     string
	args   map[string]string
	secret string
}

// fakeTeam records the team ops and answers canned data.
type fakeTeam struct {
	calls   []teamCall
	data    map[string]any    // op -> Data
	secrets map[string]string // op -> Response.Secret
	errs    map[string]error
	meta    map[string]agent.ItemMeta // personal items (Show)
	reveal  map[string]string         // "item/field" -> value
	reveals []string
	closed  bool
}

func newFakeTeam() *fakeTeam {
	return &fakeTeam{data: map[string]any{}, secrets: map[string]string{}, errs: map[string]error{},
		meta: map[string]agent.ItemMeta{}, reveal: map[string]string{}}
}

func (f *fakeTeam) Team(op string, args map[string]string, secret []byte, out any) ([]byte, error) {
	a := map[string]string{}
	for k, v := range args {
		a[k] = v
	}
	f.calls = append(f.calls, teamCall{op, a, string(secret)})
	if err := f.errs[op]; err != nil {
		return nil, err
	}
	if d, ok := f.data[op]; ok && out != nil {
		b, _ := json.Marshal(d)
		if err := json.Unmarshal(b, out); err != nil {
			return nil, err
		}
	}
	if s, ok := f.secrets[op]; ok {
		return []byte(s), nil
	}
	return nil, nil
}

func (f *fakeTeam) Show(name string) (agent.ItemMeta, error) {
	m, ok := f.meta[name]
	if !ok {
		return m, agent.ErrNotFound
	}
	return m, nil
}

func (f *fakeTeam) RevealField(name, field string, lock []byte) ([]byte, agent.FieldInfo, error) {
	f.reveals = append(f.reveals, name+"/"+field)
	v, ok := f.reveal[name+"/"+field]
	if !ok {
		return nil, agent.FieldInfo{}, agent.ErrNotFound
	}
	return []byte(v), agent.FieldInfo{}, nil
}

func (f *fakeTeam) Close() error { f.closed = true; return nil }

func (f *fakeTeam) ops() []string {
	var out []string
	for _, c := range f.calls {
		out = append(out, c.op)
	}
	return out
}

func (f *fakeTeam) last(op string) (teamCall, bool) {
	for i := len(f.calls) - 1; i >= 0; i-- {
		if f.calls[i].op == op {
			return f.calls[i], true
		}
	}
	return teamCall{}, false
}

// teamRun runs `coffer team args...` against f, stdout a terminal when tty.
func teamRun(t *testing.T, f *fakeTeam, tty bool, args ...string) (int, string, string) {
	t.Helper()
	old := teamConnect
	teamConnect = func(*Env) (teamAgent, error) { return f, nil }
	defer func() { teamConnect = old }()
	var out, errb bytes.Buffer
	e := &Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
		StdoutTTY: func() bool { return tty }, StdinTTY: func() bool { return false },
		Clipboard: &fakeClipboard{}, ClearAfter: time.Millisecond,
		ReadSecret: func(string) ([]byte, error) { return nil, errors.New("no terminal") },
		ReadLine:   func(string) (string, error) { return "", errors.New("no terminal") }}
	code := Run(append([]string{"team"}, args...), e)
	return code, out.String(), errb.String()
}

// mustContent is team item content (items.EncodeContent).
func mustContent(fs []items.Field) string {
	b, err := items.EncodeContent(fs)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// teamItems is a team-list answer: ops/k standard, ops/s sensitive.
var teamItems = []agent.TeamItemInfo{
	{ID: strings.Repeat("11", 16), Name: "k", Scope: "ops", V: 3, Tier: "standard", Author: "alice"},
	{ID: strings.Repeat("22", 16), Name: "s", Scope: "ops", V: 1, Tier: "sensitive", Author: "alice"},
}

func withItems(f *fakeTeam) *fakeTeam {
	f.data["team-list"] = teamItems
	f.data["team-requests"] = []agent.RequestInfo{
		{ID: strings.Repeat("aa", 16), Item: teamItems[0].ID, Name: "k", Requester: "carol", Want: "2h0m0s"},
		{ID: strings.Repeat("bb", 16), Item: teamItems[1].ID, Name: "s", Requester: "carol", Want: "2h0m0s"},
	}
	return f
}

// TestTeamParse: each sub-command sends its op with the right args.
func TestTeamParse(t *testing.T) {
	dir := t.TempDir()
	codeFile := filepath.Join(dir, "code.txt")
	os.WriteFile(codeFile, []byte("CODE-FROM-FILE\n"), 0o600)
	kID, kV := teamItems[0].ID, "3"
	cases := []struct {
		args   []string
		op     string
		want   map[string]string
		secret string
	}{
		{[]string{"status"}, "team-status", map[string]string{}, ""},
		{[]string{"sync"}, "team-sync", map[string]string{}, ""},
		{[]string{"pending"}, "team-pending", map[string]string{}, ""},
		{[]string{"requests"}, "team-requests", map[string]string{}, ""},
		{[]string{"grants"}, "team-grants", map[string]string{}, ""},
		{[]string{"list"}, "team-list", map[string]string{}, ""},
		{[]string{"list", "ops"}, "team-list", map[string]string{}, ""},
		{[]string{"cosign", "abcd"}, "team-cosign", map[string]string{"id": "abcd"}, ""},
		{[]string{"deny", "r1"}, "team-deny", map[string]string{"request": "r1"}, ""},
		{[]string{"revoke", "g1"}, "team-revoke", map[string]string{"grant": "g1"}, ""},
		{[]string{"scope", "create", "ops"}, "team-propose", map[string]string{"change": "scope-create", "scope": "ops"}, ""},
		{[]string{"scope", "delete", "ops"}, "team-propose", map[string]string{"change": "scope-delete", "scope": "ops"}, ""},
		{[]string{"scope", "admin", "add", "ops", "bob"}, "team-propose",
			map[string]string{"change": "scope-admin-add", "scope": "ops", "member": "bob"}, ""},
		{[]string{"scope", "admin", "remove", "ops", "bob"}, "team-propose",
			map[string]string{"change": "scope-admin-remove", "scope": "ops", "member": "bob"}, ""},
		{[]string{"remove", "bob"}, "team-propose", map[string]string{"change": "member-remove", "member": "bob"}, ""},
		{[]string{"remove", "bob", "--scope", "ops"}, "team-propose",
			map[string]string{"change": "member-remove", "member": "bob", "scope": "ops"}, ""},
		{[]string{"admin", "add", "bob"}, "team-propose", map[string]string{"change": "team-admin-add", "member": "bob"}, ""},
		{[]string{"admin", "remove", "bob"}, "team-propose", map[string]string{"change": "team-admin-remove", "member": "bob"}, ""},
		{[]string{"admit"}, "team-admit-list", map[string]string{}, ""},
		{[]string{"admit", "j1", "--fingerprint", "ABCD-EFGH"}, "team-admit",
			map[string]string{"join": "j1", "fingerprint": "ABCD-EFGH"}, ""},
		{[]string{"admit", "j1", "--fingerprint", "ABCD", "--scope", "ops"}, "team-admit",
			map[string]string{"join": "j1", "fingerprint": "ABCD", "scope": "ops"}, ""},
		{[]string{"invite", "cancel", "ab12"}, "team-invite-cancel", map[string]string{"id": "ab12"}, ""},
		{[]string{"invite", "cancel", "--code-file", codeFile}, "team-invite-cancel", map[string]string{}, "CODE-FROM-FILE\n"},
		{[]string{"join", "THECODE", "--name", "dave"}, "team-join", map[string]string{"name": "dave"}, "THECODE"},
		{[]string{"join", "--code-file", codeFile, "--name", "dave"}, "team-join", map[string]string{"name": "dave"}, "CODE-FROM-FILE\n"},
		{[]string{"reset"}, "team-reset", map[string]string{}, ""},
		{[]string{"reset", "--abandon"}, "team-reset", map[string]string{"abandon": "1"}, ""},
		{[]string{"request", "ops/k", "--for", "2h", "--reason", "deploy"}, "team-request",
			map[string]string{"item": kID, "duration": "2h0m0s", "reason": "deploy"}, ""},
		{[]string{"request", kID, "--for", "1d"}, "team-request", map[string]string{"item": kID, "duration": "24h0m0s"}, ""},
		{[]string{"approve", strings.Repeat("aa", 16), "--for", "4h"}, "team-approve",
			map[string]string{"request": strings.Repeat("aa", 16), "duration": "4h0m0s", "uses": "1"}, ""},
		{[]string{"approve", strings.Repeat("aa", 16), "--for", "4h", "--edit", "--reason", "ok"}, "team-approve",
			map[string]string{"request": strings.Repeat("aa", 16), "duration": "4h0m0s", "uses": "1", "edit": "1", "reason": "ok"}, ""},
		{[]string{"approve", strings.Repeat("aa", 16), "--for", "4h", "--unlimited"}, "team-approve",
			map[string]string{"request": strings.Repeat("aa", 16), "duration": "4h0m0s", "uses": "0"}, ""},
		{[]string{"edit", "ops/k", "--from", "personal"}, "team-put",
			map[string]string{"item": kID, "base": kV}, "*"},
		{[]string{"add", "ops/new", "--tier", "sensitive", "--from", "personal"}, "team-put",
			map[string]string{"scope": "ops", "name": "new", "tier": "sensitive"}, "*"},
		{[]string{"get", "ops/k", "--force"}, "team-get", map[string]string{"item": kID}, ""},
		{[]string{"copy", "ops/k", "--no-clear"}, "team-copy", map[string]string{"item": kID}, ""},
		{[]string{"found", "finish", codeFile}, "team-found-finish", map[string]string{}, "CODE-FROM-FILE\n"},
		{[]string{"found", "finish", codeFile, "--resume"}, "team-found-finish", map[string]string{"resume": "1"}, "CODE-FROM-FILE\n"},
	}
	for _, c := range cases {
		t.Run(strings.Join(c.args, " "), func(t *testing.T) {
			f := withItems(newFakeTeam())
			f.meta["personal"] = agent.ItemMeta{ID: "p1", Name: "personal", Type: "password",
				Fields: []agent.FieldMeta{{Name: "password", Kind: "text", Level: "secret"}}}
			f.reveal["p1/password"] = "pw"
			f.data["team-join-wait"] = map[string]any{"admitted": true, "fingerprint": "FP"}
			f.data["team-join"] = map[string]any{"fingerprint": "FP", "team": "t"}
			f.secrets["team-get"] = mustContent([]items.Field{{Name: "password", Secret: true, Value: []byte("pw")}})
			f.secrets["team-copy"] = f.secrets["team-get"]
			code, _, errOut := teamRun(t, f, false, c.args...)
			if code != ExitOK {
				t.Fatalf("exit %d: %s", code, errOut)
			}
			got, ok := f.last(c.op)
			if !ok {
				t.Fatalf("op %s not sent; ops %v", c.op, f.ops())
			}
			if !reflect.DeepEqual(got.args, c.want) {
				t.Fatalf("args %v, want %v", got.args, c.want)
			}
			switch c.secret {
			case "*":
				if got.secret == "" {
					t.Fatal("no content sent")
				}
			default:
				if got.secret != c.secret {
					t.Fatalf("secret %q, want %q", got.secret, c.secret)
				}
			}
		})
	}
}

// TestTeamUsageErrors: malformed sub-commands exit 2 before any agent op.
func TestTeamUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"nosuch"}, {"cosign"}, {"deny"}, {"revoke"}, {"scope"}, {"scope", "create"}, {"scope", "admin", "add", "ops"},
		{"admin", "add"}, {"admin", "frob", "x"}, {"remove"}, {"admit", "j1"}, {"invite", "cancel"},
		{"join", "CODE"}, {"request", "ops/k"}, {"request", "ops/k", "--for", "0s"}, {"request", "ops/k", "--for", "-1h"},
		{"request", "ops/k", "--for", "soon"}, {"approve", "r1"}, {"approve", "r1", "--for", "1h", "--once", "--unlimited"},
		{"add", "ops/k", "--from", "p"}, {"add", "ops/k", "--tier", "top", "--from", "p"}, {"add", "ops/k", "--tier", "standard"},
		{"add", "k", "--tier", "standard", "--from", "p"}, {"edit", "ops/k"}, {"get"}, {"copy"}, {"found"}, {"found", "start"},
		{"found", "join"}, {"found", "finish"}, {"status", "x"}, {"reset", "x"},
	} {
		f := withItems(newFakeTeam())
		code, _, _ := teamRun(t, f, false, args...)
		if code != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, ExitUsage)
		}
		if len(f.calls) != 0 {
			t.Errorf("%v: ops sent %v", args, f.ops())
		}
	}
}

// TestTeamForCeiling: --for above the item's tier ceiling (sensitive: 7
// days) is refused before the request or approval is sent; standard has
// no ceiling.
func TestTeamForCeiling(t *testing.T) {
	sReq := strings.Repeat("bb", 16)
	for _, c := range []struct {
		args []string
		op   string
		ok   bool
	}{
		{[]string{"request", "ops/s", "--for", "8d"}, "team-request", false},
		{[]string{"request", "ops/s", "--for", "169h"}, "team-request", false},
		{[]string{"request", "ops/s", "--for", "7d"}, "team-request", true},
		{[]string{"request", "ops/k", "--for", "365d"}, "team-request", true},
		{[]string{"approve", sReq, "--for", "8d"}, "team-approve", false},
		{[]string{"approve", sReq, "--for", "7d"}, "team-approve", true},
		{[]string{"approve", strings.Repeat("aa", 16), "--for", "30d"}, "team-approve", true},
	} {
		f := withItems(newFakeTeam())
		code, _, errOut := teamRun(t, f, false, c.args...)
		_, sent := f.last(c.op)
		if c.ok != (code == ExitOK) || c.ok != sent {
			t.Errorf("%v: exit %d, %s sent %v: %s", c.args, code, c.op, sent, errOut)
		}
		if !c.ok && !strings.Contains(errOut, "7 days") {
			t.Errorf("%v: message %q", c.args, errOut)
		}
	}
}

// TestTeamOnce: an approval is one use unless --unlimited (R34), which
// prints a warning; --once says so explicitly.
func TestTeamOnce(t *testing.T) {
	req := strings.Repeat("aa", 16)
	for _, c := range []struct {
		flag, uses string
		warn       bool
	}{{"", "1", false}, {"--once", "1", false}, {"--unlimited", "0", true}} {
		f := withItems(newFakeTeam())
		args := []string{"approve", req, "--for", "1h"}
		if c.flag != "" {
			args = append(args, c.flag)
		}
		code, _, errOut := teamRun(t, f, false, args...)
		got, _ := f.last("team-approve")
		if code != ExitOK || got.args["uses"] != c.uses {
			t.Errorf("%s: exit %d uses %q: %s", c.flag, code, got.args["uses"], errOut)
		}
		if c.warn != strings.Contains(errOut, "WARNING") {
			t.Errorf("%s: warning %v: %q", c.flag, c.warn, errOut)
		}
	}
}

// TestTeamHelp: `coffer team` help names every sub-command, and the
// top-level help names team.
func TestTeamHelp(t *testing.T) {
	_, out, _ := teamRun(t, newFakeTeam(), false, "help")
	for _, sub := range []string{"found start", "found join", "found finish", "status", "sync", "invite cancel", "invite",
		"join", "admit", "scope create", "scope delete", "scope admin add", "scope admin remove", "remove", "admin add",
		"admin remove", "pending", "cosign", "add", "edit", "list", "requests", "request", "approve", "deny", "revoke",
		"grants", "get", "copy", "reset"} {
		if !strings.Contains(out, "coffer team "+sub) {
			t.Errorf("help lacks %q", sub)
		}
	}
	for _, flag := range []string{"--abandon", "--unlimited", "--once", "--force", "--out", "--code-file", "--for", "--resume"} {
		if !strings.Contains(out, flag) {
			t.Errorf("help lacks %s", flag)
		}
	}
	code, _, errOut := teamRun(t, newFakeTeam(), false)
	if code != ExitUsage || !strings.Contains(errOut, "coffer team approve") {
		t.Errorf("no sub-command: exit %d, %q", code, errOut)
	}
	var top bytes.Buffer
	printUsage(&top)
	if !strings.Contains(top.String(), "\n  team ") {
		t.Error("top-level help lacks team")
	}
}

// TestTeamInviteOut: --out writes the code to a new private file and never
// to stdout; an existing file is refused before the invite is made; without
// --out a non-terminal stdout is refused.
func TestTeamInviteOut(t *testing.T) {
	const code = "INVITE-SECRET-CODE"
	dir := t.TempDir()
	p := filepath.Join(dir, "invite.txt")
	f := newFakeTeam()
	f.secrets["team-invite"] = code
	f.data["team-invite"] = map[string]any{"id": strings.Repeat("cd", 32), "scope": "ops", "expires": time.Now().Add(time.Hour)}
	rc, out, errOut := teamRun(t, f, true, "invite", "--scope", "ops", "--out", p)
	if rc != ExitOK {
		t.Fatalf("exit %d: %s", rc, errOut)
	}
	if strings.Contains(out+errOut, code) {
		t.Fatal("the code was echoed")
	}
	if b, err := os.ReadFile(p); err != nil || strings.TrimSpace(string(b)) != code {
		t.Fatalf("file %q %v", b, err)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode().Perm())
		}
	}
	// Refuses to overwrite, before any invite is made.
	os.WriteFile(filepath.Join(dir, "taken.txt"), []byte("keep"), 0o600)
	f = newFakeTeam()
	f.secrets["team-invite"] = code
	rc, _, _ = teamRun(t, f, true, "invite", "--out", filepath.Join(dir, "taken.txt"))
	if rc == ExitOK || len(f.calls) != 0 {
		t.Fatalf("overwrite: exit %d, ops %v", rc, f.ops())
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "taken.txt")); string(b) != "keep" {
		t.Fatalf("existing file changed: %q", b)
	}
	// A failed invite leaves no file behind.
	f = newFakeTeam()
	f.errs["team-invite"] = agent.ErrDenied
	q := filepath.Join(dir, "denied.txt")
	if rc, _, _ = teamRun(t, f, true, "invite", "--out", q); rc != ExitDenied {
		t.Fatalf("denied: exit %d", rc)
	}
	if _, err := os.Stat(q); !os.IsNotExist(err) {
		t.Fatalf("file left after a failed invite: %v", err)
	}
	// No --out: printed to a terminal only.
	f = newFakeTeam()
	f.secrets["team-invite"] = code
	if rc, out, _ = teamRun(t, f, false, "invite"); rc == ExitOK || len(f.calls) != 0 || strings.Contains(out, code) {
		t.Fatalf("pipe: exit %d ops %v out %q", rc, f.ops(), out)
	}
	f = newFakeTeam()
	f.secrets["team-invite"] = code
	if rc, out, _ = teamRun(t, f, true, "invite"); rc != ExitOK || !strings.Contains(out, code) {
		t.Fatalf("terminal: exit %d out %q", rc, out)
	}
}

// TestTeamResetAbandon: only the literal --abandon flag sends abandon=1.
func TestTeamResetAbandon(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
		code int
	}{
		{[]string{"reset"}, "", ExitOK},
		{[]string{"reset", "--abandon"}, "1", ExitOK},
		{[]string{"reset", "--abandon=false"}, "", ExitOK},
		{[]string{"reset", "--abandon=yes"}, "", ExitUsage},
		{[]string{"reset", "abandon"}, "", ExitUsage},
	} {
		f := newFakeTeam()
		f.data["team-reset"] = map[string]string{"reset": "reset"}
		code, _, errOut := teamRun(t, f, false, c.args...)
		got, _ := f.last("team-reset")
		if code != c.code || got.args["abandon"] != c.want {
			t.Errorf("%v: exit %d abandon %q: %s", c.args, code, got.args["abandon"], errOut)
		}
	}
	// The refusal for an active identity names the flag.
	f := newFakeTeam()
	f.errs["team-reset"] = errors.New("exists: this vault holds an active team identity; abandon=1 removes it")
	_, _, errOut := teamRun(t, f, false, "reset")
	if !strings.Contains(errOut, "--abandon") {
		t.Errorf("hint %q", errOut)
	}
}

// TestTeamGetForce: a team secret goes to a non-terminal only with
// --force and to a terminal only with --reveal, refused before the agent
// is asked (a one-use grant is not spent).
func TestTeamGetForce(t *testing.T) {
	content := mustContent([]items.Field{
		{Name: "password", Secret: true, Value: []byte("s3cret")},
		{Name: "username", Value: []byte("bob")},
	})
	for _, c := range []struct {
		tty  bool
		args []string
		ok   bool
		out  string
	}{
		{false, []string{"get", "ops/k"}, false, ""},
		{false, []string{"get", "ops/k", "username"}, false, ""},
		{false, []string{"get", "ops/k", "--reveal"}, false, ""},
		{false, []string{"get", "ops/k", "--force"}, true, "s3cret"},
		{false, []string{"get", "ops/k", "username", "--force"}, true, "bob"},
		{true, []string{"get", "ops/k"}, false, ""},
		{true, []string{"get", "ops/k", "--force"}, false, ""},
		{true, []string{"get", "ops/k", "--reveal"}, true, "s3cret\n"},
	} {
		f := withItems(newFakeTeam())
		f.secrets["team-get"] = content
		code, out, errOut := teamRun(t, f, c.tty, c.args...)
		_, sent := f.last("team-get")
		if c.ok != (code == ExitOK) || c.ok != sent || out != c.out {
			t.Errorf("tty=%v %v: exit %d sent %v out %q: %s", c.tty, c.args, code, sent, out, errOut)
		}
	}
	// No such field: an error, nothing printed.
	f := withItems(newFakeTeam())
	f.secrets["team-get"] = content
	if code, out, _ := teamRun(t, f, false, "get", "ops/k", "nope", "--force"); code == ExitOK || out != "" {
		t.Errorf("missing field: exit %d out %q", code, out)
	}
}

// TestTeamCopy: copy puts the field on the clipboard, never stdout.
func TestTeamCopy(t *testing.T) {
	f := withItems(newFakeTeam())
	f.secrets["team-copy"] = mustContent([]items.Field{{Name: "password", Secret: true, Value: []byte("s3cret")}})
	code, out, errOut := teamRun(t, f, false, "copy", "ops/k", "--no-clear")
	if code != ExitOK || strings.Contains(out+errOut, "s3cret") {
		t.Fatalf("exit %d out %q err %q", code, out, errOut)
	}
}

// TestTeamFromPersonal: --from reads every field of the personal item,
// the main one first, plain ones from the metadata and the others through
// a release.
func TestTeamFromPersonal(t *testing.T) {
	f := withItems(newFakeTeam())
	f.meta["gh"] = agent.ItemMeta{ID: "p1", Name: "gh", Type: "login", Fields: []agent.FieldMeta{
		{Name: "username", Kind: "text", Level: "plain", Value: "bob"},
		{Name: "password", Kind: "text", Level: "secret"},
		{Name: "url", Kind: "text", Level: "plain", Value: "https://x"},
	}}
	f.reveal["p1/password"] = "pw"
	if code, _, errOut := teamRun(t, f, false, "add", "ops/gh", "--tier", "standard", "--from", "gh"); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	got, _ := f.last("team-put")
	fs, err := items.DecodeContent([]byte(got.secret))
	if err != nil {
		t.Fatal(err)
	}
	want := []items.Field{{Name: "password", Secret: true, Value: []byte("pw")}, {Name: "username", Value: []byte("bob")},
		{Name: "url", Value: []byte("https://x")}}
	if !reflect.DeepEqual(fs, want) {
		t.Fatalf("content %+v", fs)
	}
	if !reflect.DeepEqual(f.reveals, []string{"p1/password"}) {
		t.Fatalf("releases %v", f.reveals)
	}
}

// TestTeamFoundStart: the bootstrap code and witness keys become the op's
// args and secret parts; a bad witness key or code is refused before the
// agent.
func TestTeamFoundStart(t *testing.T) {
	node := ed25519.PublicKey(bytes.Repeat([]byte{7}, 32))
	wit := bytes.Repeat([]byte{9}, 32)
	var token [32]byte
	token[0] = 5
	knock := []byte("knock-key-bytes-0123456789abcdef")
	// As coffer-server's BootstrapCode encodes it.
	var enc wire.Enc
	enc.String("127.0.0.1:7443")
	enc.Fixed(node)
	enc.Bytes(knock)
	enc.Fixed(token[:])
	code := "coffer-bootstrap-1:" + base64.RawURLEncoding.EncodeToString(enc.Out())
	out := filepath.Join(t.TempDir(), "founding.txt")
	f := newFakeTeam()
	f.secrets["team-found-start"] = "FOUNDING-CODE"
	rc, stdout, errOut := teamRun(t, f, false, "found", "start", "--bootstrap", code, "--name", "Acme", "--as", "alice",
		"--witness", hex.EncodeToString(wit), "--quorum", "1", "--out", out)
	if rc != ExitOK {
		t.Fatalf("exit %d: %s", rc, errOut)
	}
	got, _ := f.last("team-found-start")
	want := map[string]string{"team": "Acme", "name": "alice", "server": "127.0.0.1:7443",
		"node": base64.StdEncoding.EncodeToString(node), "witnesses": base64.StdEncoding.EncodeToString(wit), "quorum": "1"}
	if !reflect.DeepEqual(got.args, want) {
		t.Fatalf("args %v", got.args)
	}
	parts := agent.EncodeParts([]agent.Part{{Name: "token", Value: token[:]}, {Name: "knock", Value: knock}})
	if got.secret != string(parts) {
		t.Fatal("secret parts differ")
	}
	if strings.Contains(stdout, "FOUNDING-CODE") {
		t.Fatal("code echoed")
	}
	if b, _ := os.ReadFile(out); strings.TrimSpace(string(b)) != "FOUNDING-CODE" {
		t.Fatalf("file %q", b)
	}
	for _, bad := range [][]string{
		{"--bootstrap", "nope", "--name", "A", "--as", "a", "--witness", hex.EncodeToString(wit), "--quorum", "1"},
		{"--bootstrap", code, "--name", "A", "--as", "a", "--witness", "zz", "--quorum", "1"},
		{"--bootstrap", code, "--name", "A", "--as", "a", "--quorum", "1"},
		{"--bootstrap", code, "--name", "A", "--as", "a", "--witness", hex.EncodeToString(wit)},
		{"--bootstrap", code, "--name", "A", "--witness", hex.EncodeToString(wit), "--quorum", "1"},
	} {
		f := newFakeTeam()
		if rc, _, _ := teamRun(t, f, true, append([]string{"found", "start"}, bad...)...); rc == ExitOK || len(f.calls) != 0 {
			t.Errorf("%v: exit %d ops %v", bad, rc, f.ops())
		}
	}
}

// TestTeamJoinWait: join prints the fingerprint, then waits; when not
// admitted it reports the last error and the note, and exits non-zero.
func TestTeamJoinWait(t *testing.T) {
	f := newFakeTeam()
	f.data["team-join"] = map[string]any{"fingerprint": "ABCD-1234", "team": "Acme\x1b[2J"}
	f.data["team-join-wait"] = map[string]any{"admitted": false, "fingerprint": "ABCD-1234",
		"last_error": "team: unreachable\x1b[31m", "note": "the invite's knock key has lapsed"}
	code, out, errOut := teamRun(t, f, false, "join", "CODE", "--name", "dave", "--timeout", "1s")
	if code == ExitOK {
		t.Fatal("not admitted, exit 0")
	}
	all := out + errOut
	for _, w := range []string{"ABCD-1234", "unreachable", "lapsed", "--resume"} {
		if !strings.Contains(all, w) {
			t.Errorf("output lacks %q: %s", w, all)
		}
	}
	if strings.ContainsRune(all, 0x1b) {
		t.Errorf("unsanitised output %q", all)
	}
	if w, _ := f.last("team-join-wait"); w.args["timeout"] != "1" {
		t.Errorf("timeout %v", w.args)
	}
	// --resume only waits.
	f = newFakeTeam()
	f.data["team-join-wait"] = map[string]any{"admitted": true, "fingerprint": "ABCD-1234", "log_size": 9}
	if code, _, errOut := teamRun(t, f, false, "join", "--resume"); code != ExitOK || !reflect.DeepEqual(f.ops(), []string{"team-join-wait"}) {
		t.Fatalf("resume: exit %d ops %v: %s", code, f.ops(), errOut)
	}
	// A clock error from the wait is shown as is.
	f = newFakeTeam()
	f.errs["team-join-wait"] = errors.New("team: unreachable (the invite's knock key is still valid, so this computer's clock is probably off)")
	if _, _, errOut := teamRun(t, f, false, "join", "--resume"); !strings.Contains(errOut, "clock") {
		t.Errorf("clock hint %q", errOut)
	}
}

// TestTeamStatusSanitised: agent text is cleaned before printing; the
// clock hint and alarms are shown.
func TestTeamStatusSanitised(t *testing.T) {
	f := newFakeTeam()
	f.data["team-status"] = agent.TeamStatus{Team: "Acme\x1b]0;x\x07", Me: "al\x1bice", Fingerprint: "FP", Server: "127.0.0.1:1",
		Clock: "clock off by 300 s", Alarms: []string{"witness 01: fork"}, SyncError: "bad\x1b[1m"}
	f.data["team-pending"] = []agent.PendingInfo{{ID: "ab", Change: "add \x1b[31mscope", Proposer: "bo\x1bb"}}
	f.data["team-admit-list"] = []agent.JoinInfo{{ID: "j", Name: "ev\x1bil", Fingerprint: "F", InvitedBy: "x\x1by"}}
	f.data["team-requests"] = []agent.RequestInfo{{ID: "r", Item: "i", Requester: "c\x1b", Reason: "r\x1b[0m"}}
	f.data["team-list"] = []agent.TeamItemInfo{{ID: "i", Name: "n\x1b", Scope: "s", Author: "a\x1b"}}
	f.data["team-grants"] = []agent.GrantInfo{{ID: "g", Item: "i", Name: "n\x1b", Scope: "s", Reason: "on \x1b[1mcall"}}
	for _, sub := range []string{"status", "pending", "admit", "requests", "list", "grants"} {
		code, out, errOut := teamRun(t, f, true, sub)
		if code != ExitOK || strings.ContainsRune(out, 0x1b) || strings.ContainsRune(out, 0x07) {
			t.Errorf("%s: exit %d %q %s", sub, code, out, errOut)
		}
		if sub == "grants" && !strings.Contains(out, "reason of g: on") {
			t.Errorf("grants lacks the reason: %q", out)
		}
		if sub == "status" && (!strings.Contains(out, "clock off by 300 s") || !strings.Contains(out, "fork")) {
			t.Errorf("status lacks clock or alarm: %q", out)
		}
	}
}

// TestTeamWaitingForWitnesses: status and sync say when the server holds
// log entries no published head covers yet (Task 13 e2e finding), and say
// nothing when there are none.
func TestTeamWaitingForWitnesses(t *testing.T) {
	f := newFakeTeam()
	f.data["team-status"] = agent.TeamStatus{Team: "acme", Fingerprint: "FP", LogSize: 4, Waiting: 2}
	f.data["team-sync"] = map[string]any{"log_size": 4, "waiting": 2}
	for _, sub := range []string{"status", "sync"} {
		code, out, errOut := teamRun(t, f, true, sub)
		if code != ExitOK || !strings.Contains(out, "2 log entries waiting for witnesses") {
			t.Errorf("%s: exit %d %q %s", sub, code, out, errOut)
		}
	}
	f.data["team-status"] = agent.TeamStatus{Team: "acme", Fingerprint: "FP", LogSize: 4}
	f.data["team-sync"] = map[string]any{"log_size": 4}
	for _, sub := range []string{"status", "sync"} {
		if _, out, _ := teamRun(t, f, true, sub); strings.Contains(out, "waiting") {
			t.Errorf("%s with nothing waiting: %q", sub, out)
		}
	}
}

// TestTeamItemRef: SCOPE/NAME resolves through team-list; unknown names
// are an error before the op.
func TestTeamItemRef(t *testing.T) {
	f := withItems(newFakeTeam())
	code, _, errOut := teamRun(t, f, false, "get", "ops/nope", "--force")
	if code == ExitOK || !strings.Contains(errOut, "ops/nope") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if _, sent := f.last("team-get"); sent {
		t.Fatal("team-get sent")
	}
}

// TestTeamGetControlChars: a value another member wrote with terminal
// control sequences is shown escaped on a terminal, with a note (the use
// is spent, so it is not refused); a pipe gets it as is.
func TestTeamGetControlChars(t *testing.T) {
	content := mustContent([]items.Field{{Name: "password", Secret: true, Value: []byte("pw\x1b]52;c;x\x07")}})
	f := withItems(newFakeTeam())
	f.secrets["team-get"] = content
	code, out, errOut := teamRun(t, f, true, "get", "ops/k", "--reveal")
	if code != ExitOK || strings.ContainsRune(out, 0x1b) || strings.ContainsRune(out, 0x07) ||
		!strings.Contains(out, `"pw\x1b]52;c;x\a"`) || !strings.Contains(errOut, "escaped") {
		t.Fatalf("terminal: exit %d out %q err %q", code, out, errOut)
	}
	f = withItems(newFakeTeam())
	f.secrets["team-get"] = content
	if code, out, _ := teamRun(t, f, false, "get", "ops/k", "--force"); code != ExitOK || out != "pw\x1b]52;c;x\x07" {
		t.Fatalf("pipe: exit %d out %q", code, out)
	}
}

// TestTeamAfterRelease: a failure after the item was released says the
// grant use was spent; a mistyped field lists the item's fields; a value
// the clipboard cannot carry is not copied.
func TestTeamAfterRelease(t *testing.T) {
	content := mustContent([]items.Field{{Name: "password", Secret: true, Value: []byte("pw")}, {Name: "username", Value: []byte("bob")}})
	f := withItems(newFakeTeam())
	f.secrets["team-get"] = content
	code, out, errOut := teamRun(t, f, false, "get", "ops/k", "passwd", "--force")
	if code == ExitOK || out != "" || !strings.Contains(errOut, "spent") || !strings.Contains(errOut, "password, username") {
		t.Errorf("missing field: exit %d out %q err %q", code, out, errOut)
	}
	f = withItems(newFakeTeam())
	f.secrets["team-get"] = "coffer-ti\x02 from the future"
	if code, _, errOut := teamRun(t, f, false, "get", "ops/k", "--force"); code == ExitOK || !strings.Contains(errOut, "spent") ||
		!strings.Contains(errOut, "upgrade") {
		t.Errorf("newer format: exit %d err %q", code, errOut)
	}
	f = withItems(newFakeTeam())
	f.secrets["team-copy"] = mustContent([]items.Field{{Name: "key", Secret: true, Value: []byte("a\x00b")}})
	if code, out, errOut := teamRun(t, f, false, "copy", "ops/k", "--no-clear"); code == ExitOK ||
		!strings.Contains(errOut, "spent") || strings.Contains(errOut, "coffer get") || strings.Contains(out+errOut, "a\x00b") {
		t.Errorf("NUL copy: exit %d err %q", code, errOut)
	}
}

// TestTeamFromTooManyFields: a personal item that cannot be encoded (more
// than items.MaxContentFields fields) is refused before team-put, never
// truncated.
func TestTeamFromTooManyFields(t *testing.T) {
	f := withItems(newFakeTeam())
	m := agent.ItemMeta{ID: "p1", Name: "big", Type: "custom"}
	for i := range items.MaxContentFields + 1 {
		m.Fields = append(m.Fields, agent.FieldMeta{Name: fmt.Sprint("f", i), Kind: "text", Level: "plain", Value: "v"})
	}
	f.meta["big"] = m
	code, _, errOut := teamRun(t, f, false, "add", "ops/big", "--tier", "standard", "--from", "big")
	if code == ExitOK || !strings.Contains(errOut, "301 fields") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if _, sent := f.last("team-put"); sent {
		t.Fatal("team-put sent")
	}
}

// TestTeamSubHelp: `coffer team <sub> --help` shows the sub-command's
// table line and its flags.
func TestTeamSubHelp(t *testing.T) {
	for _, sub := range [][]string{{"approve"}, {"invite", "cancel"}, {"scope", "admin", "add"}, {"status"}, {"deny"}} {
		code, _, errOut := teamRun(t, newFakeTeam(), false, append(sub, "--help")...)
		want := "usage: coffer team " + strings.Join(sub, " ")
		if code != ExitUsage || !strings.Contains(errOut, want) {
			t.Errorf("%v: exit %d %q", sub, code, errOut)
		}
	}
	_, _, errOut := teamRun(t, newFakeTeam(), false, "approve", "--help")
	if !strings.Contains(errOut, "--unlimited") && !strings.Contains(errOut, "-unlimited") {
		t.Errorf("approve flags: %q", errOut)
	}
}

// TestTeamCodeWarnings: a code on the command line, or in a file others
// can read, draws a warning.
func TestTeamCodeWarnings(t *testing.T) {
	f := newFakeTeam()
	f.data["team-join-wait"] = map[string]any{"admitted": true}
	if _, _, errOut := teamRun(t, f, false, "join", "CODE", "--name", "d"); !strings.Contains(errOut, "--code-file") {
		t.Errorf("argv join: %q", errOut)
	}
	if _, _, errOut := teamRun(t, newFakeTeam(), true, "found", "start", "--bootstrap", "x", "--name", "A", "--as", "a",
		"--witness", strings.Repeat("09", 32), "--quorum", "1"); !strings.Contains(errOut, "--bootstrap-file") {
		t.Errorf("argv bootstrap: %q", errOut)
	}
	dir := t.TempDir()
	priv := filepath.Join(dir, "priv.txt")
	pf, err := store.CreatePrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	pf.WriteString("CODE")
	pf.Close()
	f = newFakeTeam()
	f.data["team-join-wait"] = map[string]any{"admitted": true}
	if _, _, errOut := teamRun(t, f, false, "join", "--code-file", priv, "--name", "d"); strings.Contains(errOut, "warning") {
		t.Errorf("private file: %q", errOut)
	}
	if runtime.GOOS != "windows" {
		open := filepath.Join(dir, "open.txt")
		os.WriteFile(open, []byte("CODE"), 0o644)
		f = newFakeTeam()
		f.data["team-join-wait"] = map[string]any{"admitted": true}
		if _, _, errOut := teamRun(t, f, false, "join", "--code-file", open, "--name", "d"); !strings.Contains(errOut, "readable only by you") {
			t.Errorf("open file: %q", errOut)
		}
	}
}

// TestTeamUnknownTierCeiling: a tier this build does not know gets the
// strictest ceiling (1 day).
func TestTeamUnknownTierCeiling(t *testing.T) {
	f := newFakeTeam()
	f.data["team-list"] = []agent.TeamItemInfo{{ID: strings.Repeat("33", 16), Name: "u", Scope: "ops", V: 1, Tier: "unknown-9"}}
	code, _, errOut := teamRun(t, f, false, "request", "ops/u", "--for", "2d")
	if _, sent := f.last("team-request"); code == ExitOK || sent || !strings.Contains(errOut, "1 day") {
		t.Fatalf("exit %d sent %v: %s", code, sent, errOut)
	}
	f = newFakeTeam()
	f.data["team-list"] = []agent.TeamItemInfo{{ID: strings.Repeat("33", 16), Name: "u", Scope: "ops", V: 1, Tier: "unknown-9"}}
	if code, _, errOut := teamRun(t, f, false, "request", "ops/u", "--for", "12h"); code != ExitOK {
		t.Fatalf("12h: exit %d: %s", code, errOut)
	}
}

// errWriter fails every write.
type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// errClipboard fails every write.
type errClipboard struct{ fakeClipboard }

func (*errClipboard) Write([]byte) (any, error) { return nil, errors.New("clipboard busy") }

// TestTeamDeliveryFailures: a stdout or clipboard failure after the
// release says the grant use was spent.
func TestTeamDeliveryFailures(t *testing.T) {
	content := mustContent([]items.Field{{Name: "password", Secret: true, Value: []byte("pw")}})
	f := withItems(newFakeTeam())
	f.secrets["team-get"] = content
	old := teamConnect
	teamConnect = func(*Env) (teamAgent, error) { return f, nil }
	defer func() { teamConnect = old }()
	var errb bytes.Buffer
	e := &Env{Stdout: errWriter{}, Stderr: &errb, StdoutTTY: func() bool { return false }, Clipboard: &errClipboard{}}
	if code := Run([]string{"team", "get", "ops/k", "--force"}, e); code == ExitOK || !strings.Contains(errb.String(), "spent") {
		t.Errorf("stdout: exit %d %q", code, errb.String())
	}
	f.secrets["team-copy"] = content
	errb.Reset()
	if code := Run([]string{"team", "copy", "ops/k", "--no-clear"}, e); code == ExitOK || !strings.Contains(errb.String(), "spent") {
		t.Errorf("clipboard: exit %d %q", code, errb.String())
	}
}
