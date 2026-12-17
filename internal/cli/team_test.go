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
	"slices"
	"strings"
	"testing"
	"time"

	"coffer/internal/agent"
	"coffer/internal/store"
	"coffer/internal/team/items"
	"coffer/internal/team/teamlog"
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
	calls    []teamCall
	previews []teamCall        // team-preview calls (shownAgent)
	shown    []string          // each op's Args "shown" (empty: none)
	stderr   *bytes.Buffer     // the run's stderr (teamRun)
	errAt    map[string]string // op -> stderr when the op itself was sent
	data     map[string]any    // op -> Data
	secrets  map[string]string // op -> Response.Secret
	errs     map[string]error
	meta     map[string]agent.ItemMeta // personal items (Show)
	reveal   map[string]string         // "item/field" -> value
	reveals  []string
	closed   bool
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
	if op == "team-preview" {
		// The CLI's preview before a prompting op (shownAgent): recorded
		// apart, so f.calls lists the ops themselves.
		f.previews = append(f.previews, teamCall{op, a, string(secret)})
		if err := f.errs[op]; err != nil {
			return nil, err
		}
		p := agent.PromptPreview{Item: "team acme", Reason: "approve: " + a["op"], Details: []string{"grantee: \"bob\", fingerprint FP-BOB"},
			Digest: "d-" + a["op"]}
		if d, ok := f.data[op]; ok {
			p = d.(agent.PromptPreview)
		}
		b, _ := json.Marshal(p)
		return nil, json.Unmarshal(b, out)
	}
	f.shown = append(f.shown, a["shown"])
	if f.stderr != nil {
		if f.errAt == nil {
			f.errAt = map[string]string{}
		}
		f.errAt[op] = f.stderr.String()
	}
	delete(a, "shown")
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
	old := teamDial
	teamDial = func(*Env) (teamAgent, error) { return f, nil }
	defer func() { teamDial = old }()
	var out, errb bytes.Buffer
	e := &Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
		StdoutTTY: func() bool { return tty }, StdinTTY: func() bool { return false },
		Clipboard: &fakeClipboard{}, ClearAfter: time.Millisecond,
		ReadSecret: func(string) ([]byte, error) { return nil, errors.New("no terminal") },
		ReadLine:   func(string) (string, error) { return "", errors.New("no terminal") }}
	f.stderr = &errb
	code := Run(append([]string{"team"}, args...), e)
	f.stderr = nil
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
	{ID: strings.Repeat("22", 16), Name: "s", Scope: "ops", V: 1, Tier: "sensitive", Author: "alice", K: 1, CeilingS: 7 * 24 * 3600},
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
			map[string]string{"request": strings.Repeat("aa", 16), "duration": "4h0m0s", "join": "1"}, ""},
		{[]string{"approve", strings.Repeat("aa", 16), "--for", "4h", "--once"}, "team-approve",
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
			f.data["team-pending"] = []agent.PendingInfo{{ID: "abcd", Change: "add scope", Proposer: "alice"}}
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
	}{{"", "", false}, {"--once", "1", false}, {"--unlimited", "0", true}} {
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
		"grants", "get", "copy", "reset", "policy", "policy set"} {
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
	old := teamDial
	teamDial = func(*Env) (teamAgent, error) { return f, nil }
	defer func() { teamDial = old }()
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

// ---- threshold approvals and policy (plan 2, Task 10) ----

// TestTeamPolicySetArgs: tier validation, --ceiling with --until-revoked,
// and the args map sent.
func TestTeamPolicySetArgs(t *testing.T) {
	for _, args := range [][]string{
		{"policy", "set"}, {"policy", "set", "ops"}, {"policy", "set", "ops", "top", "--k", "2"},
		{"policy", "set", "ops", "gold"}, {"policy", "set", "ops", "standard", "--ceiling", "1d", "--until-revoked"},
		{"policy", "set", "ops", "standard", "--ceiling", "soon"}, {"policy", "set", "ops", "standard", "--ceiling", "-1h"},
		{"policy", "set", "ops", "standard", "--ceiling", "1500ms"}, {"policy", "set", "ops", "standard", "--k", "0"},
		{"policy", "set", "ops", "standard", "extra", "--k", "2"}, {"policy", "a", "b"},
	} {
		f := newFakeTeam()
		if code, _, _ := teamRun(t, f, false, args...); code != ExitUsage || len(f.calls) != 0 {
			t.Errorf("%v: exit %d, ops %v", args, code, f.ops())
		}
	}
	for _, c := range []struct {
		args []string
		want map[string]string
	}{
		{[]string{"policy", "set", "ops", "sensitive", "--k", "2"},
			map[string]string{"change": "policy-set", "scope": "ops", "tier": "sensitive", "k": "2"}},
		{[]string{"policy", "set", "ops", "sensitive", "--ceiling", "1d", "--reason-required"},
			map[string]string{"change": "policy-set", "scope": "ops", "tier": "sensitive", "ceiling": "24h0m0s", "reason-required": "1"}},
		{[]string{"policy", "set", "ops", "standard", "--until-revoked"},
			map[string]string{"change": "policy-set", "scope": "ops", "tier": "standard", "ceiling": "until-revoked"}},
		{[]string{"policy", "set", "ops", "standard", "--k", "3", "--ceiling", "90m"},
			map[string]string{"change": "policy-set", "scope": "ops", "tier": "standard", "k": "3", "ceiling": "1h30m0s"}},
	} {
		f := newFakeTeam()
		f.data["team-propose"] = agent.PendingInfo{ID: "ab12", Change: "policy of ops, tier sensitive: k 1 -> 2"}
		code, out, errOut := teamRun(t, f, false, c.args...)
		got, ok := f.last("team-propose")
		if code != ExitOK || !ok || !reflect.DeepEqual(got.args, c.want) {
			t.Errorf("%v: exit %d args %v, want %v: %s", c.args, code, got.args, c.want, errOut)
		}
		if !strings.Contains(out, "Proposed: policy of ops") || !strings.Contains(out, "coffer team cosign ID") {
			t.Errorf("%v: output %q", c.args, out)
		}
	}
}

// TestTeamPolicyList: the effective policies print in plain words, a
// stuck tier says so, and a scope is passed to the agent.
func TestTeamPolicyList(t *testing.T) {
	f := newFakeTeam()
	f.data["team-policy"] = []agent.PolicyInfo{
		{Scope: "ops", Tier: "standard", K: 1, Ceiling: "until-revoked", Admins: 3},
		{Scope: "ops", Tier: "sensitive", K: 2, Ceiling: "168h0m0s", ReasonRequired: true, Admins: 2, Stuck: true},
		{Scope: "e\x1bvil", Tier: "sensitive", K: 1, Ceiling: "24h0m0s", Admins: 2},
	}
	code, out, errOut := teamRun(t, f, true, "policy", "ops")
	got, _ := f.last("team-policy")
	if code != ExitOK || got.args["scope"] != "ops" {
		t.Fatalf("exit %d args %v: %s", code, got.args, errOut)
	}
	for _, w := range []string{"until revoked", "7 days", "1 day", "required", "2 (stuck: needs 3)", "1 tier stuck"} {
		if !strings.Contains(out, w) {
			t.Errorf("policy output lacks %q:\n%s", w, out)
		}
	}
	if strings.ContainsRune(out, 0x1b) {
		t.Errorf("not cleaned: %q", out)
	}
	f = newFakeTeam()
	if code, _, _ := teamRun(t, f, true, "policy"); code != ExitOK {
		t.Fatalf("no scope: exit %d", code)
	}
	if got, _ := f.last("team-policy"); len(got.args) != 0 {
		t.Errorf("args %v", got.args)
	}
}

// TestTeamApproveJoinSendsJoin: no term flag sends join=1 and no terms;
// a term flag sends the terms as before and no join.
func TestTeamApproveJoinSendsJoin(t *testing.T) {
	req := strings.Repeat("aa", 16)
	for _, c := range []struct {
		flags []string
		want  map[string]string
	}{
		{nil, map[string]string{"join": "1"}},
		{[]string{"--reason", "r"}, map[string]string{"join": "1", "reason": "r"}},
		{[]string{"--once"}, map[string]string{"uses": "1"}},
		{[]string{"--unlimited"}, map[string]string{"uses": "0"}},
		{[]string{"--edit"}, map[string]string{"uses": "1", "edit": "1"}},
	} {
		f := withItems(newFakeTeam())
		if code, _, errOut := teamRun(t, f, false, append([]string{"approve", req, "--for", "1h"}, c.flags...)...); code != ExitOK {
			t.Fatalf("%v: exit %d: %s", c.flags, code, errOut)
		}
		got, _ := f.last("team-approve")
		want := map[string]string{"request": req, "duration": "1h0m0s"}
		for k, v := range c.want {
			want[k] = v
		}
		if !reflect.DeepEqual(got.args, want) {
			t.Errorf("%v: args %v, want %v", c.flags, got.args, want)
		}
	}
}

// TestTeamApproveJoinOutput: a partial approval says who else must act;
// the completing one says the grant is complete and delivered.
func TestTeamApproveJoinOutput(t *testing.T) {
	req := strings.Repeat("aa", 16)
	grant := strings.Repeat("cd", 16)
	f := withItems(newFakeTeam())
	f.data["team-approve"] = map[string]any{"grant": grant, "approvals": 1, "need": 2}
	code, out, errOut := teamRun(t, f, false, "approve", req, "--for", "1h")
	want := "Approval recorded (1 of 2); another admin must run `coffer team approve " + req + "`."
	if code != ExitOK || !strings.Contains(out, want) || strings.Contains(out, "delivered") {
		t.Fatalf("partial: exit %d %q %s", code, out, errOut)
	}
	f.data["team-approve"] = map[string]any{"grant": grant, "approvals": 2, "need": 2}
	code, out, errOut = teamRun(t, f, false, "approve", req, "--for", "1h")
	want = "Grant " + grant + " complete (2 of 2) and delivered."
	if code != ExitOK || !strings.Contains(out, want) {
		t.Fatalf("complete: exit %d %q %s", code, out, errOut)
	}
	f.data["team-approve"] = map[string]any{"grant": grant, "approvals": 1, "need": 1}
	if _, out, _ = teamRun(t, f, false, "approve", req, "--for", "1h"); !strings.Contains(out, "Grant "+grant+" delivered.") {
		t.Errorf("k=1: %q", out)
	}
}

// TestTeamApproveJoinConflict: the agent's refusal of explicit terms that
// differ from the pending grant's is shown, naming the pending terms;
// nothing is printed as done.
func TestTeamApproveJoinConflict(t *testing.T) {
	req := strings.Repeat("aa", 16)
	f := withItems(newFakeTeam())
	f.errs["team-approve"] = fmt.Errorf("%w: the pending grant is for uses=3, use only; join it with the same terms (or give none)",
		agent.ErrBadRequest)
	code, out, errOut := teamRun(t, f, false, "approve", req, "--for", "1h", "--once")
	got, _ := f.last("team-approve")
	if code == ExitOK || !strings.Contains(errOut, "uses=3") || got.args["uses"] != "1" || got.args["join"] != "" {
		t.Fatalf("exit %d args %v: %s", code, got.args, errOut)
	}
	if strings.Contains(out, "delivered") || strings.Contains(out, "recorded") {
		t.Errorf("stdout %q", out)
	}
}

// TestTeamRequestsMine: a request this admin approved shows as waiting,
// not as something to approve again, and approve refuses it locally.
func TestTeamRequestsMine(t *testing.T) {
	r1, r2 := strings.Repeat("aa", 16), strings.Repeat("bb", 16)
	f := withItems(newFakeTeam())
	f.data["team-requests"] = []agent.RequestInfo{
		{ID: r1, Item: teamItems[0].ID, Name: "k", Requester: "carol", Want: "2h0m0s", Approvals: 1, Need: 3, Approvers: []string{"al\x1bice"}, Mine: true},
		{ID: r2, Item: teamItems[0].ID, Name: "k", Requester: "dave", Want: "1h0m0s", Approvals: 1, Need: 2, Approvers: []string{"bob"}},
	}
	code, out, errOut := teamRun(t, f, true, "requests")
	if code != ExitOK || strings.ContainsRune(out, 0x1b) {
		t.Fatalf("exit %d %q %s", code, out, errOut)
	}
	if !strings.Contains(out, "approved 1/3 by al?ice; you approved it: waiting for 2 more approval(s) from other admins") {
		t.Errorf("mine: %q", out)
	}
	if !strings.Contains(out, "approved 1/2 by bob; needs 1 more: `coffer team approve "+r2+"` adds yours") {
		t.Errorf("other: %q", out)
	}
	if strings.Contains(out, "`coffer team approve "+r1+"`") {
		t.Errorf("a request this admin approved is offered again: %q", out)
	}
	f.calls = nil
	code, _, errOut = teamRun(t, f, false, "approve", r1, "--for", "1h")
	if _, sent := f.last("team-approve"); code == ExitOK || sent || !strings.Contains(errOut, "approved request "+r1+" already") && !strings.Contains(errOut, "you approved request "+r1+" already") {
		t.Errorf("approve of mine: exit %d sent %v: %s", code, sent, errOut)
	}
	f.data["team-requests"] = []agent.RequestInfo{{ID: r2, Item: teamItems[0].ID, Requester: "dave", Want: "1h"}}
	if _, out, _ = teamRun(t, f, true, "requests"); strings.Contains(out, "approved") {
		t.Errorf("no approvals yet: %q", out)
	}
}

// TestTeamStatusStuck: status lists the stuck tiers and the grants a
// stricter policy dropped, in plain words and cleaned.
func TestTeamStatusStuck(t *testing.T) {
	f := newFakeTeam()
	f.data["team-status"] = agent.TeamStatus{Team: "acme", Fingerprint: "FP",
		Stuck:     []string{"scope o\x1bps, tier standard: 2 admins, needs 3 (k = 2); no new grants"},
		Rerequest: []string{"grant g1 on k: dropped; request access again (coffer team request)"}}
	code, out, errOut := teamRun(t, f, true, "status")
	if code != ExitOK || strings.ContainsRune(out, 0x1b) {
		t.Fatalf("exit %d %q %s", code, out, errOut)
	}
	for _, w := range []string{"Stuck", "scope o?ps, tier standard: 2 admins, needs 3 (k = 2); no new grants",
		"request access again", "grant g1 on k"} {
		if !strings.Contains(out, w) {
			t.Errorf("status lacks %q:\n%s", w, out)
		}
	}
	f.data["team-status"] = agent.TeamStatus{Team: "acme", Fingerprint: "FP"}
	if _, out, _ = teamRun(t, f, true, "status"); strings.Contains(out, "Stuck") || strings.Contains(out, "stricter") {
		t.Errorf("nothing stuck: %q", out)
	}
}

// TestTeamSyncStuck: sync prints the stuck notice and the re-request
// lines, and nothing when there are none.
func TestTeamSyncStuck(t *testing.T) {
	f := newFakeTeam()
	f.data["team-sync"] = map[string]any{"log_size": 4,
		"stuck":     []string{"scope ops, tier standard: 2 admins, needs 3 (k = 2); no new grants", "scope ops, tier sensitive: 2 admins, needs 3 (k = 2); no new grants"},
		"rerequest": []string{"grant g1 on k: dropped at T; request access again (coffer team request)"}}
	code, out, errOut := teamRun(t, f, true, "sync")
	if code != ExitOK || !strings.Contains(out, "2 tier(s) stuck: see `coffer team status`") {
		t.Fatalf("exit %d %q %s", code, out, errOut)
	}
	if !strings.Contains(out, "request access again") || !strings.Contains(out, "grant g1 on k") {
		t.Errorf("re-request notice: %q", out)
	}
	f.data["team-sync"] = map[string]any{"log_size": 4}
	if _, out, _ = teamRun(t, f, true, "sync"); strings.Contains(out, "stuck") || strings.Contains(out, "request access") {
		t.Errorf("nothing stuck: %q", out)
	}
}

// TestCheckCeilingFromPolicy: the ceiling is the policy's (CeilingS), not
// a built-in default: a 1-day policy refuses --for 2d locally, a longer
// one allows it.
func TestCheckCeilingFromPolicy(t *testing.T) {
	short := []agent.TeamItemInfo{{ID: strings.Repeat("11", 16), Name: "k", Scope: "ops", V: 3, Tier: "standard", CeilingS: 86400}}
	f := newFakeTeam()
	f.data["team-list"] = short
	code, _, errOut := teamRun(t, f, false, "request", "ops/k", "--for", "2d")
	if _, sent := f.last("team-request"); code == ExitOK || sent || !strings.Contains(errOut, "1 day") {
		t.Fatalf("2d: exit %d sent %v: %s", code, sent, errOut)
	}
	if code, _, errOut = teamRun(t, f, false, "request", "ops/k", "--for", "20h"); code != ExitOK {
		t.Fatalf("20h: exit %d: %s", code, errOut)
	}
	// Approve checks it too, from the request's item.
	f = newFakeTeam()
	f.data["team-list"] = short
	f.data["team-requests"] = []agent.RequestInfo{{ID: strings.Repeat("aa", 16), Item: short[0].ID, Requester: "carol", Want: "2d"}}
	code, _, errOut = teamRun(t, f, false, "approve", strings.Repeat("aa", 16), "--for", "2d")
	if _, sent := f.last("team-approve"); code == ExitOK || sent || !strings.Contains(errOut, "1 day") {
		t.Fatalf("approve 2d: exit %d sent %v: %s", code, sent, errOut)
	}
	// A standard item with no ceiling reported has none; a sensitive one
	// with a longer policy than the old default allows it.
	f = newFakeTeam()
	f.data["team-list"] = []agent.TeamItemInfo{{ID: strings.Repeat("11", 16), Name: "k", Scope: "ops", V: 3, Tier: "sensitive", CeilingS: 10 * 86400}}
	if code, _, errOut = teamRun(t, f, false, "request", "ops/k", "--for", "9d"); code != ExitOK {
		t.Fatalf("9d under a 10-day policy: exit %d: %s", code, errOut)
	}
}

// TestTeamUsageListsPolicy: the help lists policy and policy set, with the
// strengthening-only note, and the changed commands' help mentions joining.
func TestTeamUsageListsPolicy(t *testing.T) {
	_, out, _ := teamRun(t, newFakeTeam(), false, "help")
	for _, w := range []string{"coffer team policy [SCOPE]", "coffer team policy set SCOPE TIER", "--until-revoked", "--reason-required",
		"only strengthening (raise k, shorten the ceiling, add a reason) is possible in this version",
		"join a grant another admin", "approved 1/2 by NAME"} {
		if !strings.Contains(out, w) {
			t.Errorf("help lacks %q", w)
		}
	}
	for _, sub := range [][]string{{"policy"}, {"policy", "set"}} {
		code, _, errOut := teamRun(t, newFakeTeam(), false, append(sub, "--help")...)
		if code != ExitUsage || !strings.Contains(errOut, "usage: coffer team "+strings.Join(sub, " ")) {
			t.Errorf("%v --help: exit %d %q", sub, code, errOut)
		}
	}
}

// TestTeamCosignShowsChange: the agent's description of a proposed change
// (a policy: current and proposed) is printed before the co-sign op; the
// CLI sends nothing but the id.
func TestTeamCosignShowsChange(t *testing.T) {
	f := newFakeTeam()
	f.data["team-pending"] = []agent.PendingInfo{{ID: "ab12", Change: "policy of ops, tier sensitive: k 1 -> 2 (ceiling 7 days -> 1 day)", Proposer: "alice"}}
	f.data["team-cosign"] = map[string]any{"applied": true, "have": 2, "need": 2, "log_entry": 9}
	code, out, errOut := teamRun(t, f, false, "cosign", "ab12")
	if code != ExitOK || !strings.Contains(out, "ceiling 7 days -> 1 day") || !strings.Contains(out, "Applied at log index 9") ||
		strings.Index(out, "ceiling 7 days") > strings.Index(out, "Co-signed") {
		t.Fatalf("exit %d %q %s", code, out, errOut)
	}
	got, _ := f.last("team-cosign")
	if !reflect.DeepEqual(got.args, map[string]string{"id": "ab12"}) {
		t.Errorf("args %v", got.args)
	}
}

// TestTeamCosignPartial (PF3-1): a co-signature short of the entry's
// count says how many signatures it has and how many admins must still
// co-sign; team pending shows each change's signatures.
func TestTeamCosignPartial(t *testing.T) {
	f := newFakeTeam()
	f.data["team-pending"] = []agent.PendingInfo{{ID: "ab12", Change: "add to group", Proposer: "alice", Signed: []string{"alice", "bob"},
		Have: 2, Need: 3}}
	f.data["team-cosign"] = map[string]any{"applied": false, "have": 2, "need": 3}
	code, out, errOut := teamRun(t, f, false, "cosign", "ab12")
	if code != ExitOK || !strings.Contains(out, "Co-signed: 2 of 3 signatures; 1 more admin must co-sign") ||
		strings.Contains(out, "Applied") || len(f.previews) != 1 {
		t.Fatalf("exit %d %q %s", code, out, errOut)
	}
	code, out, errOut = teamRun(t, f, false, "pending")
	if code != ExitOK || !strings.Contains(out, "signatures 2/3") || !strings.Contains(out, "alice, bob") {
		t.Fatalf("pending: exit %d %q %s", code, out, errOut)
	}
}

// TestTeamGrantsApprovers: the grants list names the approvers.
func TestTeamGrantsApprovers(t *testing.T) {
	f := newFakeTeam()
	f.data["team-grants"] = []agent.GrantInfo{{ID: "g", Item: "i", Name: "k", Scope: "ops", V: 1, Uses: 1, Approvers: []string{"alice", "bo\x1bb"}}}
	code, out, _ := teamRun(t, f, true, "grants")
	if code != ExitOK || !strings.Contains(out, "alice, bo?b") || strings.ContainsRune(out, 0x1b) {
		t.Fatalf("exit %d %q", code, out)
	}
}

// TestTeamCosignFailsClosed: if the change cannot be shown (team-pending
// fails, the id is not listed, or it has no description) no team-cosign is
// sent.
func TestTeamCosignFailsClosed(t *testing.T) {
	for name, set := range map[string]func(f *fakeTeam){
		"pending fails": func(f *fakeTeam) { f.errs["team-pending"] = errors.New("agent busy") },
		"not listed":    func(f *fakeTeam) { f.data["team-pending"] = []agent.PendingInfo{{ID: "other", Change: "x"}} },
		"no text":       func(f *fakeTeam) { f.data["team-pending"] = []agent.PendingInfo{{ID: "ab12", Change: " "}} },
	} {
		f := newFakeTeam()
		set(f)
		code, _, errOut := teamRun(t, f, false, "cosign", "ab12")
		if _, sent := f.last("team-cosign"); sent || code == ExitOK || !strings.Contains(errOut, "not co-signing") {
			t.Errorf("%s: exit %d sent %v: %s", name, code, sent, errOut)
		}
	}
}

// TestTeamKOneEra: team list marks a version written at k 1 in a tier now
// at k 2, not one written at k 2, and marks an unknown k when written (an
// absent born_k) as unknown, never blank. team status says "not checked"
// until the agent has an item list, then lists the k=1-era versions.
func TestTeamKOneEra(t *testing.T) {
	f := newFakeTeam()
	f.data["team-list"] = []agent.TeamItemInfo{
		{ID: strings.Repeat("11", 16), Name: "old", Scope: "ops", V: 1, Tier: "standard", K: 2, BornK: 1},
		{ID: strings.Repeat("22", 16), Name: "new", Scope: "ops", V: 1, Tier: "standard", K: 2, BornK: 2},
		{ID: strings.Repeat("33", 16), Name: "unk", Scope: "ops", V: 1, Tier: "standard", K: 2},
		{ID: strings.Repeat("44", 16), Name: "low", Scope: "ops", V: 1, Tier: "sensitive", K: 1, BornK: 1},
	}
	code, out, errOut := teamRun(t, f, true, "list")
	if code != ExitOK {
		t.Fatalf("exit %d %s", code, errOut)
	}
	lines := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			lines[f[0]] = l
		}
	}
	if !strings.Contains(lines["ops/old"], "written at k=1 (server says): edit it") || strings.Contains(lines["ops/new"], "k=1") ||
		strings.Contains(lines["ops/new"], "unknown") || !strings.Contains(lines["ops/unk"], "k when written unknown") ||
		strings.Contains(lines["ops/low"], "k=1") || !strings.Contains(out, "NOTE") {
		t.Fatalf("team list:\n%s", out)
	}
	f.data["team-status"] = agent.TeamStatus{Team: "acme", Fingerprint: "FP"}
	if _, out, _ = teamRun(t, f, true, "status"); !strings.Contains(out, "not checked (run `coffer team list` first)") {
		t.Fatalf("status without an item list:\n%s", out)
	}
	f.data["team-status"] = agent.TeamStatus{Team: "acme", Fingerprint: "FP", ItemsChecked: true}
	if _, out, _ = teamRun(t, f, true, "status"); !strings.Contains(out, "k=1-era versions:  none reported by the server") {
		t.Fatalf("status with none:\n%s", out)
	}
	f.data["team-status"] = agent.TeamStatus{Team: "acme", Fingerprint: "FP", ItemsChecked: true,
		KOneEra: []string{"ops/old v1 (tier standard)"}, KOneEraUnknown: 2}
	_, out, _ = teamRun(t, f, true, "status")
	for _, w := range []string{"1 reported by the server (listed below); 2 item(s) unknown", "Written while k was 1", "  ops/old v1 (tier standard)", "coffer team edit"} {
		if !strings.Contains(out, w) {
			t.Fatalf("status lacks %q:\n%s", w, out)
		}
	}
}

// TestTeamPreviewShownFirst: each op with a presence prompt is previewed
// first, the preview (the agent's text, in full) is on stderr before the op
// is sent, and the op carries the preview's digest; ops without a cut
// prompt (team-get) are sent directly.
func TestTeamPreviewShownFirst(t *testing.T) {
	f := newFakeTeam()
	f.data["team-preview"] = agent.PromptPreview{Item: "ops/db", Reason: "approve: give \"bob\", who claims to be that member, use for 30m",
		Details: []string{"grantee: \"bob\", fingerprint ABCD-EFGH-IJKL-MNOP-QRST-UVWX", "duration: for 30m0s"}, Digest: "d1"}
	code, _, errs := teamRun(t, f, false, "approve", strings.Repeat("aa", 16), "--for", "30m")
	if code != 0 {
		t.Fatalf("approve: %d %s", code, errs)
	}
	if len(f.previews) != 1 || f.previews[0].args["op"] != "team-approve" || f.previews[0].args["request"] != strings.Repeat("aa", 16) {
		t.Fatalf("previews %+v", f.previews)
	}
	before := f.errAt["team-approve"]
	for _, want := range []string{"Confirm in the prompt that follows", "ops/db: approve: give \"bob\", who claims to be that member, use for 30m",
		"grantee: \"bob\", fingerprint ABCD-EFGH-IJKL-MNOP-QRST-UVWX", "duration: for 30m0s"} {
		if !strings.Contains(before, want) {
			t.Fatalf("stderr before team-approve was sent: %q, want %q", before, want)
		}
	}
	if n := len(f.calls); n == 0 || f.calls[n-1].op != "team-approve" || f.shown[n-1] != "d1" || slices.Contains(f.shown[:n-1], "d1") {
		t.Fatalf("calls %+v shown %q: want team-approve last, sent with the preview's digest", f.calls, f.shown)
	}
	// A preview the agent refuses is the op's refusal: the op is not sent.
	f = newFakeTeam()
	f.errs["team-preview"] = agent.ErrBadRequest
	if code, _, _ := teamRun(t, f, false, "cosign", strings.Repeat("bb", 16)); code == 0 || slices.ContainsFunc(f.calls, func(c teamCall) bool { return c.op == "team-cosign" }) {
		t.Fatalf("cosign after a refused preview: %d, calls %+v", code, f.calls)
	}
	// No preview for an op whose prompt is not cut.
	f = withItems(newFakeTeam())
	f.errs["team-get"] = agent.ErrNoGrant
	teamRun(t, f, false, "get", "ops/k", "--force")
	if len(f.previews) != 0 || !slices.ContainsFunc(f.calls, func(c teamCall) bool { return c.op == "team-get" }) {
		t.Fatalf("team get: previews %+v, calls %+v", f.previews, f.calls)
	}
}

// TestTeamGroupArgs: group create/delete/add/remove parse SCOPE/NAME and
// send the right args; create draws one id for the preview and the run.
func TestTeamGroupArgs(t *testing.T) {
	f := newFakeTeam()
	if code, _, errOut := teamRun(t, f, true, "group", "create", "ops/oncall"); code != ExitOK {
		t.Fatalf("create: %d %s", code, errOut)
	}
	c, _ := f.last("team-propose")
	id := c.args["id"]
	if c.args["change"] != "group-create" || c.args["scope"] != "ops" || c.args["group"] != "oncall" || len(id) != 32 {
		t.Fatalf("create args %+v", c.args)
	}
	if _, err := hex.DecodeString(id); err != nil {
		t.Fatalf("id %q not hex", id)
	}
	if len(f.previews) != 1 || f.previews[0].args["id"] != id || f.previews[0].args["change"] != "group-create" {
		t.Fatalf("preview %+v does not carry the run's id %s", f.previews, id)
	}
	f2 := newFakeTeam()
	teamRun(t, f2, true, "group", "create", "ops/oncall")
	if c2, _ := f2.last("team-propose"); c2.args["id"] == id {
		t.Errorf("two creates drew the same id")
	}

	f = newFakeTeam()
	if code, _, _ := teamRun(t, f, true, "group", "delete", "ops/oncall"); code != ExitOK {
		t.Fatalf("delete: %d", code)
	}
	if c, _ := f.last("team-propose"); c.args["change"] != "group-delete" || c.args["scope"] != "ops" || c.args["group"] != "oncall" {
		t.Errorf("delete args %+v", c.args)
	}
	f = newFakeTeam()
	teamRun(t, f, true, "group", "add", "ops/oncall", "ann", "bob")
	if c, _ := f.last("team-propose"); c.args["change"] != "group-members" || c.args["add"] != "ann,bob" || c.args["remove"] != "" ||
		c.args["scope"] != "ops" || c.args["group"] != "oncall" {
		t.Errorf("add args %+v", c.args)
	}
	f = newFakeTeam()
	teamRun(t, f, true, "group", "remove", "ops/oncall", "ann")
	if c, _ := f.last("team-propose"); c.args["remove"] != "ann" || c.args["add"] != "" {
		t.Errorf("remove args %+v", c.args)
	}

	many := make([]string, teamlog.MaxGroupBatch+1)
	for i := range many {
		many[i] = fmt.Sprintf("m%d", i)
	}
	for _, args := range [][]string{
		{"group", "add", "ops/oncall"}, {"group", "remove", "ops/oncall"}, {"group", "add", "ops"}, {"group", "add", "/x", "ann"},
		{"group", "create"}, {"group", "create", "ops"}, {"group", "create", "ops/a", "extra"}, {"group", "delete", "ops/a", "x"},
		{"group", "add", "ops/oncall", "a,b"}, {"group", "add", "ops/oncall", ""},
		append([]string{"group", "add", "ops/oncall"}, many...),
	} {
		f = newFakeTeam()
		if code, _, _ := teamRun(t, f, true, args...); code != ExitUsage || len(f.calls) != 0 || len(f.previews) != 0 {
			t.Errorf("%.60v: exit %d, calls %d", args, code, len(f.calls))
		}
	}
}

// TestTeamGroupsOutput: team groups prints each group, cleaned.
func TestTeamGroupsOutput(t *testing.T) {
	yes, no := true, false
	f := newFakeTeam()
	f.data["team-groups"] = []agent.GroupInfo{
		{ID: "01", Scope: "ops", Name: "on\x1bcall", Rekey: 1, Members: []string{"ann", "bob"}, Member: true, Approvers: 1, NeedK: 1, KeyReady: &yes},
		{ID: "02", Scope: "ops", Name: "late", Rekey: 0, Members: []string{"carl"}, Approvers: 1, NeedK: 2, KeyReady: &no},
		{ID: "03", Scope: "ops", Name: "odd", Members: []string{"dan"}, Approvers: 2, NeedK: 1, KeyError: "no\x1bpe"},
	}
	code, out, errOut := teamRun(t, f, true, "groups", "ops", "--keys")
	if code != ExitOK || strings.ContainsRune(out, 0x1b) {
		t.Fatalf("exit %d %q %s", code, out, errOut)
	}
	if c, _ := f.last("team-groups"); c.args["scope"] != "ops" || c.args["keys"] != "1" {
		t.Errorf("args %+v", c.args)
	}
	for _, w := range []string{"ops/on?call", "rekey 1", "2 members: ann, bob", "you are in it", "1 admin outside it", "key ready",
		"ops/late", "re-keying", "1 member: carl", "counted against the policy k; an older version's k may be higher", "no?pe"} {
		if !strings.Contains(out, w) {
			t.Errorf("groups lacks %q:\n%s", w, out)
		}
	}
	if n := strings.Count(out, "counted against"); n != 1 {
		t.Errorf("warning printed %d times, want 1 (second group only):\n%s", n, out)
	}
	f = newFakeTeam()
	f.data["team-groups"] = []agent.GroupInfo{{Scope: "ops", Name: "g", Members: []string{"a"}, Approvers: 1, NeedK: 1}}
	teamRun(t, f, true, "groups")
	if c, _ := f.last("team-groups"); c.args["keys"] != "" || c.args["scope"] != "" {
		t.Errorf("plain args %+v", c.args)
	}
	if _, out, _ = teamRun(t, f, true, "groups"); strings.Contains(out, "key ready") || strings.Contains(out, "re-keying") {
		t.Errorf("no --keys but key text: %s", out)
	}
	if code, _, _ := teamRun(t, f, true, "groups", "a", "b"); code != ExitUsage {
		t.Errorf("two scopes: %d", code)
	}
}

// TestTeamRequestGroup: --group sends Arg group and raises no preview.
func TestTeamRequestGroup(t *testing.T) {
	f := withItems(newFakeTeam())
	f.data["team-request"] = map[string]string{"request": "r1"}
	code, _, errOut := teamRun(t, f, true, "request", "ops/k", "--for", "2h", "--group", "oncall")
	if code != ExitOK {
		t.Fatalf("exit %d %s", code, errOut)
	}
	c, _ := f.last("team-request")
	if c.args["group"] != "oncall" || len(f.previews) != 0 {
		t.Fatalf("args %+v, previews %d", c.args, len(f.previews))
	}
	f = withItems(newFakeTeam())
	teamRun(t, f, true, "request", "ops/k", "--for", "2h")
	if c, _ := f.last("team-request"); c.args["group"] != "" {
		t.Errorf("group sent without --group: %+v", c.args)
	}
}

// TestTeamGrantsGroupColumn: a group grant or request shows its group.
func TestTeamGrantsGroupColumn(t *testing.T) {
	f := newFakeTeam()
	f.data["team-grants"] = []agent.GrantInfo{
		{ID: "g1", Scope: "ops", Name: "k", V: 1, NotAfter: time.Now().Add(time.Hour), Group: "ops/oncall"},
		{ID: "g2", Scope: "ops", Name: "s", V: 1, NotAfter: time.Now().Add(time.Hour)},
	}
	_, out, _ := teamRun(t, f, true, "grants")
	var l1, l2 string
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(l, "g1"):
			l1 = l
		case strings.HasPrefix(l, "g2"):
			l2 = l
		}
	}
	if !strings.Contains(l1, "group ops/oncall") || strings.Contains(l2, "group") {
		t.Errorf("grants:\n%s", out)
	}
	f.data["team-requests"] = []agent.RequestInfo{
		{ID: "r1", Item: "i", Name: "k", Requester: "carol", Want: "1h", Group: "ops/on\x1bcall"},
		{ID: "r2", Item: "i", Name: "k", Requester: "carol", Want: "1h"},
	}
	_, out, _ = teamRun(t, f, true, "requests")
	if !strings.Contains(out, "group ops/on?call") || strings.Count(out, "group ") != 1 {
		t.Errorf("requests:\n%s", out)
	}
}

// TestTeamUsageListsGroups: the usage lists the group sub-commands.
func TestTeamUsageListsGroups(t *testing.T) {
	u := teamUsageText()
	for _, w := range []string{"coffer team group create", "coffer team group delete", "coffer team group add",
		"coffer team group remove", "coffer team groups", "its grants stop at once", "--group NAME"} {
		if !strings.Contains(u, w) {
			t.Errorf("usage lacks %q", w)
		}
	}
}

// TestPrintRerequestWording: the new line, exactly.
func TestPrintRerequestWording(t *testing.T) {
	var out bytes.Buffer
	printRerequest(&Env{Stdout: &out}, []string{"grant g1"})
	want := "Grants that no longer hold (a stricter policy needs more approvals, or an approver joined the grantee group); " +
		"request access again (`coffer team request`):\n  grant g1\n"
	if out.String() != want {
		t.Errorf("got %q", out.String())
	}
}

// TestTeamStatusChain: status prints the chain receipts line; the advice
// to tell the team admins only when some record is missing.
func TestTeamStatusChain(t *testing.T) {
	f := newFakeTeam()
	f.data["team-status"] = agent.TeamStatus{Team: "acme", Fingerprint: "FP", ReceiptsPending: 3, ReceiptsMissing: 1}
	code, out, errOut := teamRun(t, f, true, "status")
	want := "chain: 3 records pending, 1 missing (the server did not keep a record of your actions: tell your team admins)\n"
	if code != ExitOK || !strings.Contains(out, want) {
		t.Fatalf("exit %d %q %s", code, out, errOut)
	}
	f.data["team-status"] = agent.TeamStatus{Team: "acme", Fingerprint: "FP", ReceiptsPending: 2}
	if _, out, _ = teamRun(t, f, true, "status"); !strings.Contains(out, "chain: 2 records pending, 0 missing\n") {
		t.Fatalf("nothing missing: %q", out)
	}
}

// TestTeamAlertsPrint: team alerts prints one block per alert (time in
// UTC, rule, scope, subject name and fingerprint, item, count and
// suppressed, dropped, note), with control characters made safe;
// --clear sends Arg clear. No alerts says so; an extra argument is a
// usage error.
func TestTeamAlertsPrint(t *testing.T) {
	chain := uint64(41)
	f := newFakeTeam()
	f.data["team-alerts"] = map[string]any{"alerts": []agent.AlertInfo{
		{Time: time.Date(2026, 12, 17, 9, 30, 0, 0, time.FixedZone("X", 3600)), Rule: "request-burst", Scope: "ops", Subject: "car\x1bol",
			Fingerprint: "FP-CAROL", SubjectID: strings.Repeat("ab", 32), Item: strings.Repeat("11", 16), ItemName: "db-root", Count: 12, Suppressed: 3,
			Dropped: 2, Note: "12 requests in 10 minutes", Chain: &chain},
		{Time: time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC), Rule: "stuck-tier", Scope: "ops", Note: "tier sensitive: 1 admin, needs 2"},
	}}
	code, out, errOut := teamRun(t, f, true, "alerts")
	if code != ExitOK || strings.ContainsRune(out, 0x1b) {
		t.Fatalf("exit %d %q %s", code, out, errOut)
	}
	for _, w := range []string{"2026-12-17T08:30:00Z  request-burst", "scope: ops", "subject: car?ol (fingerprint FP-CAROL)",
		"item: db-root (" + strings.Repeat("11", 16) + ")", "count 12, suppressed 3", "2 earlier alerts to you were dropped",
		"note: 12 requests in 10 minutes", "chain record 41", "2026-12-17T08:00:00Z  stuck-tier", "note: tier sensitive: 1 admin, needs 2",
		"not recorded"} {
		if !strings.Contains(out, w) {
			t.Errorf("alerts lack %q:\n%s", w, out)
		}
	}
	if c, _ := f.last("team-alerts"); c.args["clear"] != "" {
		t.Errorf("clear sent without --clear: %+v", c.args)
	}
	if code, _, _ := teamRun(t, f, true, "alerts", "--clear"); code != ExitOK {
		t.Fatalf("--clear: exit %d", code)
	}
	if c, _ := f.last("team-alerts"); c.args["clear"] != "1" {
		t.Errorf("--clear args %+v", c.args)
	}
	f = newFakeTeam()
	f.data["team-alerts"] = map[string]any{"alerts": []agent.AlertInfo{}}
	if _, out, _ := teamRun(t, f, true, "alerts"); !strings.Contains(out, "No alerts.") {
		t.Errorf("empty: %q", out)
	}
	if code, _, _ := teamRun(t, f, true, "alerts", "x"); code != ExitUsage {
		t.Errorf("extra argument: exit %d", code)
	}
}

// TestTeamAlertRules: `team alerts rules` prints every rule with its
// values, "(default)" where nothing was set, who signed them and any
// change waiting ("signed 1 of 2"); `team alerts rules set` sends only
// the flags given (a window as seconds), shows the prompt's details
// first, and says whether the change waits or applied.
func TestTeamAlertRules(t *testing.T) {
	f := newFakeTeam()
	f.data["team-alert-rules"] = agent.AlertRulesInfo{Seq: 3, Signers: []string{"alice", "bob"},
		Rules: []agent.RuleInfo{
			{Rule: "request-burst", N: 10, Window: 3600},
			{Rule: "off-hours", N: 20, Share: 2, Default: true},
			{Rule: "late-use", N: 5, Share: 80, Part: 10, Default: true},
			{Rule: "after-denial", N: 2, Window: 604800, Default: true},
			{Rule: "refused-connections", N: 50, Window: 600, Default: true},
		},
		Pending: []agent.PendingRulesInfo{{Seq: 4, Have: 1, Need: 2, Signers: []string{"al\x1bice"}, Changes: []string{"late-use share: 80 % → 70 %"}}}}
	code, out, errOut := teamRun(t, f, true, "alerts", "rules")
	if code != ExitOK || strings.ContainsRune(out, 0x1b) {
		t.Fatalf("exit %d %q %s", code, out, errOut)
	}
	for _, w := range []string{"seq 3", "signed by alice, bob", "request-burst", "n 10, window 1h0m0s (3600 s)",
		"off-hours", "n 20, share 2 % (default)", "late-use", "n 5, share 80 %, part 10 % (default)",
		"refused-connections", "n 50, window 10m0s (600 s) (default)",
		"waiting: seq 4, signed 1 of 2 (al?ice)", "late-use share: 80 % → 70 %"} {
		if !strings.Contains(out, w) {
			t.Errorf("rules lack %q:\n%s", w, out)
		}
	}
	f.data["team-alert-rules"] = agent.AlertRulesInfo{Seq: 2, Rules: []agent.RuleInfo{{Rule: "request-burst", N: 20, Window: 3600, Default: true}},
		Unverified: "signed by carol, not a team admin"}
	if _, out, _ := teamRun(t, f, true, "alerts", "rules"); !strings.Contains(out, "(seq 2) do not verify: signed by carol, not a team admin") {
		t.Errorf("unverified:\n%s", out)
	}
	f.data["team-alert-rules"] = agent.AlertRulesInfo{Rules: []agent.RuleInfo{{Rule: "request-burst", N: 20, Window: 3600, Default: true}}}
	if _, out, _ := teamRun(t, f, true, "alerts", "rules"); !strings.Contains(out, "defaults: no change applied") {
		t.Errorf("defaults:\n%s", out)
	}

	f = newFakeTeam()
	f.data["team-alert-rules-set"] = map[string]any{"applied": false, "have": 1, "need": 2, "seq": 1}
	code, out, errOut = teamRun(t, f, true, "alerts", "rules", "set", "request-burst", "--n", "10", "--window", "2h")
	if code != ExitOK || !strings.Contains(out, "Signed: 1 of 2 signatures (a second team admin runs the same command)") {
		t.Fatalf("exit %d %q %s", code, out, errOut)
	}
	c, _ := f.last("team-alert-rules-set")
	if c.args["rule"] != "request-burst" || c.args["n"] != "10" || c.args["window"] != "7200" || len(c.args) != 3 {
		t.Fatalf("args %+v", c.args)
	}
	if len(f.previews) != 1 || f.shown[len(f.shown)-1] == "" || !strings.Contains(f.errAt["team-alert-rules-set"], "Confirm in the prompt") {
		t.Fatalf("no preview before the prompt: %+v", f.previews)
	}
	f.data["team-alert-rules-set"] = map[string]any{"applied": true, "have": 2, "need": 2, "seq": 1}
	if _, out, _ := teamRun(t, f, true, "alerts", "rules", "set", "late-use", "--share", "70", "--part", "20"); !strings.Contains(out, "Applied") {
		t.Fatalf("applied: %q", out)
	}
	if c, _ := f.last("team-alert-rules-set"); c.args["share"] != "70" || c.args["part"] != "20" || c.args["n"] != "" {
		t.Fatalf("args %+v", c.args)
	}
	for _, bad := range [][]string{{"alerts", "rules", "set"}, {"alerts", "rules", "set", "request-burst", "--window", "1.5s"},
		{"alerts", "rules", "set", "request-burst", "--window", "-1h"}, {"alerts", "rules", "x"}} {
		if code, _, _ := teamRun(t, f, true, bad...); code != ExitUsage {
			t.Errorf("%v: exit %d", bad, code)
		}
	}
}

// TestTeamDenyNotTold (F15, P6-11): when the agent could not tell the
// server (Data server "not told"), the CLI says the denial is local;
// when it did, it says only that the request was denied.
func TestTeamDenyNotTold(t *testing.T) {
	f := newFakeTeam()
	f.data["team-deny"] = agent.DenyInfo{Server: "not told"}
	if code, out, errs := teamRun(t, f, false, "deny", "r1"); code != 0 || out != "Request denied (the server was not told: offline)\n" {
		t.Fatalf("not told: %d %q %q", code, out, errs)
	}
	f.data["team-deny"] = agent.DenyInfo{Server: "told"}
	if code, out, errs := teamRun(t, f, false, "deny", "r1"); code != 0 || out != "Request denied.\n" {
		t.Fatalf("told: %d %q %q", code, out, errs)
	}
}

// baitItem is a decoy in a team-list answer (an admin's list).
var baitItem = agent.TeamItemInfo{ID: strings.Repeat("ba", 16), Name: "bait", Scope: "ops", V: 1, Tier: "standard", Author: "alice", Decoy: true}

// TestTeamListHidesDecoys (P6-13): team list on an admin leaves the decoy
// out, and team edit ops/bait still resolves it.
func TestTeamListHidesDecoys(t *testing.T) {
	f := newFakeTeam()
	f.data["team-list"] = append(slices.Clone(teamItems), baitItem)
	code, out, errs := teamRun(t, f, false, "list")
	if code != 0 || strings.Contains(out, "bait") || !strings.Contains(out, "ops/k") {
		t.Fatalf("list: %d %q %s", code, out, errs)
	}
	f.meta["x"] = agent.ItemMeta{ID: "p1", Name: "x", Type: "login", Fields: []agent.FieldMeta{{Name: "url", Kind: "text", Level: "plain", Value: "u"}}}
	if code, _, errs := teamRun(t, f, false, "edit", "ops/bait", "--from", "x"); code != 0 {
		t.Fatalf("edit: %d %s", code, errs)
	}
	if c, ok := f.last("team-put"); !ok || c.args["item"] != baitItem.ID {
		t.Fatalf("team-put %+v", c)
	}
}

// TestTeamDecoyMarkWarns (F23): marking an item with an existing version
// prints the warning before the prompt (before the preview is asked for
// and the op is sent); unmarking does not warn. Each sends the item's id.
func TestTeamDecoyMarkWarns(t *testing.T) {
	f := withItems(newFakeTeam())
	f.data["team-decoy-set"] = map[string]any{"applied": false, "have": 1, "need": 2}
	code, out, errs := teamRun(t, f, false, "decoy", "mark", "ops/k")
	if code != 0 || !strings.Contains(out, "Signed: 1 of 2 signatures (a second admin of ops runs the same command)") {
		t.Fatalf("mark: %d %q %s", code, out, errs)
	}
	before := f.errAt["team-decoy-set"]
	w := strings.Index(before, decoyWarning)
	if w < 0 || w > strings.Index(before, "Confirm in the prompt that follows") {
		t.Fatalf("stderr before the op: %q", before)
	}
	if c, ok := f.last("team-decoy-set"); !ok || c.args["item"] != teamItems[0].ID || c.args["decoy"] != "true" ||
		len(f.previews) != 1 || f.previews[0].args["op"] != "team-decoy-set" {
		t.Fatalf("calls %+v previews %+v", f.calls, f.previews)
	}
	f = newFakeTeam()
	f.data["team-list"] = []agent.TeamItemInfo{baitItem}
	f.data["team-decoy-set"] = map[string]any{"applied": true, "have": 2, "need": 2}
	code, out, errs = teamRun(t, f, false, "decoy", "unmark", "ops/bait")
	if code != 0 || out != "Applied\n" || strings.Contains(errs, decoyWarning) {
		t.Fatalf("unmark: %d %q %s", code, out, errs)
	}
	if c, _ := f.last("team-decoy-set"); c.args["decoy"] != "false" || c.args["item"] != baitItem.ID {
		t.Fatalf("unmark args %+v", c.args)
	}
	if code, _, _ := teamRun(t, f, false, "decoy", "mark"); code == 0 {
		t.Fatal("mark with no item accepted")
	}
}

// TestTeamDecoys: team decoys [SCOPE] sends the scope and prints each
// setting: applied, waiting with its signatures, and unverified.
func TestTeamDecoys(t *testing.T) {
	f := newFakeTeam()
	f.data["team-decoys"] = []agent.DecoyInfo{
		{Scope: "ops", Item: baitItem.ID, Name: "bait", Seq: 1, Decoy: true, Have: 2, Need: 2, Signers: []string{"alice", "bob"}},
		{Scope: "ops", Item: strings.Repeat("cc", 16), Seq: 2, Pending: true, Have: 1, Need: 2, Signers: []string{"alice"}},
		{Scope: "ops", Item: strings.Repeat("dd", 16), Name: "x", Seq: 1, Decoy: true, Have: 2, Need: 2, Unverified: "signed by \x1bmallory"},
	}
	code, out, errs := teamRun(t, f, false, "decoys", "ops")
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	for _, want := range []string{"ops/bait", "decoy", "alice, bob", "ops/(name not known here)", "waiting: unmark (1 of 2)", "does not verify: signed by ?mallory"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output %q lacks %q", out, want)
		}
	}
	if c, _ := f.last("team-decoys"); c.args["scope"] != "ops" {
		t.Fatalf("args %+v", c.args)
	}
	if code, _, _ := teamRun(t, f, false, "decoys"); code != 0 {
		t.Fatal("decoys with no scope")
	}
	if c, _ := f.last("team-decoys"); len(c.args) != 0 {
		t.Fatalf("args %+v", c.args)
	}
}

// TestTeamRotateList: team rotate-list prints each flag (the item's name
// where known, else its id; the member's name and fingerprint, else its
// key id), marks re-versioned ones, and sends scope, all and released;
// --all with --released is a usage error, sent nowhere.
func TestTeamRotateList(t *testing.T) {
	f := newFakeTeam()
	id := strings.Repeat("ab", 16)
	f.data["team-rotate-list"] = []agent.RotateFlagInfo{
		{Item: id, Name: "db password", V: 1, Scope: "ops", Reason: "released to a removed member", MemberID: strings.Repeat("01", 32),
			Member: "carol", Fingerprint: "AAAA-BBBB-CCCC-DDDD", Time: 1_800_000_000, Current: 1},
		{Item: strings.Repeat("cd", 16), V: 3, Scope: "ops", Reason: "granted to a group the member left", MemberID: strings.Repeat("02", 32),
			Time: 1_800_000_060, Current: 4, Resolved: true},
	}
	code, out, errs := teamRun(t, f, false, "rotate-list", "ops", "--all")
	if code != ExitOK {
		t.Fatalf("%d %s", code, errs)
	}
	for _, want := range []string{"db password", "released to a removed member", "carol", "AAAA-BBBB-CCCC-DDDD", "2027-01-15T08:00:00Z",
		strings.Repeat("cd", 16), "key " + strings.Repeat("02", 32), "(not a member this vault knows)", "re-versioned (v4)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output %q lacks %q", out, want)
		}
	}
	if strings.Count(out, "re-versioned") != 1 {
		t.Fatalf("output %q: only the resolved flag is re-versioned", out)
	}
	if c, _ := f.last("team-rotate-list"); c.args["scope"] != "ops" || c.args["all"] != "true" || c.args["released"] != "" {
		t.Fatalf("args %+v", c.args)
	}
	if code, _, _ := teamRun(t, f, false, "rotate-list", "--released"); code != ExitOK {
		t.Fatal("rotate-list --released")
	}
	if c, _ := f.last("team-rotate-list"); c.args["released"] != "true" || c.args["scope"] != "" || c.args["all"] != "" {
		t.Fatalf("args %+v", c.args)
	}
	n := len(f.calls)
	if code, _, _ := teamRun(t, f, false, "rotate-list", "--all", "--released"); code != ExitUsage || len(f.calls) != n {
		t.Fatalf("--all --released: %d, calls %+v", code, f.calls[n:])
	}
	f.data["team-rotate-list"] = []agent.RotateFlagInfo{}
	if code, out, _ := teamRun(t, f, false, "rotate-list"); code != ExitOK || !strings.Contains(out, "Nothing to re-version") {
		t.Fatalf("empty list: %d %q", code, out)
	}
}

// TestTeamEmergencyStopRefused (P6-1): team emergency-stop is refused at
// once with the plan-4 text, which points at rotate-list --released; the
// agent is not asked (no preview, no op, so no prompt), and the exit code
// is a refused team change's.
func TestTeamEmergencyStopRefused(t *testing.T) {
	f := newFakeTeam()
	code, out, errs := teamRun(t, f, false, "emergency-stop")
	want := "refused: the emergency stop needs two team admins' security keys, which this version does not support (plan 4). " +
		"The versions released in the last 90 days: coffer team rotate-list --released"
	if !strings.Contains(errs, want) || out != "" {
		t.Fatalf("stderr %q stdout %q", errs, out)
	}
	if len(f.calls) != 0 || len(f.previews) != 0 {
		t.Fatalf("the agent was asked: calls %+v previews %+v", f.calls, f.previews)
	}
	g := newFakeTeam()
	g.errs["team-preview"] = fmt.Errorf("%w: refused: teamlog: rule violated", agent.ErrTeam)
	refused, _, _ := teamRun(t, g, false, "scope", "create", "x")
	if code != refused || code == ExitOK {
		t.Fatalf("exit %d, a refused team change exits %d", code, refused)
	}
}
