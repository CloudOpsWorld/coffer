package cli

import (
	"strings"
	"testing"

	"coffer/internal/agent"
	"coffer/internal/sshagent"
	"coffer/internal/vault"
)

func cheapLocks(s *agent.Server) { s.LockKDF = vault.LockKDF{Memory: 8192, Time: 1, Threads: 1} }

// put stores an item through the agent (the CLI has no way to lock yet).
func (h *harness) put(p agent.PutArgs, values map[string][]byte, newLock string) agent.ItemMeta {
	h.t.Helper()
	c, err := agent.Dial(h.sock)
	if err != nil {
		h.t.Fatal(err)
	}
	defer c.Close()
	var nl []byte
	if newLock != "" {
		nl = []byte(newLock)
	}
	m, err := c.Put(p, values, nil, nl)
	if err != nil {
		h.t.Fatalf("put %s: %v", p.Name, err)
	}
	return m
}

func spec(name, kind, level string) agent.FieldSpec {
	return agent.FieldSpec{Name: name, Kind: kind, Level: level}
}

// A migrated v1 token is an api-token whose url and username are custom
// plain fields (not template ones): git still matches it through them.
func TestGitCredMigratedToken(t *testing.T) {
	h := newHarnessOpt(t, cheapLocks)
	h.initUnlocked()
	h.put(agent.PutArgs{Name: "legacy", Type: "api-token", Fields: []agent.FieldSpec{
		spec("token", "password", "secret"), spec("url", "text", "plain"), spec("username", "text", "plain")}},
		map[string][]byte{"token": []byte("tok-legacy"), "url": []byte("https://git.legacy.example"), "username": []byte("dave")}, "")
	h.stdin = "protocol=https\nhost=git.legacy.example\n\n"
	h.mustRun("git-credential", "get")
	if got, want := h.out.String(), "username=dave\npassword=tok-legacy\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// A locked password is never given to git: nothing on stdout, the reason on
// stderr, exit 0 (git falls back to its next helper), no prompt.
func TestGitCredLockedAnswersNothing(t *testing.T) {
	h := newHarnessOpt(t, cheapLocks)
	h.initUnlocked()
	h.put(agent.PutArgs{Name: "vaulted", Type: "login", Fields: []agent.FieldSpec{
		spec("username", "text", "plain"), spec("url", "url", "plain"), spec("password", "password", "locked")}},
		map[string][]byte{"username": []byte("erin"), "url": []byte("https://git.vault.example"), "password": []byte("pw-locked-9")},
		"orchid-tandem-42!")
	h.stdin = "protocol=https\nhost=git.vault.example\n\n"
	h.presence.deny.Store(true) // any prompt would be denied: the refusal must not need one
	if code := h.run("git-credential", "get"); code != 0 {
		t.Fatalf("exit %d, want 0; stderr %q", code, h.errb.String())
	}
	if h.out.String() != "" {
		t.Fatalf("answered %q", h.out.String())
	}
	if !strings.Contains(h.errb.String(), "the password is locked with an item lock; git cannot be given it") {
		t.Fatalf("stderr %q lacks the reason", h.errb.String())
	}
	if strings.Contains(h.out.String()+h.errb.String(), "pw-locked-9") {
		t.Fatal("secret leaked")
	}
}

func TestStatusAndShowSayUnavailable(t *testing.T) {
	h := newHarnessOpt(t, cheapLocks)
	h.initUnlocked()
	h.put(agent.PutArgs{Name: "vaulted", Type: "login", Fields: []agent.FieldSpec{
		spec("url", "url", "plain"), spec("password", "password", "locked")}},
		map[string][]byte{"url": []byte("https://git.vault.example"), "password": []byte("pw-locked-9")}, "orchid-tandem-42!")
	priv, line, err := sshagent.Generate(sshagent.KindEd25519)
	if err != nil {
		t.Fatal(err)
	}
	h.put(agent.PutArgs{Name: "deploy", Type: "ssh-key", Fields: []agent.FieldSpec{
		spec("private-key", "ssh-private-key", "locked"), spec("public-key", "ssh-public-key", "plain")}},
		map[string][]byte{"private-key": priv, "public-key": []byte(line)}, "orchid-tandem-42!")
	h.mustRun("status")
	out := h.out.String()
	if !strings.Contains(out, "ssh unavailable:") || !strings.Contains(out, "deploy: private key is locked") ||
		!strings.Contains(out, "git unavailable:") || !strings.Contains(out, "vaulted: password is locked") {
		t.Fatalf("status:\n%s", out)
	}
	h.mustRun("show", "deploy")
	if !strings.Contains(h.out.String(), "ssh: private key is locked") {
		t.Fatalf("show deploy:\n%s", h.out.String())
	}
	h.mustRun("show", "vaulted")
	if !strings.Contains(h.out.String(), "git: password is locked") {
		t.Fatalf("show vaulted:\n%s", h.out.String())
	}
}

func TestGitCredentialMatching(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("bare", "tok-bare", "--field", "url=github.com", "--field", "username=alice")
	h.addToken("plain", "tok-plain", "--field", "url=http://intranet.local", "--field", "username=bob")
	h.addToken("ported", "tok-ported", "--field", "url=https://git.example.org:8443/x", "--field", "username=carol")
	cases := []struct {
		name, req, want string
	}{
		{"bare url = https", "protocol=https\nhost=github.com\n", "username=alice\npassword=tok-bare\n"},
		{"bare url never over http", "protocol=http\nhost=github.com\n", ""},
		{"suffix attack", "protocol=https\nhost=github.com.evil.com\n", ""},
		{"prefix attack", "protocol=https\nhost=evil-github.com\n", ""},
		{"subdomain", "protocol=https\nhost=api.github.com\n", ""},
		{"port added", "protocol=https\nhost=github.com:443\n", ""},
		{"explicit http item", "protocol=http\nhost=intranet.local\n", "username=bob\npassword=tok-plain\n"},
		{"http item not over https", "protocol=https\nhost=intranet.local\n", ""},
		{"port match", "protocol=https\nhost=git.example.org:8443\n", "username=carol\npassword=tok-ported\n"},
		{"port mismatch", "protocol=https\nhost=git.example.org:9443\n", ""},
		{"port missing", "protocol=https\nhost=git.example.org\n", ""},
		{"no protocol", "host=github.com\n", ""},
		{"case-insensitive host", "protocol=HTTPS\nhost=GitHub.com\n", "username=alice\npassword=tok-bare\n"},
	}
	for _, c := range cases {
		h.stdin = c.req + "\n"
		h.mustRun("git-credential", "get")
		if got := h.out.String(); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// C-20: an item URL with a path answers only requests under that path
// (segment boundary), the longest matching path wins, and without a path
// from git several differently-pathed items are ambiguous: nothing is
// printed, with a hint about credential.useHttpPath.
func TestGitCredentialPaths(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("host", "tok-host", "--field", "url=https://git.corp.example")
	h.addToken("team", "tok-team", "--field", "url=https://git.corp.example/team")
	h.addToken("repo", "tok-repo", "--field", "url=https://git.corp.example/team/repo.git")
	h.addToken("solo", "tok-solo", "--field", "url=https://solo.example/org/")
	cases := []struct {
		name, req, want, hint string
	}{
		{"exact repo", "path=team/repo.git\n", "password=tok-repo\n", ""},
		{"repo without .git", "path=team/repo\n", "password=tok-repo\n", ""},
		{"team prefix", "path=team/other.git\n", "password=tok-team\n", ""},
		{"segment boundary", "path=teamevil/x.git\n", "password=tok-host\n", ""},
		{"no path, ambiguous", "", "", "useHttpPath"},
		{"other host path", "path=else/x.git\n", "password=tok-host\n", ""},
	}
	for _, c := range cases {
		h.stdin = "protocol=https\nhost=git.corp.example\n" + c.req + "\n"
		h.mustRun("git-credential", "get")
		if got := h.out.String(); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
		if c.hint != "" && !strings.Contains(h.errb.String(), c.hint) {
			t.Errorf("%s: stderr %q lacks %q", c.name, h.errb.String(), c.hint)
		}
	}
	for req, want := range map[string]string{
		"path=org/r.git\n":   "password=tok-solo\n",
		"path=orgx/r.git\n":  "",
		"path=other/r.git\n": "",
		"":                   "password=tok-solo\n", // one candidate: no ambiguity
	} {
		h.stdin = "protocol=https\nhost=solo.example\n" + req + "\n"
		h.mustRun("git-credential", "get")
		if got := h.out.String(); got != want {
			t.Errorf("solo %q: got %q, want %q", req, got, want)
		}
	}
}
