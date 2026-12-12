package cli

import (
	"strings"
	"testing"
)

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
