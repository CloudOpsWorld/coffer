package cli

import "testing"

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
