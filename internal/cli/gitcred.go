package cli

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"coffer/internal/agent"
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// cmdGitCredential implements a git credential helper
// (git config credential.helper "coffer git-credential"). get answers from
// token / password items whose Fields["url"] host (and Fields["username"],
// if git sends a username) match; no match prints nothing, so git falls back
// to its next helper or prompt. store and erase are no-ops: items are
// managed with coffer itself.
func cmdGitCredential(e *Env, args []string) error {
	fs := flags(e, "git-credential")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer git-credential get|store|erase")
	}
	switch pos[0] {
	case "store", "erase":
		_, err := io.Copy(io.Discard, io.LimitReader(e.Stdin, 1<<20)) // consume (and drop) git's request
		return err
	case "get":
	default:
		return usagef("unknown operation %q (get, store or erase)", pos[0])
	}
	req, err := readCredentialRequest(e.Stdin)
	if err != nil {
		return err
	}
	if req["host"] == "" {
		return nil // nothing to match on
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	items, err := c.List()
	if err != nil {
		return err
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	for _, m := range items {
		if !credentialMatch(m, req) {
			continue
		}
		user := m.Fields["username"]
		if user == "" {
			user = req["username"]
		}
		if strings.ContainsAny(user, "\n\x00") {
			return fmt.Errorf("item %q cannot be used by git: its username contains a newline or NUL", clean(m.Name))
		}
		secret, err := c.Get(m.ID)
		if err != nil {
			return err
		}
		defer secmem.Wipe(secret)
		if bytes.ContainsAny(secret, "\n\x00") {
			return fmt.Errorf("item %q: its secret was revealed (and audited) but NOT passed to git: "+
				"it contains a newline or NUL, which the git credential protocol cannot carry", clean(m.Name))
		}
		out := make([]byte, 0, len(user)+len(secret)+32)
		defer func() { secmem.Wipe(out) }()
		if user != "" {
			out = append(append(append(out, "username="...), user...), '\n')
		}
		out = append(append(append(out, "password="...), secret...), '\n')
		_, err = e.Stdout.Write(out)
		return err
	}
	return nil
}

// readCredentialRequest reads git's key=value lines up to a blank line or EOF.
func readCredentialRequest(r io.Reader) (map[string]string, error) {
	req := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(r, 1<<20))
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("malformed credential request line")
		}
		req[k] = v
	}
	return req, sc.Err()
}

// credentialMatch reports whether item m answers request req: a token or
// password item whose url host[:port] equals req's host exactly
// (case-insensitive; no suffix/prefix matching, ports must agree), whose url
// scheme equals req's protocol (a scheme-less url means https, so a secret
// is never sent over plain http unless the item says http), and whose
// username equals req's username (if git sent one).
func credentialMatch(m agent.ItemMeta, req map[string]string) bool {
	if m.Type != string(vault.TypeToken) && m.Type != string(vault.TypePassword) {
		return false
	}
	scheme, host := urlHost(m.Fields["url"])
	if host == "" || !strings.EqualFold(host, req["host"]) {
		return false
	}
	if scheme == "" {
		scheme = "https"
	}
	if !strings.EqualFold(scheme, req["protocol"]) {
		return false
	}
	if u := req["username"]; u != "" && u != m.Fields["username"] {
		return false
	}
	return true
}

// urlHost returns the scheme and host[:port] of a URL, or of a bare
// "host[:port][/path]".
func urlHost(s string) (scheme, host string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", ""
		}
		return u.Scheme, u.Host
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	return "", s
}
