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
// token / password items whose plain url field host (and username field,
// if git sends a username) match; no match prints nothing, so git falls back
// to its next helper or prompt. An item url with a path answers only
// requests under that path, and the item with the longest matching path
// wins (audit C-20); see pickCredential. store and erase are no-ops: items
// are managed with coffer itself.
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
	items, err := c.List(agent.ListFilter{})
	if err != nil {
		return err
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	m, ok, ambiguous := pickCredential(items, req)
	if ambiguous {
		fmt.Fprintln(e.Stderr, "coffer git-credential: several items for "+clean(req["host"])+" differ by path and git "+
			"sent none; answering nothing. Run `git config --global credential.useHttpPath true` (or for that host: "+
			"credential.https://"+clean(req["host"])+".useHttpPath) so git sends the repository path.")
		return nil
	}
	if ok {
		user := m.Plain("username")
		if user == "" {
			user = req["username"]
		}
		if strings.ContainsAny(user, "\n\x00") {
			return fmt.Errorf("item %q cannot be used by git: its username contains a newline or NUL", clean(m.Name))
		}
		secret, err := c.RevealForGit(m.ID)
		if errors.Is(err, agent.ErrItemLocked) {
			// Answer nothing (exit 0): git falls back to its next helper.
			fmt.Fprintf(e.Stderr, "coffer git-credential: item %q: %s\n", clean(m.Name), clean(err.Error()))
			return nil
		}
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

// pickCredential chooses the item for req among the host matches
// (credentialMatch). With a path from git (credential.useHttpPath), an item
// whose url has a path must be that path or a parent of it at a "/"
// boundary (a trailing ".git" ignored), and the longest such path wins,
// then the first by name. Without a path from git, items whose url paths
// differ cannot be told apart: ambiguous, and nothing is answered.
func pickCredential(items []agent.ItemMeta, req map[string]string) (m agent.ItemMeta, ok, ambiguous bool) {
	reqPath, hasReqPath := req["path"]
	reqPath = normPath(reqPath)
	best := -1
	paths := map[string]bool{}
	for _, it := range items {
		if !credentialMatch(it, req) {
			continue
		}
		p := normPath(urlPath(it.Plain("url")))
		if !hasReqPath {
			paths[p] = true
			if !ok {
				m, ok = it, true
			}
			continue
		}
		if p != "" && reqPath != p && !strings.HasPrefix(reqPath, p+"/") {
			continue
		}
		if len(p) > best {
			m, ok, best = it, true, len(p)
		}
	}
	if !hasReqPath && len(paths) > 1 {
		return agent.ItemMeta{}, false, true
	}
	return m, ok, false
}

// normPath trims slashes and a trailing ".git" from a repository path.
func normPath(p string) string {
	return strings.TrimSuffix(strings.Trim(p, "/"), ".git")
}

// urlPath returns the path of a URL, or of a bare "host[:port][/path]".
func urlPath(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		return u.Path
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		return s[i:]
	}
	return ""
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

// credentialMatch reports whether item m answers request req: an api-token
// or login item (v1 token and password items migrate to those) whose url host[:port] equals req's host exactly
// (case-insensitive; no suffix/prefix matching, ports must agree), whose url
// scheme equals req's protocol (a scheme-less url means https, so a secret
// is never sent over plain http unless the item says http), and whose
// username equals req's username (if git sent one).
func credentialMatch(m agent.ItemMeta, req map[string]string) bool {
	if m.Type != string(vault.TypeAPIToken) && m.Type != string(vault.TypeLogin) {
		return false
	}
	scheme, host := urlHost(m.Plain("url"))
	if host == "" || !strings.EqualFold(host, req["host"]) {
		return false
	}
	if scheme == "" {
		scheme = "https"
	}
	if !strings.EqualFold(scheme, req["protocol"]) {
		return false
	}
	if u := req["username"]; u != "" && u != m.Plain("username") {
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
