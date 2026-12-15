package ui

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

// forbiddenJS are the page APIs Global Constraints forbid (desktop spec
// §8.2): HTML parsing from strings and code from strings.
var forbiddenJS = []*regexp.Regexp{
	regexp.MustCompile(`\binnerHTML\b`),
	regexp.MustCompile(`\bouterHTML\b`),
	regexp.MustCompile(`\binsertAdjacentHTML\b`),
	regexp.MustCompile(`\bdocument\s*\.\s*write(ln)?\b`),
	regexp.MustCompile(`\beval\s*\(`),
	regexp.MustCompile(`\bnew\s+Function\b`),
	regexp.MustCompile(`\bFunction\s*\(`),
	regexp.MustCompile("\\bset(Timeout|Interval)\\s*\\(\\s*[\"'`]"),
	regexp.MustCompile(`\bsetAttribute\s*\(\s*["'](style|on\w+|srcdoc)["']`),
	regexp.MustCompile(`\bcreateContextualFragment\b`),
	regexp.MustCompile(`\bDOMParser\b`),
	regexp.MustCompile(`\bimport\s*\(`),
}

var (
	scriptTag = regexp.MustCompile(`(?is)<script\b([^>]*)>`)
	srcAttr   = regexp.MustCompile(`(?is)\bsrc\s*=\s*["']([^"']*)["']`)
	styleAttr = regexp.MustCompile(`(?is)<[^>]*\sstyle\s*=`)
	styleTag  = regexp.MustCompile(`(?is)<style\b`)
	eventAttr = regexp.MustCompile(`(?is)<[^>]*\son[a-z]+\s*=`)
	urlRef    = regexp.MustCompile(`(?i)https?://[^\s"'<>)` + "`" + `]*`)
	cssURL    = regexp.MustCompile(`(?i)(@import\s+(url\(\s*)?|url\(\s*)["']?([^"')\s]*)`)
)

// lint returns every content violation in fsys. Files under test/ (the
// in-engine test pages, never shipped) may hold external URLs as test data
// and load scripts from their own directory.
func lint(fsys fs.FS) []string {
	var v []string
	bad := func(name, f string, a ...any) { v = append(v, name+": "+fmt.Sprintf(f, a...)) }
	fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			bad(name, "%v", err)
			return nil
		}
		ext := path.Ext(name)
		if d.IsDir() || (ext != ".js" && ext != ".html" && ext != ".css") {
			return nil
		}
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			bad(name, "%v", err)
			return nil
		}
		src := string(b)
		testPage := strings.HasPrefix(name, "test/")
		if ext == ".js" || ext == ".html" {
			for _, re := range forbiddenJS {
				if re.MatchString(src) {
					bad(name, "forbidden API %s", re.FindString(src))
				}
			}
		}
		if ext == ".html" {
			for _, m := range scriptTag.FindAllStringSubmatch(src, -1) {
				s := srcAttr.FindStringSubmatch(m[1])
				if s == nil {
					bad(name, "inline <script>")
				} else if strings.Contains(s[1], "..") || strings.Contains(s[1], ":") || strings.HasPrefix(s[1], "/") ||
					!testPage && !strings.HasPrefix(s[1], "js/") {
					bad(name, "script src %q not under js/", s[1])
				}
			}
			if styleAttr.MatchString(src) {
				bad(name, "style= attribute")
			}
			if styleTag.MatchString(src) {
				bad(name, "<style> element")
			}
			if eventAttr.MatchString(src) {
				bad(name, "inline event handler attribute")
			}
		}
		for _, u := range urlRef.FindAllString(src, -1) {
			if !testPage && !strings.HasPrefix(u, Origin) {
				bad(name, "external URL %s", u)
			}
		}
		if ext == ".css" {
			for _, m := range cssURL.FindAllStringSubmatch(src, -1) {
				ref := m[3]
				if strings.HasPrefix(ref, "data:") && !strings.HasPrefix(m[0], "@") {
					continue
				}
				if ref == "" || strings.Contains(ref, ":") || strings.HasPrefix(ref, "/") || strings.Contains(ref, "..") {
					bad(name, "url %q outside the bundle", ref)
				}
			}
		}
		return nil
	})
	return v
}

// TestUILint checks the embedded page and any test pages next to it
// (everything under this directory on disk).
func TestUILint(t *testing.T) {
	n := 0
	fs.WalkDir(FS, ".", func(string, fs.DirEntry, error) error { n++; return nil })
	if n < 4 {
		t.Fatalf("FS holds only %d entries", n)
	}
	for _, fsys := range []fs.FS{FS, os.DirFS(".")} {
		for _, x := range lint(fsys) {
			t.Error(x)
		}
	}
}

func TestUILintCatches(t *testing.T) {
	bad := fstest.MapFS{
		"a.js":         {Data: []byte("el.innerHTML = x")},
		"b.js":         {Data: []byte("setTimeout('go()', 5)")},
		"c.js":         {Data: []byte("eval (s)")},
		"d.js":         {Data: []byte("fetch('https://example.com/x')")},
		"e.js":         {Data: []byte("el.setAttribute('onclick', s)")},
		"f.js":         {Data: []byte("document.write(s)")},
		"g.js":         {Data: []byte("new Function('a', s)")},
		"a.html":       {Data: []byte(`<script>go()</script>`)},
		"b.html":       {Data: []byte(`<script src="https://cdn.example/x.js"></script>`)},
		"c.html":       {Data: []byte(`<div style="color:red">`)},
		"d.html":       {Data: []byte(`<style>p{}</style>`)},
		"e.html":       {Data: []byte(`<button onclick="go()">`)},
		"f.html":       {Data: []byte(`<script src="js/../../x.js"></script>`)},
		"a.css":        {Data: []byte(`@import "https://fonts.example/f.css";`)},
		"b.css":        {Data: []byte(`p { background: url(//evil.example/x.png) }`)},
		"c.css":        {Data: []byte(`p { background: url("/abs.png") }`)},
		"d.css":        {Data: []byte(`@import url(../x.css);`)},
		"ok.js":        {Data: []byte("el.textContent = 'x'; setTimeout(() => go(), 5); const u = '" + Origin + "index.html';")},
		"ok.html":      {Data: []byte(`<script type="module" src="js/app.js"></script>`)},
		"ok.css":       {Data: []byte(`p { background: url("img/a.svg"), url(data:image/png;base64,AA==) }`)},
		"notcode.md":   {Data: []byte("innerHTML https://example.com")},
		"test/t.html":  {Data: []byte(`<script src="https://cdn.example/x.js"></script>`)},
		"test/ok.html": {Data: []byte(`<script src="errors.js"></script><script type="module" src="run.js"></script>`)},
		"test/ok.js":   {Data: []byte("link('x', 'https://example.com/help')")},
		"test/i.js":    {Data: []byte("el.innerHTML = x")},
	}
	got := lint(bad)
	for name := range bad {
		hit := false
		for _, x := range got {
			hit = hit || strings.HasPrefix(x, name+":")
		}
		base := path.Base(name)
		if want := !strings.HasPrefix(base, "ok.") && name != "notcode.md"; hit != want {
			t.Errorf("%s: flagged=%v want %v (%q)", name, hit, want, got)
		}
	}
}
