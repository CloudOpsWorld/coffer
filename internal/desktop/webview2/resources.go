package webview2

import (
	"io/fs"
	"path"
	"strings"

	"coffer/internal/desktop/ui"
)

// response is what the resource handler answers one request with.
type response struct {
	Status  int
	Reason  string
	Headers string // CRLF-separated "Name: value" lines
	Body    []byte
}

var contentTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".woff2": "font/woff2",
}

// commonHeaders go on every answer, refusals included.
const commonHeaders = "Content-Security-Policy: " + ui.CSP + "\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store"

// respond answers a request for uri from content: a file under ui.Origin is
// served with the CSP; anything else (another origin, scheme or port, a
// path that is not a plain file of content) is refused with 403 and no body
// (desktop spec §8.2–§8.3; spike ruling W2b).
func respond(content fs.FS, uri string) response {
	name, ok := pagePath(uri)
	if ok {
		if ct, known := contentTypes[path.Ext(name)]; known {
			if b, err := fs.ReadFile(content, name); err == nil {
				return response{Status: 200, Reason: "OK", Headers: "Content-Type: " + ct + "\r\n" + commonHeaders, Body: b}
			}
		}
	}
	return response{Status: 403, Reason: "Forbidden", Headers: "Content-Type: text/plain\r\n" + commonHeaders}
}

// pagePath returns the file name uri names under ui.Origin, without query
// or fragment, if it is a valid fs path with no escapes.
func pagePath(uri string) (string, bool) {
	rest, ok := strings.CutPrefix(uri, ui.Origin)
	if !ok {
		return "", false
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if rest == "" || strings.ContainsAny(rest, `%\`) || !fs.ValidPath(rest) {
		return "", false
	}
	return rest, true
}

// allowedNavigation reports whether the top-level page may navigate to uri:
// only to a page of our own origin.
func allowedNavigation(uri string) bool {
	_, ok := pagePath(uri)
	return ok
}
