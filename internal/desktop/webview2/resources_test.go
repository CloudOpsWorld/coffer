package webview2

import (
	"strings"
	"testing"
	"testing/fstest"

	"coffer/internal/desktop/ui"
)

var testFS = fstest.MapFS{
	"index.html":   {Data: []byte("<!doctype html>")},
	"js/app.js":    {Data: []byte("// js")},
	"app.css":      {Data: []byte("body{}")},
	"img/logo.svg": {Data: []byte("<svg/>")},
}

func TestRespondServesWithCSP(t *testing.T) {
	for name, ct := range map[string]string{
		"index.html": "text/html; charset=utf-8", "js/app.js": "text/javascript; charset=utf-8",
		"app.css": "text/css; charset=utf-8", "img/logo.svg": "image/svg+xml",
	} {
		r := respond(testFS, ui.Origin+name)
		if r.Status != 200 || string(r.Body) != string(testFS[name].Data) {
			t.Fatalf("%s: %d %q", name, r.Status, r.Body)
		}
		for _, h := range []string{"Content-Type: " + ct, "Content-Security-Policy: " + ui.CSP, "X-Content-Type-Options: nosniff",
			"Cache-Control: no-store"} {
			if !strings.Contains(r.Headers, h) {
				t.Fatalf("%s: headers %q lack %q", name, r.Headers, h)
			}
		}
	}
}

func TestRespondRefuses(t *testing.T) {
	for _, uri := range []string{
		"https://example.com/",
		"https://example.com/index.html",
		"http://app.coffer.invalid/index.html",
		"https://app.coffer.invalid.evil.com/index.html",
		"https://app.coffer.invalid@evil.com/index.html",
		ui.Origin + "missing.html",
		ui.Origin + "../index.html",
		ui.Origin + "js/../../index.html",
		ui.Origin + "%2e%2e/index.html",
		ui.Origin + "js",
		ui.Origin,
		"file:///C:/Windows/win.ini",
		"data:text/html,hi",
	} {
		r := respond(testFS, uri)
		if r.Status != 403 || len(r.Body) != 0 {
			t.Fatalf("%q: status %d body %q", uri, r.Status, r.Body)
		}
		if !strings.Contains(r.Headers, "Content-Security-Policy: "+ui.CSP) {
			t.Fatalf("%q: a refusal must carry the CSP too", uri)
		}
	}
}

func TestRespondIgnoresQueryAndFragment(t *testing.T) {
	r := respond(testFS, ui.Origin+"index.html?x=1#quick")
	if r.Status != 200 {
		t.Fatalf("status %d", r.Status)
	}
}

func TestAllowedNavigation(t *testing.T) {
	for uri, ok := range map[string]bool{
		ui.Origin + "index.html":                     true,
		ui.Origin + "index.html#quick":               true,
		"https://example.com/":                       false,
		"https://app.coffer.invalid.evil.com/":       false,
		"https://app.coffer.invalid@evil.com/":       false,
		"javascript:alert(1)":                        false,
		"about:blank":                                false,
		"HTTPS://APP.COFFER.INVALID/index.html":      false, // the engine normalises; anything else is refused
		"data:text/html,<script>alert(1)</script>":   false,
		"file:///C:/Users/":                          false,
		"https://app.coffer.invalid:443/index.html":  false,
		"https://app.coffer.invalid:8443/index.html": false,
	} {
		if got := allowedNavigation(uri); got != ok {
			t.Fatalf("%q: got %v want %v", uri, got, ok)
		}
	}
}
