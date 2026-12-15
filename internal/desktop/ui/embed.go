// Package ui is the desktop app's page: HTML, CSS and JS embedded in the
// binary and served to the browser engine at Origin (desktop spec §8.2).
package ui

import "embed"

// FS holds the page.
//
//go:embed index.html app.css js brand
var FS embed.FS

// Origin is the private origin the page is served at.
const Origin = "https://app.coffer.invalid/"

// CSP is the Content-Security-Policy sent with every page resource.
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; " +
	"connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
