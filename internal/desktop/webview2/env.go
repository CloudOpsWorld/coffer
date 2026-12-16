//go:build windows

package webview2

import (
	"os"
	"strings"
)

// scrubEnv removes every WEBVIEW2_* variable from the process environment.
// The WebView2 loader reads them when the environment is created, and they
// take precedence over the values the app passes: a browser executable
// folder, extra browser arguments (a remote debugging port), a release
// channel, a script debugger pipe. Whoever starts the app could set them,
// so the engine must never see them (one-use unlock trusts the installed
// app's page; final review I4).
func scrubEnv() {
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if k != "" && strings.HasPrefix(strings.ToUpper(k), "WEBVIEW2_") {
			os.Unsetenv(k)
		}
	}
}
