//go:build windows

package webview2

import (
	"os"
	"strings"
	"testing"
)

// TestScrubEnv: no WEBVIEW2_* override inherited from whoever started the
// app (browser folder, extra browser arguments such as a debugging port,
// a debugger pipe) reaches the engine: same-user malware could otherwise
// start the genuine, signed app and drive its page (final review I4).
func TestScrubEnv(t *testing.T) {
	for _, k := range []string{"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
		"webview2_pipe_for_script_debugger", "WebView2_Release_Channel_Preference"} {
		t.Setenv(k, "--remote-debugging-port=9222")
	}
	t.Setenv("COFFER_KEEP", "1")
	scrubEnv()
	for _, kv := range os.Environ() {
		if strings.HasPrefix(strings.ToUpper(kv), "WEBVIEW2_") {
			t.Fatalf("left in the environment: %s", kv)
		}
	}
	if os.Getenv("COFFER_KEEP") != "1" {
		t.Fatal("removed an unrelated variable")
	}
}
