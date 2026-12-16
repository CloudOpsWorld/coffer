//go:build windows && webview2

package webview2

import "testing"

// TestSearchFluency: search at 5,000 items stays within a frame (desktop
// spec §9): p95 ≤ 16 ms over 200 keystrokes (test/bench_test.js).
func TestSearchFluency(t *testing.T) {
	checkUI(t, "bench:")
	for _, m := range uiMetrics {
		t.Log(m)
	}
}
