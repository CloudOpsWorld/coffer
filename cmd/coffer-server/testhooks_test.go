//go:build testhooks

package main

import (
	"io"
	"testing"
	"time"
)

// TestTestHooksHeadInterval (T12-1, T12-7): a testhooks build honours
// COFFER_TEST_HEAD_INTERVAL of at least 1s, for heads and alert batches
// both (server.Config.HeadInterval), and ignores a shorter or malformed
// one.
func TestTestHooksHeadInterval(t *testing.T) {
	defer func() { headEvery = 0 }()
	for v, want := range map[string]time.Duration{"10s": 10 * time.Second, "500ms": 0, "soon": 0} {
		headEvery = 0
		t.Setenv("COFFER_TEST_HEAD_INTERVAL", v)
		if cfg := serverConfig(io.Discard, "d", nil, nil); cfg.HeadInterval != want {
			t.Errorf("%q: head and batch interval %v, want %v", v, cfg.HeadInterval, want)
		}
	}
}
