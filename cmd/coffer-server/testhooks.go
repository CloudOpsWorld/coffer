//go:build testhooks

// Test hooks of coffer-server (T12-1, T12-7), compiled only with -tags
// testhooks; release builds do not contain this file
// (TestReleaseBuildExcludesTestHooks):
//
//	COFFER_TEST_HEAD_INTERVAL=D  republish heads and write alert batches
//	                             every D (a Go duration, at least 1s)
//	                             instead of every server.RepublishAfter
//	                             (server.AlertBatchInterval, the same);
//	                             both still happen at the server's ticks
//	                             (server.TickInterval)

package main

import (
	"fmt"
	"io"
	"os"
	"time"
)

func init() {
	testHooks = func(out io.Writer) {
		if d, err := time.ParseDuration(os.Getenv("COFFER_TEST_HEAD_INTERVAL")); err == nil && d >= time.Second {
			headEvery = d
			fmt.Fprintf(out, "test hook: heads and alert batches every %v\n", d)
		}
	}
}
