//go:build darwin && cgo

// Not yet compiled or run on macOS: see scripts/mac-test.sh.

package main

import (
	"fmt"
	"os"
	"runtime"

	"coffer/internal/hw/machw"
)

// The main goroutine stays on the process main thread (ruling T10): macOS
// delivers com.apple.screenIsLocked and the workspace sleep notification
// only to the main thread's run loop.
func init() { runtime.LockOSThread() }

// runMain runs the agent with machw.RunMainLoop on the main thread and the
// command on another goroutine (the process exits when the command
// returns); every other command runs directly.
func runMain(args []string, run func() int) int {
	if len(args) == 0 || args[0] != "agent" || (len(args) > 1 && args[1] == "stop") {
		return run()
	}
	done := make(chan int, 1)
	go func() { done <- run() }()
	go func() { os.Exit(<-done) }()
	if err := machw.RunMainLoop(); err != nil {
		fmt.Fprintf(os.Stderr, "coffer agent: WARNING: %v; screen-lock events will not arrive\n", err)
	}
	select {} // RunMainLoop returns only on error; the command still runs
}
