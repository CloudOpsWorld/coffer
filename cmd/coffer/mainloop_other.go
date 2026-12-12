//go:build !(darwin && cgo)

package main

// runMain runs the command on the main goroutine. (Only macOS with cgo
// needs the main thread for something else: see mainloop_darwin.go.)
func runMain(_ []string, run func() int) int { return run() }
