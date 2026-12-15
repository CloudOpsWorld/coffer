//go:build !windows

package main

import "errors"

// run: the macOS and Linux hosts are later parts of the desktop plan.
func run(options) error {
	return errors.New("the desktop app is not available on this system yet; use the coffer command")
}
