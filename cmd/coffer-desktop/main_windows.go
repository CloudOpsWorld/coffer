//go:build windows

package main

import (
	"log"
	"os"
	"path/filepath"

	"coffer/internal/desktop/winhost"
)

// run starts the app, logging to %LOCALAPPDATA%\coffer\desktop.log (never
// secret values: nothing secret is ever logged).
func run(o options) error {
	if base, err := os.UserCacheDir(); err == nil {
		dir := filepath.Join(base, "coffer")
		if os.MkdirAll(dir, 0o700) == nil {
			if f, err := os.OpenFile(filepath.Join(dir, "desktop.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				defer f.Close()
				log.SetOutput(f)
			}
		}
	}
	log.Printf("coffer-desktop %s starting", Version)
	err := winhost.Run(winhost.Config{Hotkey: o.hotkey, StartHidden: o.hidden})
	if err != nil {
		log.Printf("coffer-desktop: %v", err)
	}
	return err
}
