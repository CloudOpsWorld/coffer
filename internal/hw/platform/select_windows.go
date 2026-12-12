//go:build windows

package platform

import (
	"log"

	"coffer/internal/hw"
	"coffer/internal/hw/winhw"
)

// Select returns the Windows selection for data directory dir: the Windows
// Hello device key and presence (winhw, ruling R17), the DPAPI machine
// counter (ruling R18) and WTS session-lock / suspend events. Without a
// usable Windows Hello provider the device key is passphrase-only and
// presence is the terminal prompt; each fallback is in Notes.
func Select(dir string) hw.Selection { return choose(dir, windowsProbe(dir)) }

func windowsProbe(dir string) probe {
	return probe{
		backendName: "Windows Hello",
		backend: func() (hw.Backend, error) {
			// Opening the provider never prompts; it fails without a
			// usable Windows Hello key storage provider.
			if _, err := winhw.NewHelloPresence(); err != nil {
				return nil, err
			}
			return winhw.NewHello()
		},
		presence: func() (hw.Presence, string, error) {
			p, err := winhw.NewHelloPresence()
			return p, "Windows Hello", err
		},
		counter:     func() (hw.Counter, error) { return winhw.NewCounter(dir) },
		counterKind: "dpapi",
		events: func() (hw.Events, func(), error) {
			w, err := winhw.WatchLockEvents()
			if err != nil {
				return nil, nil, err
			}
			return w.C(), func() {
				if err := w.Close(); err != nil {
					log.Printf("coffer agent: stopping the lock-event watcher: %v", err)
				}
			}, nil
		},
	}
}
