//go:build darwin && cgo

// Not yet compiled or run on macOS: see scripts/mac-test.sh.

package platform

import (
	"coffer/internal/hw"
	"coffer/internal/hw/machw"
)

// Select returns the macOS selection for data directory dir: the Secure
// Enclave device key, LocalAuthentication presence, the Keychain machine
// counter and screen-lock / sleep events (the agent must run
// machw.RunMainLoop on the main thread for them; see cmd/coffer). An
// unsigned build's Secure Enclave key may be refused at enroll time
// (ruling T10): Fallback (passphrase-only) is used then, reported weak.
func Select(dir string) hw.Selection { return choose(dir, darwinProbe()) }

func darwinProbe() probe {
	p := probe{
		backendName: "the Secure Enclave",
		backend:     machw.NewSecureEnclave,
		presence: func() (hw.Presence, string, error) {
			return machw.NewLAPresence(), "Touch ID or the login password (LocalAuthentication)", nil
		},
		counter:     func() (hw.Counter, error) { return machw.NewKeychainCounter(), nil },
		counterKind: "keychain",
		events: func() (hw.Events, func(), error) {
			w, err := machw.WatchLockEvents()
			if err != nil {
				return nil, nil, err
			}
			return w.C(), func() { w.Close() }, nil
		},
	}
	if machw.Mode() != machw.ModeSigned {
		p.notes = append(p.notes, "device key: unsigned build (ephemeral-dev mode): the Secure Enclave may refuse a "+
			"persistent key; the vault then falls back to the passphrase alone until the signed coffer.app (Plan 3)")
	}
	return p
}
