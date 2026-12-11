// Package hw defines the hardware-key, user-presence and rollback-counter
// abstractions. Per-OS implementations live in sibling packages; the software
// backend is in hw/soft (which also provides soft.Default, to avoid an import
// cycle between hw and hw/soft).
package hw

import (
	"context"
	"errors"
)

// Strength classifies how strongly a Backend binds the secret to a device.
type Strength int

const (
	StrengthNone     Strength = iota // passphrase only; no device secret
	StrengthSoftware                 // device key held in software
	StrengthHardware                 // device key held in hardware
)

// Prompt describes what is being unlocked, for presence UIs.
type Prompt struct{ Item, Requester, Reason string }

var (
	ErrDenied           = errors.New("hw: user denied")
	ErrUnavailable      = errors.New("hw: presence unavailable")
	ErrCounterBackwards = errors.New("hw: counter may not go backwards")
)

// Backend manages a device-bound key.
type Backend interface {
	Name() string
	Strength() Strength
	// Enroll creates a device key; the returned handle is stored in the slot.
	Enroll(vaultID []byte) (handle []byte, err error)
	// Secret returns the 32-byte hw_secret (empty for StrengthNone). The
	// caller must wipe it.
	Secret(handle []byte, prompt Prompt) ([]byte, error)
	Delete(handle []byte) error
}

// Presence confirms user presence/consent.
type Presence interface {
	Confirm(ctx context.Context, p Prompt) error // ErrDenied / ErrUnavailable
}

// TerminalPresence is implemented by a Presence that asks on the agent
// process's own terminal (the soft y/N prompt). NeedsTerminal reports
// whether it does: an agent started detached from any terminal could then
// never confirm anything, so clients must not auto-start one.
type TerminalPresence interface {
	NeedsTerminal() bool
}

// NeedsTerminal reports whether p can only ask on the agent's own terminal
// (see TerminalPresence). Presences that do not implement it do not.
func NeedsTerminal(p Presence) bool {
	tp, ok := p.(TerminalPresence)
	return ok && tp.NeedsTerminal()
}

// StrengthName describes s for the audit log and users: "hardware",
// "software" or "passphrase-only (weak)".
func StrengthName(s Strength) string {
	switch s {
	case StrengthHardware:
		return "hardware"
	case StrengthSoftware:
		return "software"
	}
	return "passphrase-only (weak)"
}

// Counter is a monotonic per-vault counter used for rollback detection.
type Counter interface {
	Read(vaultID []byte) (uint64, error) // 0 if none
	Advance(vaultID []byte, to uint64) error
}
