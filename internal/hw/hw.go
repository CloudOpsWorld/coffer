// Package hw defines the hardware-key, user-presence and rollback-counter
// abstractions. Per-OS implementations live in sibling packages; the software
// backend is in hw/soft (which also provides soft.Default, to avoid an import
// cycle between hw and hw/soft).
package hw

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
	"unicode"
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
	// ErrHardwareGone: the device key/object no longer exists (cleared TPM,
	// deleted Hello key). Callers point the user to restore.
	ErrHardwareGone = errors.New("hw: the device key no longer exists on this machine; restore the vault from a backup or the recovery key")
	// ErrAuthFail: an AuthBackend refused the authValue (TPM_RC_AUTH_FAIL),
	// i.e. a wrong passphrase. The vault reports it as a wrong passphrase.
	ErrAuthFail = errors.New("hw: device object authorization failed")
	// ErrNotRequestKey: RequestKeyDeleter.DeleteRequestKey was given a
	// handle that is not an enrollment-request key (a vault key, or a key
	// the backend does not know); nothing was deleted.
	ErrNotRequestKey = errors.New("hw: not an enrollment-request key; nothing was deleted")
)

// PendingEnrollKeyID is the vaultID passed to Backend.Enroll for the key
// of a pending enrollment request (coffer enroll-request). It equals
// transfer's pendingKeyID: SHA-256("coffer pending-enroll key v1")[:16].
// A backend that implements RequestKeyDeleter keeps keys enrolled with it
// apart from vault keys (for example under its own name prefix).
func PendingEnrollKeyID() []byte {
	h := sha256.Sum256([]byte("coffer pending-enroll key v1"))
	return h[:16]
}

// RequestKeyDeleter is implemented by backends that tell enrollment-request
// keys (enrolled with PendingEnrollKeyID) apart from vault keys. The
// handle of a request key comes from the pending-enroll.key file, which a
// same-user process could plant; DeleteRequestKey deletes only a request
// key and refuses every other handle with ErrNotRequestKey, so a planted
// handle can never delete a vault key (audit A-02 hardening).
type RequestKeyDeleter interface {
	DeleteRequestKey(handle []byte) error
}

// MaxHandleLen bounds a device-slot handle. Handles come from the
// unauthenticated vault header: the vault refuses longer ones before any
// backend sees them, and backends must still parse them strictly.
const MaxHandleLen = 4096

// LockoutError: TPM dictionary-attack lockout; RetryAfter says how long
// until another attempt is allowed (0 if unknown).
type LockoutError struct{ RetryAfter time.Duration }

func (e *LockoutError) Error() string {
	if e.RetryAfter <= 0 {
		return "hw: the TPM is locked out after too many wrong attempts; try again later"
	}
	return fmt.Sprintf("hw: the TPM is locked out after too many wrong attempts; try again in %s", e.RetryAfter.Round(time.Second))
}

// SanitizePrompt returns p with clean applied to every field. Callers apply
// it once before handing a prompt to a backend or a Presence.
func SanitizePrompt(p Prompt, clean func(string) string) Prompt {
	return Prompt{Item: clean(p.Item), Requester: clean(p.Requester), Reason: clean(p.Reason)}
}

// CleanText makes s safe to show in a prompt: control and format
// (unicode.Cf, e.g. bidi overrides) characters become '?', and the result is
// capped at 256 runes. policy.Clean is this function; it lives here so the
// vault (which policy imports) can use it too.
func CleanText(s string) string {
	r := []rune(cleanRunes(s))
	if len(r) > 256 {
		r = r[:256]
	}
	return string(r)
}

// CleanFull is CleanText without the 256-rune cap: for text shown in full
// (a terminal, not a prompt), never cut.
func CleanFull(s string) string { return cleanRunes(s) }

// cleanRunes is CleanText without the length cap. Besides control, format
// and non-graphic runes it replaces (audit C-15):
//   - "letters" that render as blank space (Hangul fillers, the braille
//     blank), which could pad an item name so the real requester looks
//     like trailing noise;
//   - enclosing marks (Me), and combining marks (Mn, Mc) that do not follow
//     a letter or digit or are the third or later in a row: those overlay
//     or hide neighbouring text, while real scripts need one or two.
func cleanRunes(s string) string {
	r := []rune(s)
	marks := -1 // marks in a row after a letter or digit; -1: none allowed
	for i, c := range r {
		switch {
		case c == ' ':
			marks = -1
		case unicode.IsControl(c) || unicode.Is(unicode.Cf, c) || !unicode.IsGraphic(c) || unicode.IsSpace(c),
			invisibleLetter(c), unicode.Is(unicode.Me, c):
			r[i] = '?'
			marks = -1
		case unicode.Is(unicode.Mn, c) || unicode.Is(unicode.Mc, c):
			if marks < 0 || marks >= maxMarks {
				r[i] = '?'
				marks = -1
			} else {
				marks++
			}
		case unicode.IsLetter(c) || unicode.IsDigit(c):
			marks = 0
		default:
			marks = -1
		}
	}
	return string(r)
}

// maxMarks is the most combining marks kept after one letter or digit.
const maxMarks = 2

// invisibleLetter reports letters that render as blank space.
func invisibleLetter(c rune) bool {
	switch c {
	case 0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0x17B4, 0x17B5:
		return true
	}
	return false
}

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

// AuthBackend is implemented by backends whose device object is itself
// protected by a passphrase-derived authValue (Linux TPM sealed object).
// The vault derives auth = HKDF(Argon2id(pass), "coffer tpm auth v1") and
// calls these instead of Enroll/Secret. A wrong auth must yield an error
// wrapping ErrAuthFail; a missing object ErrHardwareGone; a dictionary-
// attack lockout a *LockoutError.
type AuthBackend interface {
	Backend
	EnrollAuth(vaultID, auth []byte) (handle []byte, err error)
	SecretAuth(handle, auth []byte, p Prompt) ([]byte, error)
}

// Presence confirms user presence/consent.
type Presence interface {
	Confirm(ctx context.Context, p Prompt) error // ErrDenied / ErrUnavailable
}

// TerminalPresence is implemented by a Presence that asks on the agent
// process's own terminal (the soft passphrase prompt). NeedsTerminal reports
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

// Counter v2: one monotonic counter per machine (spec §5 "Whole-file
// rollback"), advanced by exactly one step at a time (ruling R20), so a TPM
// NV counter, which only increments by one, can back it. The vault writes
// the next value into its authenticated header before calling Increment at
// every structural save; audit-only saves leave it alone.
type Counter interface {
	Read() (uint64, error)      // 0 if never incremented
	Increment() (uint64, error) // returns the new value
	Strength() Strength         // hardware (TPM NV / Keychain-SE) or software
}

// LegacyCounter is implemented by counters that can still read the Plan 1
// per-vault counter (soft counter.json), for migrating a vault whose header
// has no machine counter. It is read-only: migration never writes it.
type LegacyCounter interface {
	ReadLegacy(vaultID []byte) (uint64, error) // 0 if none
}
