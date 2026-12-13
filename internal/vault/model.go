// Package vault implements the coffer vault: the in-memory item model, the
// on-disk file format, the key slots that wrap the vault data key (VDK), and
// create/open/save with whole-file rollback protection.
package vault

import (
	"errors"
	"time"
)

// ItemType classifies an item.
type ItemType string

const (
	TypePassword ItemType = "password"
	TypeSSHKey   ItemType = "ssh-key"
	TypeNote     ItemType = "note"
	TypeToken    ItemType = "token"
)

// The v2 item types (see Catalogue). TypeSSHKey is declared above and is
// shared with v1. The v1 TypePassword/TypeNote/TypeToken go in Task 2.
const (
	TypeLogin           ItemType = "login"
	TypeAPIToken        ItemType = "api-token"
	TypeSecureNote      ItemType = "secure-note"
	TypeCard            ItemType = "card"
	TypeBankAccount     ItemType = "bank-account"
	TypeIdentity        ItemType = "identity"
	TypeTOTPSeed        ItemType = "totp-seed"
	TypeRecoveryCodes   ItemType = "recovery-codes"
	TypeCertificate     ItemType = "certificate"
	TypeDatabase        ItemType = "database"
	TypeWiFi            ItemType = "wifi"
	TypeSoftwareLicence ItemType = "software-licence"
	TypeFile            ItemType = "file"
	TypeCustom          ItemType = "custom"
)

func (t ItemType) valid() bool {
	switch t {
	case TypePassword, TypeSSHKey, TypeNote, TypeToken:
		return true
	}
	return false
}

// Policy modes.
const (
	PolicyConfirm = "confirm"
	PolicyGrace   = "grace"
)

// Policy is the per-item presence policy. The zero value means "confirm".
type Policy struct {
	Mode         string `json:"mode"` // "confirm" | "grace"
	GraceMinutes int    `json:"grace_minutes,omitempty"`
}

// Item is one vault entry. Fields holds only non-secret metadata (username,
// url, ssh public key, comment). Secret is nil everywhere except in the slice
// returned by Vault.Reveal and in an Item passed to Vault.Put.
type Item struct {
	ID      string
	Name    string
	Type    ItemType
	Tags    []string
	Fields  map[string]string
	Secret  []byte
	Policy  Policy
	Version uint64
	Created time.Time
	Updated time.Time
}

var (
	// ErrWrongPassphrase: the device slot did not unwrap (wrong passphrase,
	// wrong device secret, or a tampered slot).
	ErrWrongPassphrase = errors.New("vault: wrong passphrase")
	// ErrRollback: the file is older than the monotonic counter says it must be.
	ErrRollback = errors.New("vault: the file does not match this machine's rollback counter")
	// ErrNotFound: no item with that name or id.
	ErrNotFound = errors.New("vault: item not found")
	// ErrFormat: the file is malformed, tampered with, or not a coffer vault.
	ErrFormat = errors.New("vault: malformed or tampered vault file")
	// ErrClosed: the vault has been closed and its keys wiped.
	ErrClosed = errors.New("vault: closed")
	// ErrNoSlot: no usable slot for the supplied credential.
	ErrNoSlot = errors.New("vault: no usable slot for this credential")
)
