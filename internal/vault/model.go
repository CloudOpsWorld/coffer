// Package vault implements the coffer vault: the in-memory item model, the
// on-disk file format, the key slots that wrap the vault data key (VDK), and
// create/open/save with whole-file rollback protection.
package vault

import (
	"errors"
	"time"
)

// ItemType classifies an item (see Catalogue).
type ItemType string

// The item types (see Catalogue). The v1 type names (password, note,
// token) survive only in migrate.go and as CLI aliases (LegacyType).
const (
	TypeLogin           ItemType = "login"
	TypeSSHKey          ItemType = "ssh-key"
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

	// Later additions to the catalogue. Like every type id they are
	// stored in vaults and never change.
	TypePGPKey          ItemType = "pgp-key"
	TypeCloudCredential ItemType = "cloud-credential"
	TypeOAuthClient     ItemType = "oauth-client"
	TypeEncryptionKey   ItemType = "encryption-key"
	TypeDiskRecoveryKey ItemType = "disk-recovery-key"
	TypeCryptoWallet    ItemType = "crypto-wallet"
	TypeVPN             ItemType = "vpn"

	// TypeTeamIdentity is internal: a member's team identity keys. It is not
	// in Catalogue, LegacyType (so no CLI/agent add) or any list.
	TypeTeamIdentity ItemType = "team-identity"
	// TypeTeamGrant is internal: one held team grant (its approval and
	// version, and its cached a and sealed W until NotAfter).
	TypeTeamGrant ItemType = "team-grant"
)

// valid reports whether t is a catalogue type.
func (t ItemType) valid() bool {
	_, ok := TypeOf(t)
	return ok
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

// Field is one field of an item.
type Field struct {
	Name  string
	Kind  FieldKind
	Level Level
	// Value is the value of a plain field; nil for secret and locked
	// fields in every Item the vault returns (RevealField releases those).
	// Put ignores it: values are passed to Put separately.
	Value    []byte
	FileName string // KindFile only
	// Size is the byte length of a plain or secret field's value (of a
	// secret one judged from its seal, nothing is opened); 0 for locked
	// fields. Output only: Put ignores it.
	Size int
	// From is Put input only: the existing field whose value this one
	// keeps when Put gets no new value for it ("" = the field of the same
	// Name). It renames a field without its value passing through the
	// caller.
	From string
}

// LockInfo describes an item lock (without its salt or blob). nil = no lock.
type LockInfo struct {
	Version uint64
	KDF     LockKDF
}

// LockKDF holds the Argon2id parameters of an item lock. Memory is in KiB.
type LockKDF struct {
	Memory  uint32 `json:"memory"`
	Time    uint32 `json:"time"`
	Threads uint8  `json:"threads"`
}

// DefaultLockKDF returns the item-lock Argon2id parameters (spec §6):
// 256 MiB, t=4, p=4.
func DefaultLockKDF() LockKDF { return LockKDF{Memory: 262144, Time: 4, Threads: 4} }

// Item is one vault entry: an ordered list of typed fields, each plain,
// secret (sealed per field under the VDK) or locked (inside the item lock).
type Item struct {
	ID     string
	Name   string
	Type   ItemType
	Tags   []string
	Fields []Field // ordered
	Lock   *LockInfo
	Policy Policy
	// AppUnlock: the item's locked SSH key or git field may be used once
	// per approval through the installed desktop app (desktop spec §10).
	// Only on an ssh-key, login or api-token whose channel field is
	// locked (AppUnlockField); a change that ends that clears it.
	AppUnlock bool
	Version   uint64
	Created   time.Time
	Updated   time.Time
}

// Field returns the field called name.
func (it Item) Field(name string) (Field, bool) {
	for _, f := range it.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return Field{}, false
}

// Plain returns the value of the plain, non-file field called name, or "".
func (it Item) Plain(name string) string {
	f, ok := it.Field(name)
	if !ok || f.Level != LevelPlain || f.Kind == KindFile {
		return ""
	}
	return string(f.Value)
}

// BelowTemplate reports whether the field called name has a lower
// protection level than its type's template gives a field of that name.
func (it Item) BelowTemplate(name string) bool {
	f, ok := it.Field(name)
	if !ok {
		return false
	}
	ti, ok := TypeOf(it.Type)
	if !ok {
		return false
	}
	for _, tf := range ti.Fields {
		if tf.Name == name {
			return f.Level.Rank() < tf.Level.Rank()
		}
	}
	return false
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
	// ErrFieldLocked: the field is inside the item lock.
	ErrFieldLocked = errors.New("vault: the field is locked (item lock password needed)")
	// ErrNoField: the item has no field of that name.
	ErrNoField = errors.New("vault: the item has no such field")
)
