package vault

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"coffer/internal/crypto/xwing"
)

// File layout:
//
//	"COFFER\x00" | u8 formatVersion=1 | u32 headerLen | headerJSON | u32 bodyLen | sealedBody
//
// Lengths are big-endian. sealedBody is AES-256-GCM under
// HKDF(VDK, "coffer body v1") with AAD = the exact headerJSON bytes, so every
// header byte is authenticated once the VDK is known.
const (
	magic         = "COFFER\x00"
	formatVersion = 1
	prefixLen     = len(magic) + 1 + 4
	maxHeaderLen  = 1 << 20
	// maxBodyLen is the largest sealed body the u32 bodyLen field holds.
	maxBodyLen = math.MaxUint32

	vaultIDLen = 16
	saltLen    = 16
	// Argon2id bounds. The parameters run before anything is
	// authenticated (they derive the key), so they are capped near what
	// coffer writes (256 MiB, t=3, p=4: sym.DefaultKDFParams): an edited
	// header cannot make an unlock allocate gigabytes or run for minutes
	// (audit finding A-04).
	minMemKiB  = 8 * 1024    // 8 MiB
	maxMemKiB  = 1024 * 1024 // 1 GiB
	maxTime    = 8
	maxThreads = 16
	maxSlots   = 16

	gcmOverhead   = 12 + 16 // nonce + tag (sym.Seal)
	deviceWrapLen = 32 + gcmOverhead
	kemWrapLen    = xwing.CiphertextSize + deviceWrapLen
)

// Slot types.
const (
	slotDevice   = "device"
	slotRecovery = "recovery"
	slotTransfer = "transfer"
)

// Device-slot strength values (mirror hw.Strength).
const (
	strengthNone     = "none"
	strengthSoftware = "software"
	strengthHardware = "hardware"
)

type kdfJSON struct {
	Memory  uint32 `json:"memory"` // KiB
	Time    uint32 `json:"time"`
	Threads uint8  `json:"threads"`
	Salt    []byte `json:"salt"`
}

// slot wraps the VDK for one credential.
//   - device:   Wrapped = AES-GCM(KEK, VDK); Backend/Strength/Handle describe
//     the hw.Backend that produced hw_secret.
//   - recovery: Wrapped = recovery.Wrap(recovery_pub, VDK).
//   - transfer: Wrapped = recovery.Wrap(ephemeral pub, VDK); ignored after
//     Expires. (Task 13 adds/removes these.)
type slot struct {
	Type     string     `json:"type"`
	Backend  string     `json:"backend,omitempty"`
	Strength string     `json:"strength,omitempty"`
	Handle   []byte     `json:"handle,omitempty"`
	Wrapped  []byte     `json:"wrapped"`
	Expires  *time.Time `json:"expires,omitempty"`
}

// logHead anchors the audit log: seq and MAC of the newest keyed entry.
type logHead struct {
	Seq uint64 `json:"seq"`
	MAC []byte `json:"mac"`
}

type header struct {
	VaultID    []byte `json:"vault_id"`
	Generation uint64 `json:"generation"`
	// Counter is the machine rollback counter value this file was written
	// at (ruling R20). 0 (absent) only in Plan 1 files: every Plan 2 write
	// stores at least 1.
	Counter uint64 `json:"counter,omitempty"`
	// CounterKind names the machine counter Counter belongs to
	// (hw.CounterKind; "" = the soft counter, as in every file written
	// before Task 11). A file is checked only against that counter.
	CounterKind string `json:"counter_kind,omitempty"`
	// CounterMove records an explicit counter rebase (`coffer device
	// upgrade`) in progress on a soft-guarded file (final-review I2): the
	// successor's family ("dpapi", "tpm-nv") while it is being set up, then
	// "<its kind>@<its value once set up>". Such a file is still accepted
	// while that counter has not moved past that value, so a failed or
	// interrupted rebase never strands the current vault. Only on files
	// with CounterKind "" (the soft counter).
	CounterMove   string   `json:"counter_move,omitempty"`
	KDF           kdfJSON  `json:"kdf"`
	Slots         []slot   `json:"slots"`
	RecoveryPub   []byte   `json:"recovery_pub"`
	BackupSignPub []byte   `json:"backup_sign_pub"`
	LogHead       *logHead `json:"log_head,omitempty"`
}

// BodyVersion is the body format written (body_version). A body without
// body_version is v1 (single sealed secret per item, migrate.go) and is
// migrated in memory on open.
const BodyVersion = 2

// BodyVersionInternal is written instead of BodyVersion while the vault
// holds an internal item (team identity, team grants: carry-forward N6),
// so a coffer that predates them refuses the vault as a newer format
// ("unsupported body version") instead of as a corrupt one. The format is
// otherwise the same; both are read.
const BodyVersionInternal = 3

// BodyVersionAppUnlock is written while some item has AppUnlock (desktop
// spec §11.2; ruling P2-1), so a coffer that predates the setting refuses
// the vault as a newer format. It may also hold internal items. Bodies
// v2, v3 and v4 are all read; app_unlock is refused below v4.
const BodyVersionAppUnlock = 4

// bodyVersionFor is the body_version to write for items.
func bodyVersionFor(items []itemJSON) int {
	v := BodyVersion
	for _, it := range items {
		if it.AppUnlock {
			return BodyVersionAppUnlock
		}
		if IsInternalType(it.Type) {
			v = BodyVersionInternal
		}
	}
	return v
}

// body is the plaintext of sealedBody. Secret fields inside it are sealed a
// second time under per-item keys (fields.go); the log key and
// backup-signing key are sealed under their own VDK-derived keys.
type body struct {
	Version              int        `json:"body_version"`
	Generation           uint64     `json:"generation"`
	Items                []itemJSON `json:"items"`
	LogKeySealed         []byte     `json:"log_key_sealed"`
	LogKeyCheck          []byte     `json:"log_key_check"`
	PrevLogKeysSealed    []byte     `json:"prev_log_keys_sealed,omitempty"` // sealed concat of 32-byte keys, oldest first
	BackupSignPrivSealed []byte     `json:"backup_sign_priv_sealed"`
}

// itemJSON is one v2 item record.
type itemJSON struct {
	ID     string      `json:"id"`
	Name   string      `json:"name"`
	Type   ItemType    `json:"type"`
	Tags   []string    `json:"tags,omitempty"`
	Fields []fieldJSON `json:"fields"`
	Lock   *lockJSON   `json:"lock,omitempty"`
	Policy Policy      `json:"policy"`
	// AppUnlock: see Item.AppUnlock; only in a v4 body.
	AppUnlock bool      `json:"app_unlock,omitempty"`
	Version   uint64    `json:"version"`
	Created   time.Time `json:"created"`
	Updated   time.Time `json:"updated"`
}

// fieldJSON is one field record: a plain field carries Value, a secret
// field Sealed (sealField), a locked field neither (its value is in the
// item lock's blob).
type fieldJSON struct {
	Name     string    `json:"name"`
	Kind     FieldKind `json:"kind"`
	Level    Level     `json:"level"`
	Value    []byte    `json:"value,omitempty"`
	Sealed   []byte    `json:"sealed,omitempty"`
	FileName string    `json:"file_name,omitempty"`
}

// lockJSON is an item lock: the Argon2id parameters and salt of the lock
// key, the lock version and the sealed blob of the locked fields (Task 3
// adds the cryptography).
type lockJSON struct {
	KDF     LockKDF `json:"kdf"`
	Salt    []byte  `json:"salt"`
	Version uint64  `json:"version"`
	Blob    []byte  `json:"blob"`
}

func formatErr(why string) error { return fmt.Errorf("%w: %s", ErrFormat, why) }

// encodeFile assembles the on-disk layout. It refuses a header parseFile
// would refuse and a body too long for its u32 length field (which would
// otherwise be written truncated), so it never writes a file it cannot read.
func encodeFile(hdr, sealedBody []byte) ([]byte, error) {
	if len(hdr) == 0 || len(hdr) > maxHeaderLen {
		return nil, formatErr("bad header length")
	}
	if len(sealedBody) > maxBodyLen {
		return nil, formatErr("body too large")
	}
	out := make([]byte, 0, prefixLen+len(hdr)+4+len(sealedBody))
	out = append(out, magic...)
	out = append(out, formatVersion)
	out = binary.BigEndian.AppendUint32(out, uint32(len(hdr)))
	out = append(out, hdr...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(sealedBody)))
	return append(out, sealedBody...), nil
}

// parseFile splits and validates the layout and header. It returns the
// parsed header, the exact header bytes (the body AAD) and the sealed body.
// Every violation yields ErrFormat; nothing secret is involved.
func parseFile(b []byte) (*header, []byte, []byte, error) {
	if len(b) < prefixLen || string(b[:len(magic)]) != magic {
		return nil, nil, nil, formatErr("not a coffer vault")
	}
	if b[len(magic)] != formatVersion {
		return nil, nil, nil, formatErr("unsupported format version")
	}
	rest := uint64(len(b) - prefixLen)
	hl := uint64(binary.BigEndian.Uint32(b[len(magic)+1 : prefixLen]))
	if hl == 0 || hl > maxHeaderLen || hl+4 > rest {
		return nil, nil, nil, formatErr("bad header length")
	}
	hb := b[prefixLen : prefixLen+int(hl)]
	bl := uint64(binary.BigEndian.Uint32(b[prefixLen+int(hl) : prefixLen+int(hl)+4]))
	if bl != rest-hl-4 {
		return nil, nil, nil, formatErr("bad body length")
	}
	sealed := b[prefixLen+int(hl)+4:]
	h := &header{}
	if err := decodeStrict(hb, h); err != nil {
		return nil, nil, nil, formatErr("header: " + err.Error())
	}
	if err := h.validate(); err != nil {
		return nil, nil, nil, err
	}
	return h, hb, sealed, nil
}

// decodeStrict decodes exactly one JSON value with no unknown fields and no
// trailing data.
func decodeStrict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func (k kdfJSON) validate() error {
	switch {
	case k.Time < 1 || k.Time > maxTime:
		return formatErr("kdf time out of range")
	case k.Threads < 1 || k.Threads > maxThreads:
		return formatErr("kdf threads out of range")
	case k.Memory < minMemKiB || k.Memory > maxMemKiB:
		return formatErr("kdf memory out of range")
	case len(k.Salt) != saltLen:
		return formatErr("kdf salt length")
	}
	return nil
}

func (h *header) validate() error {
	if len(h.VaultID) != vaultIDLen {
		return formatErr("vault id length")
	}
	if h.Generation < 1 {
		return formatErr("generation")
	}
	if !validCounterKind(h.CounterKind) {
		return formatErr("counter kind")
	}
	if !validCounterMove(h.CounterMove) || h.CounterMove != "" && h.CounterKind != "" {
		return formatErr("counter move")
	}
	if err := h.KDF.validate(); err != nil {
		return err
	}
	if len(h.RecoveryPub) != xwing.PublicKeySize {
		return formatErr("recovery public key length")
	}
	if len(h.BackupSignPub) != ed25519.PublicKeySize {
		return formatErr("backup signing key length")
	}
	if h.LogHead != nil && len(h.LogHead.MAC) != 32 {
		return formatErr("log head mac length")
	}
	if len(h.Slots) > maxSlots {
		return formatErr("too many slots")
	}
	var nDev, nRec int
	for i := range h.Slots {
		s := &h.Slots[i]
		switch s.Type {
		case slotDevice:
			nDev++
			if !validBackendName(s.Backend) || s.Expires != nil || len(s.Wrapped) != deviceWrapLen {
				return formatErr("device slot")
			}
			switch s.Strength {
			case strengthNone, strengthSoftware, strengthHardware:
			default:
				return formatErr("device slot strength")
			}
		case slotRecovery:
			nRec++
			if s.Backend != "" || s.Strength != "" || len(s.Handle) != 0 || s.Expires != nil ||
				len(s.Wrapped) != kemWrapLen {
				return formatErr("recovery slot")
			}
		case slotTransfer:
			if s.Backend != "" || s.Strength != "" || len(s.Handle) != 0 || s.Expires == nil ||
				len(s.Wrapped) != kemWrapLen {
				return formatErr("transfer slot")
			}
		default:
			return formatErr("unknown slot type")
		}
	}
	if nRec != 1 || nDev > 1 {
		return formatErr("slot counts")
	}
	return nil
}

// validCounterKind bounds the (unauthenticated until the body opens)
// counter kind: "" or at most 32 of [a-z0-9:-] (e.g. "dpapi",
// "tpm-nv:0x01ac0ffe").
func validCounterKind(k string) bool {
	if len(k) > 32 {
		return false
	}
	for _, c := range k {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == ':') {
			return false
		}
	}
	return true
}

// validBackendName bounds a device slot's backend name (unauthenticated
// header data that reaches error text and the audit log, final-review
// M5): 1 to 64 characters of [a-z0-9-], like every backend coffer has.
func validBackendName(b string) bool { return ValidBackendName(b) }

// ValidBackendName reports whether b is a well-formed device backend name
// (1 to 64 characters of [a-z0-9-]); for other unauthenticated files that
// name a backend (transfer's pending-enroll.key).
func ValidBackendName(b string) bool {
	if len(b) == 0 || len(b) > 64 {
		return false
	}
	for _, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// validCounterMove bounds the (unauthenticated until the body opens)
// counter move: "" , a counter kind, or a kind, "@" and a decimal value.
func validCounterMove(m string) bool {
	k, val, hasVal := strings.Cut(m, "@")
	if !validCounterKind(k) || hasVal && (k == "" || !validDecimal(val)) {
		return false
	}
	return true
}

func validDecimal(s string) bool {
	if len(s) == 0 || len(s) > 20 || len(s) > 1 && s[0] == '0' {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

// validate checks the structure of a v2 body after decryption.
func (b *body) validate() error {
	if b.Version != BodyVersion && b.Version != BodyVersionInternal && b.Version != BodyVersionAppUnlock {
		return formatErr("body version")
	}
	ids := make(map[string]bool, len(b.Items))
	names := make(map[string]bool, len(b.Items))
	for i := range b.Items {
		it := &b.Items[i]
		if it.ID == "" || it.Name == "" || !it.Type.valid() || it.Version < 1 || ids[it.ID] || names[it.Name] {
			return formatErr("item record")
		}
		if err := it.Policy.validate(); err != nil || checkPolicyType(it.Policy, it.Type) != nil {
			return formatErr("item policy")
		}
		if err := it.validateFields(); err != nil {
			return err
		}
		if it.AppUnlock {
			if _, ok := it.appUnlockField(); !ok || b.Version != BodyVersionAppUnlock {
				return formatErr("item app_unlock")
			}
		}
		ids[it.ID], names[it.Name] = true, true
	}
	if len(b.LogKeyCheck) != 32 || len(b.LogKeySealed) == 0 || len(b.BackupSignPrivSealed) == 0 {
		return formatErr("body keys")
	}
	return nil
}

// validateFields checks an item's field records and lock. Values are not
// validated against their kinds and the field count is not limited
// (ValidateValue and MaxFields apply on Put only), so data stored by an
// older version (a migrated v1 item with many keys) always opens.
func (it *itemJSON) validateFields() error {
	seen := make(map[string]bool, len(it.Fields))
	locked := false
	for i := range it.Fields {
		f := &it.Fields[i]
		if ValidFieldName(f.Name) != nil || seen[f.Name] || !f.Kind.Valid() {
			return formatErr("field record")
		}
		seen[f.Name] = true
		if (f.Kind == KindFile) != (f.FileName != "") || len(f.FileName) > MaxFileName {
			return formatErr("field file name")
		}
		switch f.Level {
		case LevelPlain:
			if len(f.Value) == 0 || f.Sealed != nil {
				return formatErr("plain field")
			}
		case LevelSecret:
			if len(f.Sealed) == 0 || f.Value != nil {
				return formatErr("secret field")
			}
		case LevelLocked:
			if f.Value != nil || f.Sealed != nil {
				return formatErr("locked field")
			}
			locked = true
		default:
			return formatErr("field level")
		}
	}
	if locked != (it.Lock != nil) {
		return formatErr("item lock without locked fields, or locked fields without a lock")
	}
	if it.Lock != nil {
		return it.Lock.validate()
	}
	return nil
}

func (l *lockJSON) validate() error {
	k := l.KDF
	switch {
	case k.Time < 1 || k.Time > maxTime:
		return formatErr("lock kdf time out of range")
	case k.Threads < 1 || k.Threads > maxThreads:
		return formatErr("lock kdf threads out of range")
	case k.Memory < minMemKiB || k.Memory > maxMemKiB:
		return formatErr("lock kdf memory out of range")
	case len(l.Salt) != saltLen:
		return formatErr("lock salt length")
	case l.Version < 1:
		return formatErr("lock version")
	case len(l.Blob) == 0 || len(l.Blob) > MaxLockBlob:
		return formatErr("lock blob length")
	}
	return nil
}

func (p Policy) validate() error {
	switch p.Mode {
	case PolicyConfirm:
		if p.GraceMinutes != 0 {
			return errors.New("confirm policy with grace minutes")
		}
	case PolicyGrace:
		if p.GraceMinutes < 1 {
			return errors.New("grace policy needs minutes >= 1")
		}
	default:
		return errors.New("unknown policy mode")
	}
	return nil
}
