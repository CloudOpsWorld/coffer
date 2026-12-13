package vault

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strconv"
	"strings"
	"time"

	"coffer/internal/crypto/sym"
	"coffer/internal/secmem"
)

// The v1 body format, read only to migrate it (spec §4, §10, §13). A v1
// item has one secret, sealed under HKDF(VDK, "coffer item v1", id) with
// itemAAD, and a map of plain metadata fields.

const (
	typeV1Password ItemType = "password"
	typeV1SSHKey   ItemType = "ssh-key"
	typeV1Note     ItemType = "note"
	typeV1Token    ItemType = "token"
)

// infoItem labels the v1 per-item key and starts the v1 item AAD.
const infoItem = "coffer item v1"

// bodyV1 is the v1 body (no body_version).
type bodyV1 struct {
	Generation           uint64   `json:"generation"`
	Items                []itemV1 `json:"items"`
	LogKeySealed         []byte   `json:"log_key_sealed"`
	LogKeyCheck          []byte   `json:"log_key_check"`
	PrevLogKeysSealed    []byte   `json:"prev_log_keys_sealed,omitempty"`
	BackupSignPrivSealed []byte   `json:"backup_sign_priv_sealed"`
}

// itemV1 is a v1 item record.
type itemV1 struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Type    ItemType          `json:"type"`
	Tags    []string          `json:"tags,omitempty"`
	Fields  map[string]string `json:"fields,omitempty"`
	Secret  []byte            `json:"secret"` // sealed
	Policy  Policy            `json:"policy"`
	Version uint64            `json:"version"`
	Created time.Time         `json:"created"`
	Updated time.Time         `json:"updated"`
}

// v1Types maps each v1 type to its v2 type and the v1 Fields keys that
// become the v2 type's template fields (v1 key -> template field name).
var v1Types = map[ItemType]struct {
	typ    ItemType
	mapped map[string]string
}{
	typeV1Password: {TypeLogin, map[string]string{"username": FieldUsername, "url": FieldURL}},
	typeV1SSHKey:   {TypeSSHKey, map[string]string{"public": FieldPublicKey, "comment": FieldComment}},
	typeV1Note:     {TypeSecureNote, nil},
	typeV1Token:    {TypeAPIToken, nil},
}

// itemAAD binds a v1 sealed secret to vault, item id, version and type.
func itemAAD(vaultID []byte, id string, version uint64, typ ItemType) []byte {
	b := []byte(infoItem)
	b = appendLP(b, vaultID)
	b = appendLP(b, []byte(id))
	b = binary.BigEndian.AppendUint64(b, version)
	return appendLP(b, []byte(typ))
}

// openItemV1 opens a v1 item's secret (a fresh slice the caller wipes).
func openItemV1(vdk, vaultID []byte, it *itemV1) ([]byte, error) {
	k := sym.Derive(vdk, infoItem, []byte(it.ID))
	defer secmem.Wipe(k)
	pt, err := sym.Open(k, it.Secret, itemAAD(vaultID, it.ID, it.Version, it.Type))
	if err != nil {
		return nil, formatErr("item secret")
	}
	return pt, nil
}

// validate checks the structure of a v1 body (as the v1 code did).
func (b *bodyV1) validate() error {
	ids := make(map[string]bool, len(b.Items))
	names := make(map[string]bool, len(b.Items))
	for i := range b.Items {
		it := &b.Items[i]
		_, known := v1Types[it.Type]
		if it.ID == "" || it.Name == "" || !known || it.Version < 1 || ids[it.ID] || names[it.Name] {
			return formatErr("item record")
		}
		if err := it.Policy.validate(); err != nil || checkPolicyType(it.Policy, it.Type) != nil {
			return formatErr("item policy")
		}
		ids[it.ID], names[it.Name] = true, true
	}
	if len(b.LogKeyCheck) != 32 || len(b.LogKeySealed) == 0 || len(b.BackupSignPrivSealed) == 0 {
		return formatErr("body keys")
	}
	return nil
}

// migrateV1 turns a validated v1 body into a v2 body. Each item keeps its
// ID, Name, Tags, Created, Updated, Version and Policy. Its secret becomes
// the v2 type's Main field (secret, template kind), the v1 Fields keys with
// a template field become that field (plain, template kind), and every
// other key, in sorted order, becomes a custom plain field (multiline if
// the value has a newline, else text) under a sanitized, unique name.
// Empty values are dropped. Values are moved byte for byte (no
// ValidateValue): migration never refuses stored data.
func migrateV1(vdk, vaultID []byte, b *bodyV1) (*body, error) {
	out := &body{
		Version: BodyVersion, Generation: b.Generation, LogKeySealed: b.LogKeySealed, LogKeyCheck: b.LogKeyCheck,
		PrevLogKeysSealed: b.PrevLogKeysSealed, BackupSignPrivSealed: b.BackupSignPrivSealed,
		Items: make([]itemJSON, 0, len(b.Items)),
	}
	for i := range b.Items {
		it, err := migrateItem(vdk, vaultID, &b.Items[i])
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, it)
	}
	return out, nil
}

func migrateItem(vdk, vaultID []byte, old *itemV1) (itemJSON, error) {
	m := v1Types[old.Type]
	ti, _ := TypeOf(m.typ)
	rec := itemJSON{
		ID: old.ID, Name: old.Name, Type: m.typ, Tags: old.Tags, Policy: old.Policy,
		Version: old.Version, Created: old.Created, Updated: old.Updated, Fields: []fieldJSON{},
	}
	secret, err := openItemV1(vdk, vaultID, old)
	if err != nil {
		return itemJSON{}, err
	}
	defer secmem.Wipe(secret)
	// Template fields first, in template order.
	byTemplate := map[string]string{} // template field -> v1 key
	for k, f := range m.mapped {
		byTemplate[f] = k
	}
	used := map[string]bool{}
	for _, tf := range ti.Fields {
		var f fieldJSON
		switch k, ok := byTemplate[tf.Name]; {
		case tf.Name == ti.Main:
			if len(secret) == 0 {
				continue
			}
			f = fieldJSON{Name: tf.Name, Kind: tf.Kind, Level: LevelSecret}
			if err := sealField(vdk, vaultID, &rec, &f, secret); err != nil {
				return itemJSON{}, err
			}
		case ok && old.Fields[k] != "":
			f = fieldJSON{Name: tf.Name, Kind: tf.Kind, Level: LevelPlain, Value: []byte(old.Fields[k])}
		default:
			continue
		}
		rec.Fields = append(rec.Fields, f)
		used[f.Name] = true
	}
	// Every other key, sorted (deterministic names and order).
	keys := make([]string, 0, len(old.Fields))
	for k, val := range old.Fields {
		if _, isMapped := m.mapped[k]; !isMapped && val != "" {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		val := old.Fields[k]
		kind := KindText
		if strings.Contains(val, "\n") {
			kind = KindMultiline
		}
		rec.Fields = append(rec.Fields, fieldJSON{Name: migratedName(k, used), Kind: kind, Level: LevelPlain, Value: []byte(val)})
	}
	if len(rec.Fields) > MaxFields {
		return itemJSON{}, formatErr("v1 item has too many fields to migrate")
	}
	return rec, nil
}

// migratedName turns a v1 Fields key into a valid field name not in used,
// and adds it to used. Bytes not allowed in a name become '_', a name that
// does not start with a letter or digit gets an "f" in front ("" becomes
// "f"), names are cut to MaxFieldName bytes, and a trailing space becomes
// '_'. A name already used gets the suffix "-2", "-3" and so on (the base
// cut to make room).
func migratedName(key string, used map[string]bool) string {
	b := []byte(key)
	for i, c := range b {
		if !(isAlnum(c) || c == ' ' || c == '.' || c == '_' || c == '-') {
			b[i] = '_'
		}
	}
	if len(b) == 0 || !isAlnum(b[0]) {
		b = append([]byte("f"), b...)
	}
	base := string(fixTail(b, MaxFieldName))
	name := base
	for n := 2; used[name]; n++ {
		suffix := "-" + strconv.Itoa(n)
		name = string(fixTail([]byte(base), MaxFieldName-len(suffix))) + suffix
	}
	used[name] = true
	return name
}

// fixTail cuts b to at most max bytes and makes a trailing space '_'.
func fixTail(b []byte, max int) []byte {
	b = bytes.Clone(b[:min(len(b), max)])
	if b[len(b)-1] == ' ' {
		b[len(b)-1] = '_'
	}
	return b
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
