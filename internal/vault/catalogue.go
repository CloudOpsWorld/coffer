package vault

import (
	"errors"
	"fmt"
	"slices"
)

// Limits (spec §4, §10).
const (
	MaxFieldName  = 64
	MaxFieldValue = 64 << 10
	MaxFileValue  = 1 << 20
	MaxFields     = 128
	MaxLockBlob   = 2 << 20
	MaxVaultFiles = 16 << 20
	MaxFileName   = 255
)

// Well-known field names used by more than one type or by the agent.
const (
	FieldUsername   string = "username"
	FieldPassword   string = "password"
	FieldURL        string = "url"
	FieldPrivateKey string = "private-key"
	FieldPublicKey  string = "public-key"
	FieldComment    string = "comment"
	FieldToken      string = "token"
	FieldBody       string = "body"
)

// FieldTemplate is one field a type starts with.
type FieldTemplate struct {
	Name  string
	Kind  FieldKind
	Level Level
}

// TypeInfo describes an item type. Main is the field that `get NAME`, Use and
// migration address by default; empty for custom.
type TypeInfo struct {
	Type   ItemType
	Main   string
	Fields []FieldTemplate
}

func ft(name string, k FieldKind, l Level) FieldTemplate {
	return FieldTemplate{Name: name, Kind: k, Level: l}
}

const (
	lp = LevelPlain
	ls = LevelSecret
	ll = LevelLocked
)

var catalogue = []TypeInfo{
	{TypeLogin, "password", []FieldTemplate{ft("username", KindText, lp), ft("password", KindPassword, ls), ft("url", KindURL, lp), ft("totp", KindTOTP, ls), ft("notes", KindMultiline, ls)}},
	{TypeSSHKey, "private-key", []FieldTemplate{ft("private-key", KindSSHPrivateKey, ls), ft("public-key", KindSSHPublicKey, lp), ft("passphrase", KindPassword, ls), ft("comment", KindText, lp)}},
	{TypeAPIToken, "token", []FieldTemplate{ft("token", KindPassword, ls), ft("issuer", KindText, lp), ft("scopes", KindText, lp), ft("expires", KindDate, lp)}},
	{TypeSecureNote, "body", []FieldTemplate{ft("body", KindMultiline, ls)}},
	{TypeCard, "number", []FieldTemplate{ft("cardholder", KindText, lp), ft("number", KindCardNumber, ls), ft("expiry", KindExpiry, ls), ft("cvv", KindPIN, ls), ft("pin", KindPIN, ll)}},
	{TypeBankAccount, "iban", []FieldTemplate{ft("bank", KindText, lp), ft("holder", KindText, lp), ft("iban", KindText, ls), ft("swift", KindText, lp), ft("online-login", KindText, ls), ft("online-password", KindPassword, ls)}},
	{TypeIdentity, "document-number", []FieldTemplate{ft("full-name", KindText, lp), ft("document-type", KindText, lp), ft("document-number", KindText, ls), ft("issued", KindDate, lp), ft("expires", KindDate, lp), ft("scan", KindFile, ls)}},
	{TypeTOTPSeed, "seed", []FieldTemplate{ft("issuer", KindText, lp), ft("account", KindText, lp), ft("seed", KindTOTP, ls)}},
	{TypeRecoveryCodes, "codes", []FieldTemplate{ft("service", KindText, lp), ft("codes", KindMultiline, ls)}},
	{TypeCertificate, "private-key", []FieldTemplate{ft("subject", KindText, lp), ft("certificate", KindPEM, lp), ft("private-key", KindPEM, ls), ft("passphrase", KindPassword, ls)}},
	{TypeDatabase, "password", []FieldTemplate{ft("engine", KindText, lp), ft("host", KindText, lp), ft("port", KindText, lp), ft("database", KindText, lp), ft("username", KindText, lp), ft("password", KindPassword, ls), ft("connection-string", KindText, ls)}},
	{TypeWiFi, "password", []FieldTemplate{ft("ssid", KindText, lp), ft("security", KindText, lp), ft("password", KindPassword, ls)}},
	{TypeSoftwareLicence, "key", []FieldTemplate{ft("product", KindText, lp), ft("licensee", KindText, lp), ft("key", KindText, ls)}},
	{TypeFile, "file", []FieldTemplate{ft("file", KindFile, ls), ft("description", KindText, lp)}},
	// Later additions, before custom (which stays last).
	{TypePGPKey, "private-key", []FieldTemplate{ft("private-key", KindPGPPrivateKey, ls), ft("passphrase", KindPassword, ls), ft("public-key", KindPGPPublicKey, lp), ft("fingerprint", KindText, lp), ft("user-id", KindText, lp), ft("expires", KindDate, lp)}},
	{TypeCloudCredential, "secret-key", []FieldTemplate{ft("provider", KindText, lp), ft("account", KindText, lp), ft("key-id", KindText, lp), ft("secret-key", KindPassword, ls), ft("key-file", KindFile, ls), ft("region", KindText, lp)}},
	{TypeOAuthClient, "client-secret", []FieldTemplate{ft("issuer", KindURL, lp), ft("client-id", KindText, lp), ft("client-secret", KindPassword, ls), ft("redirect-uri", KindURL, lp), ft("scopes", KindText, lp)}},
	{TypeEncryptionKey, "key", []FieldTemplate{ft("algorithm", KindText, lp), ft("key-id", KindText, lp), ft("key", KindMultiline, ls), ft("purpose", KindText, lp)}},
	{TypeDiskRecoveryKey, "recovery-key", []FieldTemplate{ft("device", KindText, lp), ft("system", KindText, lp), ft("key-id", KindText, lp), ft("recovery-key", KindText, ls)}},
	{TypeCryptoWallet, "password", []FieldTemplate{ft("wallet", KindText, lp), ft("address", KindText, lp), ft("recovery-phrase", KindMultiline, ll), ft("password", KindPassword, ls)}},
	{TypeVPN, "password", []FieldTemplate{ft("server", KindText, lp), ft("username", KindText, lp), ft("password", KindPassword, ls), ft("pre-shared-key", KindPassword, ls), ft("config", KindFile, ls)}},
	{TypeCustom, "", nil},
}

// internalCatalogue holds types that exist only for coffer's own use. They
// are valid in a vault (TypeOf knows them, so stored items load and
// validate) but are not in Catalogue, are not resolved by LegacyType, and
// are never SSH-usable.
var internalCatalogue = []TypeInfo{
	// Binary values are standard padded base64 in KindText fields (N4);
	// the larger blobs are KindFile fields.
	{TypeTeamIdentity, "", []FieldTemplate{ft("team-id", KindText, ls), ft("sign-key", KindText, ls), ft("enc-seed", KindText, ls), ft("server", KindText, lp), ft("team-name", KindText, lp),
		ft("node-key", KindText, lp), ft("genesis", KindText, lp), ft("knock-key", KindText, ls), ft("knock-created", KindText, lp),
		ft("anchor", KindText, lp), ft("inbox", KindFile, ls), ft("alerts", KindFile, ls), ft("names", KindFile, ls), ft("receipts", KindFile, ls), ft("alert-rules-seen", KindFile, ls), ft("founding", KindText, ls), ft("joining", KindText, lp), ft("joined-at", KindText, lp)}},
	{TypeTeamGrant, "", []FieldTemplate{ft("grant-id", KindText, lp), ft("item-id", KindText, lp), ft("not-after", KindText, lp),
		ft("approval", KindFile, ls), ft("a", KindText, ls), ft("sealed-w", KindText, ls), ft("version", KindFile, ls),
		ft("envelopes", KindFile, ls)}},
}

// IsInternalType reports whether t is an internal type: hidden from
// `types` and `list` and not creatable by name through the CLI.
func IsInternalType(t ItemType) bool { _, ok := find(internalCatalogue, t); return ok }

// find returns the entry for t in list.
func find(list []TypeInfo, t ItemType) (TypeInfo, bool) {
	i := slices.IndexFunc(list, func(ti TypeInfo) bool { return ti.Type == t })
	if i < 0 {
		return TypeInfo{}, false
	}
	return list[i], true
}

func (ti TypeInfo) clone() TypeInfo {
	if ti.Fields != nil {
		ti.Fields = append([]FieldTemplate(nil), ti.Fields...)
	}
	return ti
}

// Catalogue returns deep copies of every item type, in catalogue order.
func Catalogue() []TypeInfo {
	out := make([]TypeInfo, len(catalogue))
	for i, ti := range catalogue {
		out[i] = ti.clone()
	}
	return out
}

// TypeOf returns a copy of the catalogue entry for t.
func TypeOf(t ItemType) (TypeInfo, bool) {
	if ti, ok := find(catalogue, t); ok {
		return ti.clone(), true
	}
	if ti, ok := find(internalCatalogue, t); ok {
		return ti.clone(), true
	}
	return TypeInfo{}, false
}

// LegacyType maps a v1 type name (also accepted as a CLI alias) or a v2 name
// to its v2 type.
func LegacyType(s string) (ItemType, bool) {
	switch s {
	case "password":
		return TypeLogin, true
	case "note":
		return TypeSecureNote, true
	case "token":
		return TypeAPIToken, true
	}
	if ti, ok := find(catalogue, ItemType(s)); ok { // public types only: never the internal ones
		return ti.Type, true
	}
	return "", false
}

// ValidFieldName checks a field name: 1-64 bytes of [A-Za-z0-9 ._-], first
// byte alphanumeric, no trailing space.
func ValidFieldName(name string) error {
	if len(name) == 0 || len(name) > MaxFieldName {
		return fmt.Errorf("vault: field name must be 1-%d bytes", MaxFieldName)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if alnum {
			continue
		}
		if i == 0 || !(c == ' ' || c == '.' || c == '_' || c == '-') {
			return errors.New("vault: field name has an invalid character")
		}
	}
	if name[len(name)-1] == ' ' {
		return errors.New("vault: field name ends with a space")
	}
	return nil
}

// SSHUsable reports whether the SSH agent can use it: an ssh-key item
// whose public-key is a plain field (so it can be advertised without
// anything being released) and whose private-key is a secret field (a
// locked one needs the item lock password, which SSH cannot carry). why
// says what is wrong when ok is false (never a value).
func SSHUsable(it Item) (ok bool, why string) {
	if it.Type != TypeSSHKey {
		return false, "not an ssh-key item"
	}
	if pf, has := it.Field(FieldPublicKey); !has || pf.Level != LevelPlain {
		return false, "public key is not a plain field"
	}
	f, has := it.Field(FieldPrivateKey)
	switch {
	case !has:
		return false, "no private key"
	case f.Level == LevelLocked:
		return false, "private key is locked"
	case f.Level != LevelSecret:
		return false, "private key is not a secret field"
	}
	return true, ""
}
