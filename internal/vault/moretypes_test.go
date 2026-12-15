package vault

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"coffer/internal/hw/soft"
)

// crc24 is the OpenPGP armor checksum (RFC 4880 §6.1), for the fixtures.
func crc24(b []byte) uint32 {
	crc := uint32(0xB704CE)
	for _, c := range b {
		crc ^= uint32(c) << 16
		for i := 0; i < 8; i++ {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= 0x1864CFB
			}
		}
	}
	return crc & 0xFFFFFF
}

// armorBlock builds an ASCII-armored block of label ("PGP PRIVATE KEY
// BLOCK") around data: with a Comment header if hdr, a CRC24 line if crc,
// lines ended by eol.
func armorBlock(label string, data []byte, hdr, crc bool, eol string) string {
	var b strings.Builder
	b.WriteString("-----BEGIN " + label + "-----" + eol)
	if hdr {
		b.WriteString("Version: test 1" + eol + "Comment: fixture" + eol)
	}
	b.WriteString(eol)
	enc := base64.StdEncoding.EncodeToString(data)
	for len(enc) > 64 {
		b.WriteString(enc[:64] + eol)
		enc = enc[64:]
	}
	b.WriteString(enc + eol)
	if crc {
		c := crc24(data)
		b.WriteString("=" + base64.StdEncoding.EncodeToString([]byte{byte(c >> 16), byte(c >> 8), byte(c)}) + eol)
	}
	b.WriteString("-----END " + label + "-----" + eol)
	return b.String()
}

const (
	pgpPrivLabel = "PGP PRIVATE KEY BLOCK"
	pgpPubLabel  = "PGP PUBLIC KEY BLOCK"
)

// pgpPacketBytes are packet-looking bytes (a new-format secret-key or
// public-key packet tag first), long enough for several armor lines.
func pgpPacketBytes(tag byte) []byte {
	b := bytes.Repeat([]byte{0x04, 0x5a, 0x11, 0xee, 0x99}, 40)
	return append([]byte{tag, 0x80}, b...)
}

func TestValidateValuePGP(t *testing.T) {
	priv := pgpPacketBytes(0xc5)
	pub := pgpPacketBytes(0xc6)
	privOK := armorBlock(pgpPrivLabel, priv, true, true, "\n")
	pubOK := armorBlock(pgpPubLabel, pub, false, false, "\n")
	tests := []struct {
		name string
		kind FieldKind
		v    string
		ok   bool
	}{
		{"priv ok", KindPGPPrivateKey, privOK, true},
		{"priv no headers no crc", KindPGPPrivateKey, armorBlock(pgpPrivLabel, priv, false, false, "\n"), true},
		{"priv crlf", KindPGPPrivateKey, armorBlock(pgpPrivLabel, priv, true, true, "\r\n"), true},
		{"priv no trailing newline", KindPGPPrivateKey, strings.TrimSuffix(privOK, "\n"), true},
		{"priv surrounding blank lines", KindPGPPrivateKey, "\n\n" + privOK + "\n\n", true},
		{"priv no blank line after BEGIN", KindPGPPrivateKey, strings.Replace(armorBlock(pgpPrivLabel, priv, false, false, "\n"), "-----\n\n", "-----\n", 1), true},
		{"priv is a public block", KindPGPPrivateKey, pubOK, false},
		{"priv message block", KindPGPPrivateKey, armorBlock("PGP MESSAGE", priv, false, false, "\n"), false},
		{"priv signature block", KindPGPPrivateKey, armorBlock("PGP SIGNATURE", priv, false, false, "\n"), false},
		{"priv mismatched END", KindPGPPrivateKey, strings.Replace(privOK, "-----END PGP PRIVATE KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----", 1), false},
		{"priv no END", KindPGPPrivateKey, strings.Replace(privOK, "-----END PGP PRIVATE KEY BLOCK-----\n", "", 1), false},
		{"priv text before BEGIN", KindPGPPrivateKey, "my key:\n" + privOK, false},
		{"priv text after END", KindPGPPrivateKey, privOK + "trailer\n", false},
		{"priv two blocks", KindPGPPrivateKey, privOK + privOK, false},
		{"priv bad base64", KindPGPPrivateKey, strings.Replace(privOK, "\n\n", "\n\n*!*!\n", 1), false},
		{"priv bad padding", KindPGPPrivateKey, "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nxYA=AAAA\n-----END PGP PRIVATE KEY BLOCK-----\n", false},
		{"priv empty body", KindPGPPrivateKey, "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n-----END PGP PRIVATE KEY BLOCK-----\n", false},
		{"priv not a packet", KindPGPPrivateKey, armorBlock(pgpPrivLabel, []byte("plain text, not packets"), false, false, "\n"), false},
		// RFC 9580 §6.1: a decoder must not reject on the checksum.
		{"priv malformed crc line", KindPGPPrivateKey, strings.Replace(privOK, "\n=", "\n=*", 1), true},
		{"priv crc line too long", KindPGPPrivateKey, strings.Replace(privOK, "\n=", "\n=AAAA", 1), true},
		{"priv wrong crc", KindPGPPrivateKey, strings.Replace(armorBlock(pgpPrivLabel, priv, false, false, "\n"), "\n-----END", "\n=AAAA\n-----END", 1), true},
		// The first packet's tag must match the label (new and legacy headers).
		{"priv legacy secret-key header", KindPGPPrivateKey, armorBlock(pgpPrivLabel, pgpPacketBytes(0x95), false, false, "\n"), true},
		{"priv public packet under PRIVATE label", KindPGPPrivateKey, armorBlock(pgpPrivLabel, pub, false, false, "\n"), false},
		{"priv legacy public packet under PRIVATE label", KindPGPPrivateKey, armorBlock(pgpPrivLabel, pgpPacketBytes(0x99), false, false, "\n"), false},
		{"priv secret-subkey packet first", KindPGPPrivateKey, armorBlock(pgpPrivLabel, pgpPacketBytes(0xc7), false, false, "\n"), false},
		{"priv signature packet first", KindPGPPrivateKey, armorBlock(pgpPrivLabel, pgpPacketBytes(0xc2), false, false, "\n"), false},
		{"priv body after crc", KindPGPPrivateKey, strings.Replace(privOK, "-----END", "AAAA\n-----END", 1), false},
		{"priv bad header", KindPGPPrivateKey, strings.Replace(privOK, "Comment: fixture", "Comment fixture", 1), false},
		{"priv pem block", KindPGPPrivateKey, "-----BEGIN PRIVATE KEY-----\nxYA=\n-----END PRIVATE KEY-----\n", false},
		{"priv garbage", KindPGPPrivateKey, "nope", false},
		{"priv empty", KindPGPPrivateKey, "", false},
		{"pub ok", KindPGPPublicKey, pubOK, true},
		{"pub with headers and crc", KindPGPPublicKey, armorBlock(pgpPubLabel, pub, true, true, "\r\n"), true},
		{"pub is a private block", KindPGPPublicKey, privOK, false},
		{"pub legacy public-key header", KindPGPPublicKey, armorBlock(pgpPubLabel, pgpPacketBytes(0x99), false, false, "\n"), true},
		{"pub legacy 1-octet-length header", KindPGPPublicKey, armorBlock(pgpPubLabel, pgpPacketBytes(0x98), false, false, "\n"), true},
		{"pub secret packet under PUBLIC label", KindPGPPublicKey, armorBlock(pgpPubLabel, priv, true, true, "\n"), false},
		{"pub legacy secret packet under PUBLIC label", KindPGPPublicKey, armorBlock(pgpPubLabel, pgpPacketBytes(0x95), false, false, "\n"), false},
		{"pub not a packet", KindPGPPublicKey, armorBlock(pgpPubLabel, []byte("plain"), false, false, "\n"), false},
		{"pub mismatched END", KindPGPPublicKey, strings.Replace(pubOK, "-----END PGP PUBLIC", "-----END PGP PRIVATE", 1), false},
		{"pub bad base64", KindPGPPublicKey, strings.Replace(pubOK, "\n\n", "\n\nab$d\n", 1), false},
		{"pub empty", KindPGPPublicKey, "", false},
	}
	for _, tc := range tests {
		err := ValidateValue(tc.kind, []byte(tc.v), "")
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
		if err != nil && tc.v != "" && strings.Contains(err.Error(), tc.v) {
			t.Errorf("%s: the error holds the value", tc.name)
		}
	}
}

// A PGP value is limited to MaxFieldValue like every non-file kind.
func TestPGPValueLimit(t *testing.T) {
	for _, c := range []struct {
		kind  FieldKind
		label string
		tag   byte
	}{{KindPGPPrivateKey, pgpPrivLabel, 0xc5}, {KindPGPPublicKey, pgpPubLabel, 0xc6}} {
		// The largest block that fits, then one that does not.
		var fit string
		for n := 40 << 10; ; n += 64 {
			data := append([]byte{c.tag}, make([]byte, n)...)
			s := armorBlock(c.label, data, false, true, "\n")
			if len(s) > MaxFieldValue {
				if err := ValidateValue(c.kind, []byte(s), ""); err == nil {
					t.Errorf("%s: %d-byte block accepted (limit %d)", c.kind, len(s), MaxFieldValue)
				}
				break
			}
			fit = s
		}
		if err := ValidateValue(c.kind, []byte(fit), ""); err != nil {
			t.Errorf("%s: %d-byte block refused: %v", c.kind, len(fit), err)
		}
	}
}

// The ids of the later types and kinds are stored in vaults: they never
// change.
func TestLaterTypeAndKindIDsStable(t *testing.T) {
	for got, want := range map[ItemType]string{
		TypePGPKey: "pgp-key", TypeCloudCredential: "cloud-credential", TypeOAuthClient: "oauth-client",
		TypeEncryptionKey: "encryption-key", TypeDiskRecoveryKey: "disk-recovery-key",
		TypeCryptoWallet: "crypto-wallet", TypeVPN: "vpn",
	} {
		if string(got) != want {
			t.Errorf("type id %q, want %q", got, want)
		}
		if lt, ok := LegacyType(want); !ok || lt != got {
			t.Errorf("LegacyType(%q) = %q, %v", want, lt, ok)
		}
	}
	for got, want := range map[FieldKind]string{KindPGPPrivateKey: "pgp-private-key", KindPGPPublicKey: "pgp-public-key"} {
		if string(got) != want || !got.Valid() {
			t.Errorf("kind id %q (valid %v), want %q", got, got.Valid(), want)
		}
	}
}

// A stand-in for what a coffer that predates a type or kind does with a
// vault holding one: today's body check, given made-up type and kind ids
// it does not know, refuses the whole body as malformed (ErrFormat, "item
// record" / "field record"). It does not run an older binary
// (known-limitations §38).
func TestBodyRefusesUnknownTypeOrKind(t *testing.T) {
	item := itemJSON{ID: "x", Name: "n", Type: TypeLogin, Version: 1, Policy: Policy{Mode: PolicyConfirm},
		Fields: []fieldJSON{{Name: "username", Kind: KindText, Level: LevelPlain, Value: []byte("a")}}}
	bodyErr := func(it itemJSON) error { b := validBody(it); return b.validate() }
	if err := bodyErr(item); err != nil {
		t.Fatalf("base body refused: %v", err)
	}
	ut := item
	ut.Type = "a-type-from-a-newer-coffer"
	if err := bodyErr(ut); !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), "item record") {
		t.Errorf("unknown type: %v", err)
	}
	uk := item
	uk.Fields = []fieldJSON{{Name: "username", Kind: "a-kind-from-a-newer-coffer", Level: LevelPlain, Value: []byte("a")}}
	if err := bodyErr(uk); !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), "field record") {
		t.Errorf("unknown kind: %v", err)
	}
}

// laterTypeValues gives a valid value for every template field of the
// later types.
func laterTypeValues(t *testing.T) map[ItemType]map[string][]byte {
	t.Helper()
	priv := armorBlock(pgpPrivLabel, pgpPacketBytes(0xc5), true, true, "\n")
	pub := armorBlock(pgpPubLabel, pgpPacketBytes(0xc6), false, true, "\n")
	m := func(kv ...string) map[string][]byte {
		out := map[string][]byte{}
		for i := 0; i < len(kv); i += 2 {
			out[kv[i]] = []byte(kv[i+1])
		}
		return out
	}
	return map[ItemType]map[string][]byte{
		TypePGPKey: m("private-key", priv, "passphrase", "pgp-pass", "public-key", pub,
			"fingerprint", "0123 4567 89AB CDEF 0123  4567 89AB CDEF 0123 4567", "user-id", "Ann <ann@example.test>", "expires", "2030-01-31"),
		TypeCloudCredential: m("provider", "aws", "account", "123456789012", "key-id", "AKIAEXAMPLE",
			"secret-key", "cloud-SECRET", "key-file", `{"type":"service_account"}`, "region", "eu-west-1"),
		TypeOAuthClient: m("issuer", "https://id.example.test", "client-id", "client-1", "client-secret", "oauth-SECRET",
			"redirect-uri", "https://app.example.test/cb", "scopes", "openid email"),
		TypeEncryptionKey: m("algorithm", "age", "key-id", "age1example", "key", "AGE-SECRET-KEY-1EXAMPLE\n# comment", "purpose", "backups"),
		TypeDiskRecoveryKey: m("device", "laptop", "system", "BitLocker", "key-id", "ABCD-1234",
			"recovery-key", "111111-222222-333333-444444-555555-666666-777777-888888"),
		TypeCryptoWallet: m("wallet", "hardware", "address", "bc1qexample", "recovery-phrase", "abandon ability able\nabout above absent",
			"password", "wallet-pass"),
		TypeVPN: m("server", "vpn.example.test", "username", "ann", "password", "vpn-pass", "pre-shared-key", "vpn-psk", "config", "[Interface]\nPrivateKey = x\n"),
	}
}

// Every later type stores, saves, reopens and gives back each template
// field at its template level; crypto-wallet's locked recovery phrase
// needs an item lock (Q4) and opens only with the lock password.
func TestLaterTypesRoundTrip(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	values := laterTypeValues(t)
	for ty, vals := range values {
		ti, ok := TypeOf(ty)
		if !ok {
			t.Fatalf("TypeOf(%s)", ty)
		}
		it := Item{Name: "n-" + string(ty), Type: ty}
		locked := false
		for _, tf := range ti.Fields {
			f := Field{Name: tf.Name, Kind: tf.Kind, Level: tf.Level}
			if tf.Kind == KindFile {
				f.FileName = tf.Name + ".bin"
			}
			locked = locked || tf.Level == LevelLocked
			it.Fields = append(it.Fields, f)
		}
		cp := func() map[string][]byte {
			out := map[string][]byte{}
			for k, b := range vals {
				out[k] = bytes.Clone(b)
			}
			return out
		}
		if locked {
			if err := v.Put(it, cp()); !errors.Is(err, ErrLockPasswordNeeded) {
				t.Fatalf("%s: locked default without a lock password: %v", ty, err)
			}
			c, err := v.PreparePut(it, cp(), nil, lockPw, testLockKDF)
			apply(t, v, c, err)
		} else if err := v.Put(it, cp()); err != nil {
			t.Fatalf("%s: put: %v", ty, err)
		}
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	v, err := Open(e.path, pass, e.be, e.ctr)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer v.Close()
	for ty, vals := range values {
		ti, _ := TypeOf(ty)
		it := mustGet(t, v, "n-"+string(ty))
		if it.Type != ty {
			t.Fatalf("%s stored as %s", ty, it.Type)
		}
		for _, tf := range ti.Fields {
			f, ok := it.Field(tf.Name)
			if !ok || f.Kind != tf.Kind || f.Level != tf.Level {
				t.Fatalf("%s/%s: %+v, want %+v", ty, tf.Name, f, tf)
			}
			var got string
			switch tf.Level {
			case LevelPlain:
				got = string(f.Value)
			case LevelSecret:
				got = reveal(t, v, it.ID, tf.Name)
			case LevelLocked:
				if _, err := v.RevealField(it.ID, tf.Name); !errors.Is(err, ErrFieldLocked) {
					t.Fatalf("%s/%s: locked field revealed without the lock password: %v", ty, tf.Name, err)
				}
				got = revealLocked(t, v, it, tf.Name, lockPw)
			}
			if got != string(vals[tf.Name]) {
				t.Errorf("%s/%s = %q, want %q", ty, tf.Name, got, vals[tf.Name])
			}
		}
	}
}

// Kinds lists every valid kind once, including every catalogue kind.
func TestKindsList(t *testing.T) {
	seen := map[FieldKind]bool{}
	for _, k := range Kinds() {
		if !k.Valid() || seen[k] {
			t.Fatalf("Kinds: %q invalid or repeated", k)
		}
		seen[k] = true
	}
	for _, ti := range Catalogue() {
		for _, f := range ti.Fields {
			if !seen[f.Kind] {
				t.Errorf("Kinds lacks %q (%s.%s)", f.Kind, ti.Type, f.Name)
			}
		}
	}
	if len(seen) != 16 {
		t.Errorf("Kinds has %d kinds, want 16", len(seen))
	}
}

// FuzzValidateValuePGP: the armor check never panics and accepts only
// values that start (after blank lines) with the BEGIN line.
func FuzzValidateValuePGP(f *testing.F) {
	f.Add(armorBlock(pgpPrivLabel, pgpPacketBytes(0xc5), true, true, "\n"), true)
	f.Add(armorBlock(pgpPubLabel, pgpPacketBytes(0xc6), false, false, "\r\n"), false)
	f.Add("-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nxYA=\n=AAAA\n-----END PGP PRIVATE KEY BLOCK-----", true)
	f.Add("-----BEGIN PGP PUBLIC KEY BLOCK-----\nA: b\n", false)
	f.Add(armorBlock(pgpPubLabel, pgpPacketBytes(0xc5), false, true, "\n"), false)    // secret under PUBLIC
	f.Add(armorBlock(pgpPrivLabel, pgpPacketBytes(0xc6), false, true, "\n"), true)    // public under PRIVATE
	f.Add(armorBlock(pgpPrivLabel, pgpPacketBytes(0x95), true, false, "\n"), true)    // legacy secret
	f.Add(armorBlock(pgpPubLabel, pgpPacketBytes(0x99), false, false, "\r\n"), false) // legacy public
	f.Add("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxg==\n=!!\n-----END PGP PUBLIC KEY BLOCK-----\n", false)
	f.Fuzz(func(t *testing.T, s string, private bool) {
		k, label := KindPGPPublicKey, pgpPubLabel
		if private {
			k, label = KindPGPPrivateKey, pgpPrivLabel
		}
		if ValidateValue(k, []byte(s), "") == nil &&
			!strings.HasPrefix(strings.TrimLeft(s, " \t\r\n"), "-----BEGIN "+label+"-----") {
			t.Fatalf("accepted a value without the BEGIN line: %q", s)
		}
		if ValidateValue(k, []byte(s), "") == nil && !strings.Contains(s, "-----END "+label+"-----") {
			t.Fatalf("accepted a value without the END line: %q", s)
		}
	})
}
