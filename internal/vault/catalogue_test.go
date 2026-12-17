package vault

import (
	"strings"
	"testing"
)

func f(name string, k FieldKind, l Level) FieldTemplate {
	return FieldTemplate{Name: name, Kind: k, Level: l}
}

func TestCatalogueMatchesSpec(t *testing.T) {
	const p, s, l = LevelPlain, LevelSecret, LevelLocked
	want := []TypeInfo{
		{TypeLogin, "password", []FieldTemplate{f("username", KindText, p), f("password", KindPassword, s), f("url", KindURL, p), f("totp", KindTOTP, s), f("notes", KindMultiline, s)}},
		{TypeSSHKey, "private-key", []FieldTemplate{f("private-key", KindSSHPrivateKey, s), f("public-key", KindSSHPublicKey, p), f("passphrase", KindPassword, s), f("comment", KindText, p)}},
		{TypeAPIToken, "token", []FieldTemplate{f("token", KindPassword, s), f("issuer", KindText, p), f("scopes", KindText, p), f("expires", KindDate, p)}},
		{TypeSecureNote, "body", []FieldTemplate{f("body", KindMultiline, s)}},
		{TypeCard, "number", []FieldTemplate{f("cardholder", KindText, p), f("number", KindCardNumber, s), f("expiry", KindExpiry, s), f("cvv", KindPIN, s), f("pin", KindPIN, l)}},
		{TypeBankAccount, "iban", []FieldTemplate{f("bank", KindText, p), f("holder", KindText, p), f("iban", KindText, s), f("swift", KindText, p), f("online-login", KindText, s), f("online-password", KindPassword, s)}},
		{TypeIdentity, "document-number", []FieldTemplate{f("full-name", KindText, p), f("document-type", KindText, p), f("document-number", KindText, s), f("issued", KindDate, p), f("expires", KindDate, p), f("scan", KindFile, s)}},
		{TypeTOTPSeed, "seed", []FieldTemplate{f("issuer", KindText, p), f("account", KindText, p), f("seed", KindTOTP, s)}},
		{TypeRecoveryCodes, "codes", []FieldTemplate{f("service", KindText, p), f("codes", KindMultiline, s)}},
		{TypeCertificate, "private-key", []FieldTemplate{f("subject", KindText, p), f("certificate", KindPEM, p), f("private-key", KindPEM, s), f("passphrase", KindPassword, s)}},
		{TypeDatabase, "password", []FieldTemplate{f("engine", KindText, p), f("host", KindText, p), f("port", KindText, p), f("database", KindText, p), f("username", KindText, p), f("password", KindPassword, s), f("connection-string", KindText, s)}},
		{TypeWiFi, "password", []FieldTemplate{f("ssid", KindText, p), f("security", KindText, p), f("password", KindPassword, s)}},
		{TypeSoftwareLicence, "key", []FieldTemplate{f("product", KindText, p), f("licensee", KindText, p), f("key", KindText, s)}},
		{TypeFile, "file", []FieldTemplate{f("file", KindFile, s), f("description", KindText, p)}},
		// Later additions (kept stable forever: the ids are stored).
		{TypePGPKey, "private-key", []FieldTemplate{f("private-key", KindPGPPrivateKey, s), f("passphrase", KindPassword, s), f("public-key", KindPGPPublicKey, p), f("fingerprint", KindText, p), f("user-id", KindText, p), f("expires", KindDate, p)}},
		{TypeCloudCredential, "secret-key", []FieldTemplate{f("provider", KindText, p), f("account", KindText, p), f("key-id", KindText, p), f("secret-key", KindPassword, s), f("key-file", KindFile, s), f("region", KindText, p)}},
		{TypeOAuthClient, "client-secret", []FieldTemplate{f("issuer", KindURL, p), f("client-id", KindText, p), f("client-secret", KindPassword, s), f("redirect-uri", KindURL, p), f("scopes", KindText, p)}},
		{TypeEncryptionKey, "key", []FieldTemplate{f("algorithm", KindText, p), f("key-id", KindText, p), f("key", KindMultiline, s), f("purpose", KindText, p)}},
		{TypeDiskRecoveryKey, "recovery-key", []FieldTemplate{f("device", KindText, p), f("system", KindText, p), f("key-id", KindText, p), f("recovery-key", KindText, s)}},
		{TypeCryptoWallet, "password", []FieldTemplate{f("wallet", KindText, p), f("address", KindText, p), f("recovery-phrase", KindMultiline, l), f("password", KindPassword, s)}},
		{TypeVPN, "password", []FieldTemplate{f("server", KindText, p), f("username", KindText, p), f("password", KindPassword, s), f("pre-shared-key", KindPassword, s), f("config", KindFile, s)}},
		{TypeCustom, "", nil},
	}
	got := Catalogue()
	if len(got) != len(want) {
		t.Fatalf("catalogue has %d types, want %d", len(got), len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.Type != w.Type || g.Main != w.Main || len(g.Fields) != len(w.Fields) {
			t.Fatalf("type %d: got %+v, want %+v", i, g, w)
		}
		for j := range w.Fields {
			if g.Fields[j] != w.Fields[j] {
				t.Errorf("%s field %d: got %+v, want %+v", w.Type, j, g.Fields[j], w.Fields[j])
			}
		}
		if ti, ok := TypeOf(w.Type); !ok || ti.Type != w.Type {
			t.Errorf("TypeOf(%s) failed", w.Type)
		}
		// Main, when set, names a field of the type.
		if w.Main != "" {
			found := false
			for _, ft := range w.Fields {
				found = found || ft.Name == w.Main
			}
			if !found {
				t.Errorf("%s: Main %q is not a field", w.Type, w.Main)
			}
		}
	}
	if _, ok := TypeOf("bogus"); ok {
		t.Error("TypeOf(bogus) should fail")
	}
}

func TestCatalogueReturnsCopies(t *testing.T) {
	a := Catalogue()
	a[0].Main = "x"
	a[0].Fields[0].Name = "x"
	a[0].Fields = a[0].Fields[:1]
	b := Catalogue()
	if b[0].Main != "password" || b[0].Fields[0].Name != "username" || len(b[0].Fields) != 5 {
		t.Fatalf("catalogue mutated: %+v", b[0])
	}
	ti, _ := TypeOf(TypeLogin)
	ti.Fields[0].Name = "x"
	if ti2, _ := TypeOf(TypeLogin); ti2.Fields[0].Name != "username" {
		t.Fatal("TypeOf shares storage")
	}
}

func TestLegacyTypeAliases(t *testing.T) {
	for in, want := range map[string]ItemType{"password": TypeLogin, "note": TypeSecureNote, "token": TypeAPIToken, "ssh-key": TypeSSHKey} {
		if got, ok := LegacyType(in); !ok || got != want {
			t.Errorf("LegacyType(%q) = %q,%v want %q", in, got, ok, want)
		}
	}
	if _, ok := LegacyType("bogus"); ok {
		t.Error("bogus accepted")
	}
}

func TestValidFieldName(t *testing.T) {
	for _, n := range []string{"username", "Security Q 1", "a.b_c-d", strings.Repeat("a", 64)} {
		if err := ValidFieldName(n); err != nil {
			t.Errorf("%q refused: %v", n, err)
		}
	}
	for _, n := range []string{"", strings.Repeat("a", 65), " x", "x ", "a:b", "a,b", "a=b", "a\nb", "-x", ".x", "é"} {
		if err := ValidFieldName(n); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
}

func TestLevelAndKindValid(t *testing.T) {
	if !LevelPlain.Valid() || !LevelSecret.Valid() || !LevelLocked.Valid() || Level("x").Valid() || Level("").Valid() {
		t.Error("Level.Valid wrong")
	}
	if !(LevelPlain.Rank() < LevelSecret.Rank() && LevelSecret.Rank() < LevelLocked.Rank()) || LevelPlain.Rank() != 0 {
		t.Error("Level.Rank wrong")
	}
	if !KindFile.Valid() || !KindText.Valid() || FieldKind("x").Valid() {
		t.Error("FieldKind.Valid wrong")
	}
}

func TestTeamIdentityHidden(t *testing.T) {
	for _, ti := range Catalogue() {
		if ti.Type == TypeTeamIdentity {
			t.Fatal("Catalogue lists the internal team-identity type")
		}
	}
	if !IsInternalType(TypeTeamIdentity) || IsInternalType(TypeLogin) {
		t.Fatal("IsInternalType wrong")
	}
	// The vault itself must still accept items of the type.
	ti, ok := TypeOf(TypeTeamIdentity)
	if !ok {
		t.Fatal("TypeOf must know the internal type so stored items validate")
	}
	want := map[string]Level{"team-id": LevelSecret, "sign-key": LevelSecret, "enc-seed": LevelSecret, "server": LevelPlain, "team-name": LevelPlain,
		"node-key": LevelPlain, "genesis": LevelPlain, "knock-key": LevelSecret, "knock-created": LevelPlain, "anchor": LevelPlain,
		"inbox": LevelSecret, "alerts": LevelSecret, "names": LevelSecret, "receipts": LevelSecret, "alert-rules-seen": LevelSecret, "founding": LevelSecret, "joining": LevelPlain, "joined-at": LevelPlain}
	if len(ti.Fields) != len(want) {
		t.Fatalf("fields: %+v", ti.Fields)
	}
	for _, f := range ti.Fields {
		if l, ok := want[f.Name]; !ok || l != f.Level {
			t.Errorf("field %+v unexpected", f)
		}
	}
	// SSH refuses it, and the CLI type list (LegacyType) does not resolve it.
	if ok, _ := SSHUsable(Item{Type: TypeTeamIdentity}); ok {
		t.Fatal("SSHUsable accepted a team-identity item")
	}
	if _, ok := LegacyType(string(TypeTeamIdentity)); ok {
		t.Fatal("LegacyType resolves the internal type, so put/add would accept it")
	}
	// The grant type is internal too, with its secrets secret.
	g, ok := TypeOf(TypeTeamGrant)
	if !ok || !IsInternalType(TypeTeamGrant) {
		t.Fatal("team-grant not an internal type")
	}
	for _, f := range g.Fields {
		secret := f.Name == "approval" || f.Name == "a" || f.Name == "sealed-w" || f.Name == "version" || f.Name == "envelopes"
		if secret != (f.Level == LevelSecret) {
			t.Errorf("grant field %+v level", f)
		}
		// The approval list and the envelope lists grow with k (up to
		// MaxShares approvals): files, not 64 KiB text (review I-1).
		file := f.Name == "approval" || f.Name == "envelopes" || f.Name == "version"
		if file != (f.Kind == KindFile) {
			t.Errorf("grant field %+v kind", f)
		}
	}
	if _, ok := LegacyType(string(TypeTeamGrant)); ok {
		t.Fatal("LegacyType resolves team-grant")
	}
}
