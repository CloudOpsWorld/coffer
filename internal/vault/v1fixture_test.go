package vault

import (
	"os"
	"path/filepath"
	"testing"

	"coffer/internal/hw/soft"
)

// Temporary: generates testdata/v1 with the v1 item model. Deleted once
// the fixture exists (the bytes are what count).

const fixtureSSHPriv = `-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAv2KTOpbwZAC2c6+0y5xvGiRDmueAntLDAdSUoS3hvKQAAAJhKBvS/Sgb0
vwAAAAtzc2gtZWQyNTUxOQAAACAv2KTOpbwZAC2c6+0y5xvGiRDmueAntLDAdSUoS3hvKQ
AAAEDFH54ntWNo/nvyKr2afcZpSb30tW1Ze2dhYXdMo1ilvC/YpM6lvBkALZzr7TLnG8aJ
EOa54Ce0sMB1JShLeG8pAAAAE2ZpeHR1cmVAY29mZmVyLnRlc3QBAg==
-----END OPENSSH PRIVATE KEY-----
`

const fixtureSSHPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC/YpM6lvBkALZzr7TLnG8aJEOa54Ce0sMB1JShLeG8p fixture@coffer.test"

func TestWriteV1Fixture(t *testing.T) {
	if os.Getenv("COFFER_WRITE_V1_FIXTURE") != "1" {
		t.Skip("set COFFER_WRITE_V1_FIXTURE=1 to regenerate testdata/v1")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.coffer")
	v, rk, err := Create(path, []byte("v1 fixture passphrase"), soft.NewNone(), soft.NewCounter(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer rk.Wipe()
	defer v.Close()
	items := []Item{
		{Name: "web", Type: TypePassword, Fields: map[string]string{
			"username": "alice", "url": "https://git.example.test/org", "API key:": "x"},
			Secret: []byte("fixture password")},
		{Name: "deploy", Type: TypeSSHKey, Fields: map[string]string{"public": fixtureSSHPub},
			Policy: Policy{Mode: PolicyGrace, GraceMinutes: 5}, Secret: []byte(fixtureSSHPriv)},
		{Name: "memo", Type: TypeNote, Secret: []byte("fixture memo\nsecond line")},
		{Name: "tok", Type: TypeToken, Fields: map[string]string{
			"url": "https://ci.example.test", "username": "bot"}, Secret: []byte("fixture token")},
	}
	for _, it := range items {
		if err := v.Put(it); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join("testdata", "v1")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"vault.coffer", "counter2.json"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(out, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
