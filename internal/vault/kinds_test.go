package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestValidateValue(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	sshPub := bytes.TrimSpace(ssh.MarshalAuthorizedKey(sp))
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})

	tests := []struct {
		name string
		kind FieldKind
		v    string
		file string
		ok   bool
	}{
		{"text ok", KindText, "one line", "", true},
		{"text newline", KindText, "a\nb", "", false},
		{"text empty", KindText, "", "", false},
		{"multiline ok", KindMultiline, "a\nb", "", true},
		{"multiline empty", KindMultiline, "", "", false},
		{"password ok", KindPassword, "p@ss word", "", true},
		{"password empty", KindPassword, "", "", false},
		{"url ok", KindURL, "https://h.example/p", "", true},
		{"url no scheme", KindURL, "h.example", "", false},
		{"url empty", KindURL, "", "", false},
		{"email ok", KindEmail, "a@b.example", "", true},
		{"email display name", KindEmail, "A <a@b.example>", "", false},
		{"email empty", KindEmail, "", "", false},
		{"card ok", KindCardNumber, "4111 1111 1111 1111", "", true},
		{"card dashes ok", KindCardNumber, "4111-1111-1111-1111", "", true},
		{"card luhn", KindCardNumber, "4111111111111112", "", false},
		{"card short", KindCardNumber, "4111111", "", false},
		{"card letters", KindCardNumber, "4111 1111 1111 111a", "", false},
		{"card empty", KindCardNumber, "", "", false},
		{"expiry ok", KindExpiry, "12/25", "", true},
		{"expiry month 13", KindExpiry, "13/25", "", false},
		{"expiry 1 digit", KindExpiry, "1/25", "", false},
		{"expiry month 00", KindExpiry, "00/25", "", false},
		{"expiry empty", KindExpiry, "", "", false},
		{"date ok", KindDate, "2026-02-28", "", true},
		{"date impossible", KindDate, "2026-02-30", "", false},
		{"date empty", KindDate, "", "", false},
		{"pin ok", KindPIN, "0042", "", true},
		{"pin letter", KindPIN, "12a", "", false},
		{"pin too long", KindPIN, strings.Repeat("1", 17), "", false},
		{"pin empty", KindPIN, "", "", false},
		{"ssh pub ok", KindSSHPublicKey, string(sshPub), "", true},
		{"ssh pub garbage", KindSSHPublicKey, "ssh-ed25519 garbage", "", false},
		{"ssh pub empty", KindSSHPublicKey, "", "", false},
		{"ssh priv ok", KindSSHPrivateKey, string(privPEM), "", true},
		{"ssh priv not pem", KindSSHPrivateKey, "nope", "", false},
		{"ssh priv cert", KindSSHPrivateKey, string(certPEM), "", false},
		{"ssh priv empty", KindSSHPrivateKey, "", "", false},
		{"pem ok", KindPEM, string(certPEM), "", true},
		{"pem none", KindPEM, "no block here", "", false},
		{"pem empty", KindPEM, "", "", false},
		{"totp ok", KindTOTP, "JBSWY3DPEHPK3PXP", "", true},
		{"totp newline", KindTOTP, "a\nb", "", false},
		{"totp empty", KindTOTP, "", "", false},
		{"totp uri ok", KindTOTP, "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8", "", true},
		{"totp spaced lower", KindTOTP, "jbsw y3dp ehpk 3pxp", "", true},
		{"totp hotp", KindTOTP, "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP", "", false},
		{"totp digits 7", KindTOTP, "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=7", "", false},
		{"totp too short", KindTOTP, "JBSWY3DP", "", false},
		{"totp not base32", KindTOTP, "hello world 1!", "", false},
		{"file ok", KindFile, "bytes\x00\xff", "scan.pdf", true},
		{"file no name", KindFile, "x", "", false},
		{"file slash", KindFile, "x", "a/b", false},
		{"file backslash", KindFile, "x", "a\\b", false},
		{"file long name", KindFile, "x", strings.Repeat("a", 256), false},
		{"file empty", KindFile, "", "a.txt", false},
		{"unknown kind", FieldKind("x"), "x", "", false},
	}
	for _, tc := range tests {
		err := ValidateValue(tc.kind, []byte(tc.v), tc.file)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestValueLimits(t *testing.T) {
	if err := ValidateValue(KindText, bytes.Repeat([]byte("a"), MaxFieldValue), ""); err != nil {
		t.Errorf("64 KiB text refused: %v", err)
	}
	if err := ValidateValue(KindText, bytes.Repeat([]byte("a"), MaxFieldValue+1), ""); err == nil {
		t.Error("64 KiB+1 text accepted")
	}
	if err := ValidateValue(KindFile, make([]byte, MaxFileValue), "f.bin"); err != nil {
		t.Errorf("1 MiB file refused: %v", err)
	}
	if err := ValidateValue(KindFile, make([]byte, MaxFileValue+1), "f.bin"); err == nil {
		t.Error("1 MiB+1 file accepted")
	}
}
