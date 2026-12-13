package totp

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

func TestRFC6238Vectors(t *testing.T) {
	seeds := map[string]string{
		"SHA1":   "12345678901234567890",
		"SHA256": "12345678901234567890123456789012",
		"SHA512": "1234567890123456789012345678901234567890123456789012345678901234",
	}
	times := []int64{59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000}
	want := map[string][]string{
		"SHA1":   {"94287082", "07081804", "14050471", "89005924", "69279037", "65353130"},
		"SHA256": {"46119246", "68084774", "67062674", "91819424", "90698825", "77737706"},
		"SHA512": {"90693936", "25091201", "99943326", "93441116", "38618901", "47863826"},
	}
	for alg, seed := range seeds {
		k := &Key{Secret: []byte(seed), Algorithm: alg, Digits: 8, Period: 30 * time.Second}
		for i, ts := range times {
			got, _ := k.Code(time.Unix(ts, 0))
			if got != want[alg][i] {
				t.Errorf("%s T=%d: %s, want %s", alg, ts, got, want[alg][i])
			}
		}
	}
}

func TestParseOtpauthURI(t *testing.T) {
	const sec = "JBSWY3DPEHPK3PXP"
	k, err := Parse([]byte("otpauth://totp/Example:alice@example.com?secret=" + sec +
		"&issuer=Example&algorithm=sha256&digits=8&period=60&image=http%3A%2F%2Fx"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base32.StdEncoding.DecodeString(sec)
	if string(k.Secret) != string(raw) || k.Algorithm != "SHA256" || k.Digits != 8 || k.Period != 60*time.Second {
		t.Fatalf("parsed %+v", k)
	}
	d, err := Parse([]byte("otpauth://totp/x?secret=" + sec))
	if err != nil || d.Algorithm != "SHA1" || d.Digits != 6 || d.Period != 30*time.Second {
		t.Fatalf("defaults: %+v %v", d, err)
	}
	k.Wipe()
	if k.Secret != nil {
		t.Fatal("Wipe kept the secret")
	}
}

func TestParseLenientBase32(t *testing.T) {
	want, _ := base32.StdEncoding.DecodeString("JBSWY3DPEHPK3PXP")
	for _, in := range []string{"jbsw y3dp ehpk 3pxp", "JBSWY3DP-EHPK-3PXP", "jbswy3dpehpk3pxp", "JBSWY3DPEHPK3PXP====", " JBSWY3DPEHPK3PXP\n"} {
		k, err := Parse([]byte(in))
		if err != nil || string(k.Secret) != string(want) {
			t.Errorf("%q: %v %v", in, k, err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	const sec = "JBSWY3DPEHPK3PXP"
	long := strings.Repeat("A", 210) // 131 bytes
	for name, in := range map[string]string{
		"hotp":          "otpauth://hotp/x?secret=" + sec + "&counter=1",
		"digits 7":      "otpauth://totp/x?secret=" + sec + "&digits=7",
		"period 0":      "otpauth://totp/x?secret=" + sec + "&period=0",
		"period 301":    "otpauth://totp/x?secret=" + sec + "&period=301",
		"algorithm md5": "otpauth://totp/x?secret=" + sec + "&algorithm=MD5",
		"no secret":     "otpauth://totp/x?issuer=a",
		"dup secret":    "otpauth://totp/x?secret=" + sec + "&secret=" + sec,
		"9 bytes":       "JBSWY3DPEHPK3PX", // 15 chars: 9 bytes
		"bad base32":    "JBSWY3DP1HPK3PXP",
		"pad in middle": "JBSWY3DP=EHPK3PXP",
		"too long":      long,
		"empty":         "",
		"other scheme":  "otpauth://foo/x?secret=" + sec,
	} {
		k, err := Parse([]byte(in))
		if err == nil {
			t.Errorf("%s: accepted %+v", name, k)
		} else if strings.Contains(err.Error(), sec) {
			t.Errorf("%s: error leaks the seed: %v", name, err)
		}
	}
}

func TestCodeSecondsLeft(t *testing.T) {
	k := &Key{Secret: []byte("12345678901234567890"), Algorithm: "SHA1", Digits: 6, Period: 30 * time.Second}
	if _, left := k.Code(time.Unix(59, 0)); left != time.Second {
		t.Fatalf("left at 59 = %v", left)
	}
	if _, left := k.Code(time.Unix(60, 0)); left != 30*time.Second {
		t.Fatalf("left at 60 = %v", left)
	}
	if _, left := k.Code(time.Unix(59, 500_000_000)); left != 500*time.Millisecond {
		t.Fatalf("left at 59.5 = %v", left)
	}
}
