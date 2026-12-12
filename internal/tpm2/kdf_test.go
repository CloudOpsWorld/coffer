package tpm2

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Published vectors (testdata/tpm-test-vectors.json): copied from
// github.com/google/go-tpm at commit d88acdb2077207b23d3b5dacc2873169283cf11c,
// tpm2/test/testvectors/{kdfa,kdfe,ecc_labeled_encaps}.json (Apache-2.0).
// go-tpm states they come from github.com/chrisfenner/tpm-test-vectors and
// were validated against the TCG TPM 2.0 Reference Implementation. The
// subset kept is every SHA-256 KDFa/KDFe case (including output lengths
// that are not a multiple of 8 bits) and the restricted P-256 / SHA-256
// "SECRET" cases, which that suite validated with TPM2_StartAuthSession.

type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := hex.DecodeString(s)
	*h = v
	return err
}

type kdfVector struct {
	Name     string
	Key, Z   hexBytes
	Label    string
	ContextU hexBytes
	ContextV hexBytes
	Bits     int
	Result   hexBytes
}

type eccSecretVector struct {
	Name             string
	Label            string
	EphemeralPrivate hexBytes
	PublicKey        hexBytes
	Secret           hexBytes
	Ciphertext       hexBytes
}

type vectorFile struct {
	KDFa      []kdfVector       `json:"kdfa"`
	KDFe      []kdfVector       `json:"kdfe"`
	ECCSecret []eccSecretVector `json:"ecc_secret"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/tpm-test-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.KDFa) < 20 || len(v.KDFe) < 20 || len(v.ECCSecret) < 2 {
		t.Fatalf("vector file too small: %d/%d/%d", len(v.KDFa), len(v.KDFe), len(v.ECCSecret))
	}
	return v
}

func TestKDFaVector(t *testing.T) {
	partial := 0
	for _, tc := range loadVectors(t).KDFa {
		got := KDFa(crypto.SHA256, tc.Key, tc.Label, tc.ContextU, tc.ContextV, tc.Bits)
		if !bytes.Equal(got, tc.Result) {
			t.Errorf("%s: got %x want %x", tc.Name, got, tc.Result)
		}
		if tc.Bits%8 != 0 {
			partial++
		}
	}
	if partial == 0 {
		t.Fatal("no vector exercises a bit length that is not a multiple of 8")
	}
}

func TestKDFeVector(t *testing.T) {
	partial := 0
	for _, tc := range loadVectors(t).KDFe {
		got := KDFe(crypto.SHA256, tc.Z, tc.Label, tc.ContextU, tc.ContextV, tc.Bits)
		if !bytes.Equal(got, tc.Result) {
			t.Errorf("%s: got %x want %x", tc.Name, got, tc.Result)
		}
		if tc.Bits%8 != 0 {
			partial++
		}
	}
	if partial == 0 {
		t.Fatal("no vector exercises a bit length that is not a multiple of 8")
	}
}

func TestKDFBadLength(t *testing.T) {
	if KDFa(crypto.SHA256, []byte{1}, "ATH", nil, nil, 0) != nil || KDFe(crypto.SHA256, []byte{1}, "SECRET", nil, nil, -8) != nil {
		t.Fatal("non-positive bit length must give nil")
	}
}

// TestECCSaltVector checks the StartAuthSession salt path end to end
// against vectors the TCG reference implementation accepted: the salt is
// KDFe(nameAlg, Z, "SECRET", Qe.x, Qs.x, 256) and the encrypted salt is the
// ephemeral point as a TPMS_ECC_POINT.
func TestECCSaltVector(t *testing.T) {
	for _, tc := range loadVectors(t).ECCSecret {
		if tc.Label != "SECRET" {
			t.Fatalf("%s: label %q", tc.Name, tc.Label)
		}
		pub, err := ParsePublic(tc.PublicKey)
		if err != nil {
			t.Fatalf("%s: %v", tc.Name, err)
		}
		eph, err := ecdh.P256().NewPrivateKey(tc.EphemeralPrivate)
		if err != nil {
			t.Fatal(err)
		}
		salt, enc, err := eccSalt(eph, pub)
		if err != nil {
			t.Fatalf("%s: %v", tc.Name, err)
		}
		if !bytes.Equal(salt, tc.Secret) {
			t.Errorf("%s: salt %x want %x", tc.Name, salt, tc.Secret)
		}
		if !bytes.Equal(enc, tc.Ciphertext) {
			t.Errorf("%s: encrypted salt %x want %x", tc.Name, enc, tc.Ciphertext)
		}
	}
}

func TestECCSaltRejectsBadKey(t *testing.T) {
	v := loadVectors(t).ECCSecret[0]
	pub, err := ParsePublic(v.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	eph, _ := ecdh.P256().NewPrivateKey(v.EphemeralPrivate)
	off := pub
	off.Y = append([]byte(nil), pub.Y...)
	off.Y[31] ^= 1 // no longer on the curve
	if _, _, err := eccSalt(eph, off); err == nil {
		t.Fatal("point off the curve accepted")
	}
	other := pub
	other.CurveID = 0x0004 // NIST P-384
	if _, _, err := eccSalt(eph, other); err == nil || !strings.Contains(err.Error(), "P-256") {
		t.Fatalf("non-P-256 salt key: %v", err)
	}
	other = pub
	other.NameAlg = 0x0004 // SHA-1
	if _, _, err := eccSalt(eph, other); err == nil {
		t.Fatal("non-SHA-256 salt key accepted")
	}
}
