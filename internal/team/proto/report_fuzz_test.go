package proto

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"

	"coffer/internal/team/items"
	"coffer/internal/team/wire"
)

func testBadReport() BadReport {
	return BadReport{TeamID: [16]byte{7}, What: BadRewrap, Group: [16]byte{1}, Rekey: 3, Grant: [16]byte{2},
		Signers: [][32]byte{{1}, {2}}, Note: "does not open"}
}

// FuzzUnmarshalBadReport: a decoded report is canonical (one encoding).
func FuzzUnmarshalBadReport(f *testing.F) {
	wrap := BadReport{TeamID: [16]byte{7}, What: BadWrap, Group: [16]byte{1}, Rekey: 1, Signers: [][32]byte{{3}}}
	for _, s := range [][]byte{testBadReport().Marshal(), wrap.Marshal(), nil} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := UnmarshalBadReport(b)
		if err != nil {
			return
		}
		if !bytes.Equal(r.Marshal(), b) {
			t.Fatal("a decoded report does not re-encode to its bytes")
		}
	})
}

// TestBadReportCodec: the caps (MaxBadSigners is items.MaxShares + 1, the
// largest signed report fits MaxBodyBadReport, TypeReportBad's cap is a
// Blob of it) and the strict decoder's refusals.
func TestBadReportCodec(t *testing.T) {
	if MaxBadSigners != items.MaxShares+1 {
		t.Fatalf("MaxBadSigners %d", MaxBadSigners)
	}
	if n, ok := MaxBody(TypeReportBad); !ok || n != 4+MaxBodyBadReport {
		t.Fatalf("TypeReportBad cap %d %v", n, ok)
	}
	big := testBadReport()
	big.Signers = nil
	for i := range MaxBadSigners {
		big.Signers = append(big.Signers, [32]byte{byte(i + 1), 1})
	}
	big.Note = strings.Repeat("n", MaxBadNote)
	_, priv, _ := ed25519.GenerateKey(nil)
	if n := len(wire.Sign(priv, DomainBadReport, big.Marshal()).Marshal()); n > MaxBodyBadReport {
		t.Fatalf("the largest signed report is %d bytes", n)
	}
	if r, err := UnmarshalBadReport(big.Marshal()); err != nil || len(r.Signers) != MaxBadSigners {
		t.Fatalf("the largest report: %v", err)
	}
	bad := map[string]func(r *BadReport){
		"what 0":            func(r *BadReport) { r.What = 0 },
		"what 3":            func(r *BadReport) { r.What = 3 },
		"no group":          func(r *BadReport) { r.Group = [16]byte{} },
		"re-wrap, no grant": func(r *BadReport) { r.Grant = [16]byte{} },
		"wrap with a grant": func(r *BadReport) { r.What = BadWrap },
		"no signer":         func(r *BadReport) { r.Signers = nil },
		"zero signer":       func(r *BadReport) { r.Signers = [][32]byte{{}} },
		"repeated signer":   func(r *BadReport) { r.Signers = [][32]byte{{1}, {1}} },
		"too many signers":  func(r *BadReport) { r.Signers = append(big.Signers, [32]byte{0xff}) },
		"long note":         func(r *BadReport) { r.Note = strings.Repeat("n", MaxBadNote+1) },
		"control in note":   func(r *BadReport) { r.Note = "a\nb" },
	}
	for name, f := range bad {
		r := testBadReport()
		f(&r)
		if _, err := UnmarshalBadReport(r.Marshal()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	b := testBadReport().Marshal()
	if _, err := UnmarshalBadReport(append(bytes.Clone(b), 0)); err == nil {
		t.Error("trailing byte accepted")
	}
	s := wire.Sign(priv, DomainBadReport, b)
	pub := priv.Public().(ed25519.PublicKey)
	if _, err := VerifyBadReport([16]byte{7}, s, pub); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBadReport([16]byte{8}, s, pub); err == nil {
		t.Error("another team's report verified")
	}
	if _, err := VerifyBadReport([16]byte{7}, wire.Sign(priv, DomainAlert, b), pub); err == nil {
		t.Error("another domain verified")
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := VerifyBadReport([16]byte{7}, s, other); err == nil {
		t.Error("another key verified")
	}
}
