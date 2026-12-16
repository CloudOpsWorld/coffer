package identity

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
)

func newID(t *testing.T, b byte) *Identity {
	t.Helper()
	id, err := New([16]byte{b})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSealOpenRoundTrip(t *testing.T) {
	id := newID(t, 1)
	sealed, err := SealTo(id.Public().Enc, "info-a", []byte("hello team"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := id.Open("info-a", sealed)
	if err != nil || string(got) != "hello team" {
		t.Fatalf("open: %q %v", got, err)
	}
	sealed2, _ := SealTo(id.Public().Enc, "info-a", []byte("hello team"))
	if bytes.Equal(sealed, sealed2) {
		t.Fatal("sealing is deterministic")
	}
}

func TestOpenWrongRecipient(t *testing.T) {
	a, b := newID(t, 1), newID(t, 2)
	sealed, _ := SealTo(a.Public().Enc, "i", []byte("x"))
	if _, err := b.Open("i", sealed); err == nil {
		t.Fatal("another recipient opened it")
	}
}

func TestOpenWrongInfo(t *testing.T) {
	id := newID(t, 1)
	sealed, _ := SealTo(id.Public().Enc, "i", []byte("x"))
	if _, err := id.Open("j", sealed); err == nil {
		t.Fatal("wrong info opened it")
	}
}

func TestOpenTamperAndShort(t *testing.T) {
	id := newID(t, 1)
	sealed, _ := SealTo(id.Public().Enc, "i", []byte("x"))
	for i := range sealed {
		c := append([]byte(nil), sealed...)
		c[i] ^= 1
		if _, err := id.Open("i", c); err == nil {
			t.Fatalf("flip at %d opened", i)
		}
	}
	for _, n := range []int{0, 1, 1100, 1120, len(sealed) - 1} {
		if _, err := id.Open("i", sealed[:n]); err == nil {
			t.Fatalf("truncated to %d opened", n)
		}
	}
	if _, err := SealTo([]byte("short"), "i", nil); err == nil {
		t.Fatal("bad recipient key accepted")
	}
}

func TestFingerprintStable(t *testing.T) {
	id := newID(t, 1)
	p := id.Public()
	f1, f2 := Fingerprint(id.TeamID, p), Fingerprint(id.TeamID, p)
	if f1 != f2 {
		t.Fatal("unstable")
	}
	parts := strings.Split(f1, "-")
	if len(parts) != 4 {
		t.Fatalf("format %q", f1)
	}
	for _, g := range parts {
		if len(g) != 8 {
			t.Fatalf("group %q", g)
		}
	}
	q := Public{Sign: append(ed25519.PublicKey(nil), p.Sign...), Enc: p.Enc}
	q.Sign[0] ^= 1
	if Fingerprint(id.TeamID, q) == f1 {
		t.Fatal("sign-key bit flip kept fingerprint")
	}
	r := Public{Sign: p.Sign, Enc: append([]byte(nil), p.Enc...)}
	r.Enc[5] ^= 1
	if Fingerprint(id.TeamID, r) == f1 {
		t.Fatal("enc-key bit flip kept fingerprint")
	}
	if Fingerprint([16]byte{9}, p) == f1 {
		t.Fatal("team id not bound")
	}
}

func TestPublicMarshalRoundTrip(t *testing.T) {
	p := newID(t, 1).Public()
	got, err := UnmarshalPublic(p.Marshal())
	if err != nil || !bytes.Equal(got.Sign, p.Sign) || !bytes.Equal(got.Enc, p.Enc) {
		t.Fatalf("round trip: %v", err)
	}
	m := p.Marshal()
	if _, err := UnmarshalPublic(append(m, 0)); err == nil {
		t.Fatal("trailing accepted")
	}
	if _, err := UnmarshalPublic(m[:len(m)-1]); err == nil {
		t.Fatal("truncated accepted")
	}
	if _, err := UnmarshalPublic(nil); err == nil {
		t.Fatal("empty accepted")
	}
}

func TestSelfCertKey(t *testing.T) {
	id := newID(t, 1)
	der, err := SelfCertDER(id.Sign)
	if err != nil {
		t.Fatal(err)
	}
	k, err := CertKey(der)
	if err != nil || !k.Equal(id.Sign.Public()) {
		t.Fatalf("CertKey: %v", err)
	}
	if _, err := CertKey([]byte("junk")); err == nil {
		t.Fatal("junk accepted")
	}
}

func TestWipe(t *testing.T) {
	id := newID(t, 1)
	sealed, err := SealTo(id.Public().Enc, "i", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := id.Open("i", sealed); err != nil {
		t.Fatalf("open before Wipe: %v", err)
	}
	sign, seed := id.Sign, id.EncSeed
	id.Wipe()
	for _, b := range [][]byte{sign, seed} {
		for _, x := range b {
			if x != 0 {
				t.Fatal("private byte left after Wipe")
			}
		}
	}
	(*Identity)(nil).Wipe()
	if _, err := id.Open("i", sealed); err == nil {
		t.Fatal("wiped identity opened")
	}
}

func TestUnmarshalPublicRefusesWeakSignKey(t *testing.T) {
	p := newID(t, 1).Public()
	identityPoint := make([]byte, 32)
	identityPoint[0] = 1
	nonCanonical := bytes.Repeat([]byte{0xff}, 32)
	nonCanonical[0], nonCanonical[31] = 0xee, 0x7f // y = p + 1
	for _, k := range [][]byte{identityPoint, make([]byte, 32), nonCanonical} {
		q := Public{Sign: k, Enc: p.Enc}
		if q.Valid() {
			t.Errorf("Valid accepted weak key %x", k)
		}
		if _, err := UnmarshalPublic(q.Marshal()); err == nil {
			t.Errorf("UnmarshalPublic accepted weak key %x", k)
		}
	}
}

// TestOpenSeed: OpenSeed with an identity's seed is Open; another seed
// cannot open it.
func TestOpenSeed(t *testing.T) {
	id := newID(t, 1)
	sealed, err := SealTo(id.Public().Enc, "info-s", []byte("seeded"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := id.Open("info-s", sealed)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenSeed(id.EncSeed, "info-s", sealed)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("OpenSeed: %q %v, want %q", got, err, want)
	}
	other := newID(t, 2)
	if _, err := OpenSeed(other.EncSeed, "info-s", sealed); !errors.Is(err, ErrOpen) {
		t.Fatalf("wrong seed: %v, want ErrOpen", err)
	}
	if _, err := OpenSeed(id.EncSeed[:31], "info-s", sealed); err == nil {
		t.Fatal("a 31-byte seed opened")
	}
	if _, err := OpenSeed(nil, "info-s", sealed); err == nil {
		t.Fatal("a nil seed opened")
	}
	if len(sealed) != SealOverhead+len("seeded") {
		t.Fatalf("sealed %d bytes, SealOverhead says %d", len(sealed), SealOverhead+len("seeded"))
	}
	if _, err := OpenSeed(id.EncSeed, "info-s", sealed[:10]); !errors.Is(err, ErrOpen) {
		t.Fatalf("short: %v, want ErrOpen", err)
	}
}
