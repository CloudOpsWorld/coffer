package sym

import (
	"bytes"
	"errors"
	"testing"
)

func testKey() []byte { return bytes.Repeat([]byte{7}, 32) }

func TestSealOpenRoundTrip(t *testing.T) {
	pt := []byte("hunter2 and friends")
	aad := []byte("header")
	sealed, err := Seal(testKey(), pt, aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, pt) {
		t.Fatal("plaintext visible in sealed output")
	}
	got, err := Open(testKey(), sealed, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("got %q want %q", got, pt)
	}
	// empty plaintext and nil aad
	sealed, err = Seal(testKey(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err = Open(testKey(), sealed, nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty round trip: %v %q", err, got)
	}
}

func TestSealBadKeyLength(t *testing.T) {
	if _, err := Seal(make([]byte, 16), []byte("x"), nil); err == nil {
		t.Fatal("expected error for 16-byte key")
	}
	if _, err := Open(make([]byte, 16), make([]byte, 64), nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("Open with bad key length: %v", err)
	}
}

func TestOpenWrongAADFails(t *testing.T) {
	sealed, _ := Seal(testKey(), []byte("secret"), []byte("aad1"))
	if _, err := Open(testKey(), sealed, []byte("aad2")); !errors.Is(err, ErrAuth) {
		t.Fatalf("got %v want ErrAuth", err)
	}
}

func TestOpenWrongKeyFails(t *testing.T) {
	sealed, _ := Seal(testKey(), []byte("secret"), nil)
	other := bytes.Repeat([]byte{8}, 32)
	if _, err := Open(other, sealed, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("got %v want ErrAuth", err)
	}
}

func TestOpenFlippedBitFails(t *testing.T) {
	sealed, _ := Seal(testKey(), []byte("secret"), nil)
	for i := range sealed {
		c := append([]byte(nil), sealed...)
		c[i] ^= 1
		if _, err := Open(testKey(), c, nil); !errors.Is(err, ErrAuth) {
			t.Fatalf("byte %d: got %v want ErrAuth", i, err)
		}
	}
}

func TestOpenShortInputFails(t *testing.T) {
	for n := 0; n < 12+16; n++ {
		if _, err := Open(testKey(), make([]byte, n), nil); !errors.Is(err, ErrAuth) {
			t.Fatalf("len %d: got %v want ErrAuth", n, err)
		}
	}
	if _, err := Open(testKey(), nil, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("nil: got %v", err)
	}
}

func TestSealNonceUnique(t *testing.T) {
	a, _ := Seal(testKey(), []byte("same"), nil)
	b, _ := Seal(testKey(), []byte("same"), nil)
	if bytes.Equal(a, b) {
		t.Fatal("two seals identical")
	}
	if bytes.Equal(a[:12], b[:12]) {
		t.Fatal("nonce reused")
	}
}
