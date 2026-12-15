package shamir

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"testing"
)

// prng is a deterministic io.Reader for reproducible tests.
type prng struct{ r *mrand.Rand }

func newPRNG(seed uint64) *prng { return &prng{mrand.New(mrand.NewPCG(seed, seed^0x9e3779b97f4a7c15))} }

func (p *prng) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = byte(p.r.Uint32())
	}
	return len(b), nil
}

func seq(start, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(start + i)
	}
	return b
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func katShares(t *testing.T) [][]byte {
	t.Helper()
	shares, err := Split(seq(0, 32), 3, []byte{1, 2, 3, 4, 5}, bytes.NewReader(seq(0x80, 64)))
	if err != nil {
		t.Fatal(err)
	}
	return shares
}

func TestSplitKAT(t *testing.T) {
	shares := katShares(t)
	if len(shares) != 5 {
		t.Fatalf("got %d shares", len(shares))
	}
	want1 := mustHex(t, "01202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	want4 := mustHex(t, "04d8cdf2e78c99a6b370655a4f24310e1b9386b9acc7d2edf83b2e11046f7a4550")
	if !bytes.Equal(shares[0], want1) {
		t.Errorf("share 1 = %x, want %x", shares[0], want1)
	}
	if !bytes.Equal(shares[3], want4) {
		t.Errorf("share 4 = %x, want %x", shares[3], want4)
	}
	h := sha256.New()
	for i, s := range shares {
		if len(s) != ShareSize || s[0] != byte(i+1) {
			t.Errorf("share %d malformed: len %d x %d", i, len(s), s[0])
		}
		h.Write(s)
	}
	if got, want := hex.EncodeToString(h.Sum(nil)), "b1331519119a5e02f519eef46428e1004ca79a44bbd7da736b4e7645fb84aa85"; got != want {
		t.Errorf("sha256 of shares = %s, want %s", got, want)
	}
}

func TestSplitReadsExactly(t *testing.T) {
	for _, k := range []int{1, 2, 5} {
		r := bytes.NewReader(make([]byte, 1000))
		if _, err := Split(seq(0, 32), k, []byte{1, 2, 3, 4, 5}, r); err != nil {
			t.Fatal(err)
		}
		if used := 1000 - r.Len(); used != (k-1)*32 {
			t.Errorf("k=%d read %d bytes, want %d", k, used, (k-1)*32)
		}
	}
}

func TestLagrangeKAT(t *testing.T) {
	got, err := Lagrange0([]byte{2, 4, 5})
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte{0xd0, 0x03, 0xd2}; !bytes.Equal(got, want) {
		t.Errorf("Lagrange0({2,4,5}) = %x, want %x", got, want)
	}
	got, err = Lagrange0([]byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte{1, 1, 1}; !bytes.Equal(got, want) {
		t.Errorf("Lagrange0({1,2,3}) = %x, want %x", got, want)
	}
	got, err = Lagrange0([]byte{9})
	if err != nil || !bytes.Equal(got, []byte{1}) {
		t.Errorf("Lagrange0({9}) = %x, %v; want 01", got, err)
	}
}

func TestCombineKAT(t *testing.T) {
	shares := katShares(t)
	got, err := Combine([][]byte{shares[1], shares[3], shares[4]})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, seq(0, 32)) {
		t.Errorf("combine = %x, want 00..1f", got)
	}
}

func subsets(n, k int, f func(idx []int)) {
	idx := make([]int, k)
	var rec func(pos, start int)
	rec = func(pos, start int) {
		if pos == k {
			f(idx)
			return
		}
		for i := start; i < n; i++ {
			idx[pos] = i
			rec(pos+1, i+1)
		}
	}
	rec(0, 0)
}

func pick(shares [][]byte, idx []int) [][]byte {
	out := make([][]byte, len(idx))
	for i, j := range idx {
		out[i] = shares[j]
	}
	return out
}

func TestAnyKCombine(t *testing.T) {
	rnd := newPRNG(1)
	secret := make([]byte, SecretSize)
	rnd.Read(secret)
	for n := 1; n <= 6; n++ {
		xs := make([]byte, n)
		for i := range xs {
			xs[i] = byte(10*i + 3)
		}
		for k := 1; k <= n; k++ {
			shares, err := Split(secret, k, xs, rnd)
			if err != nil {
				t.Fatal(err)
			}
			subsets(n, k, func(idx []int) {
				got, err := Combine(pick(shares, idx))
				if err != nil || !bytes.Equal(got, secret) {
					t.Fatalf("n=%d k=%d subset %v: %x, %v", n, k, idx, got, err)
				}
			})
		}
	}
	for _, tc := range []struct {
		n  int
		ks []int
	}{
		{10, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}},
		{255, []int{1, 2, 7, 100, 255}},
	} {
		xs := make([]byte, tc.n)
		for i := range xs {
			xs[i] = byte(i + 1)
		}
		for _, k := range tc.ks {
			shares, err := Split(secret, k, xs, rnd)
			if err != nil {
				t.Fatal(err)
			}
			for trial := 0; trial < 50; trial++ {
				perm := mrand.New(mrand.NewPCG(uint64(trial), uint64(k))).Perm(tc.n)
				got, err := Combine(pick(shares, perm[:k]))
				if err != nil || !bytes.Equal(got, secret) {
					t.Fatalf("n=%d k=%d trial %d: %v", tc.n, k, trial, err)
				}
			}
		}
	}
}

// TestKMinusOneRevealsNothing brute-forces every coefficient vector over one
// secret byte: for each candidate secret byte, every (k-1)-tuple of share
// bytes occurs exactly once.
func TestKMinusOneRevealsNothing(t *testing.T) {
	// k = 2: one share at x = 7.
	for s := 0; s < 256; s++ {
		var count [256]int
		for c1 := 0; c1 < 256; c1++ {
			count[byte(s)^mul(byte(c1), 7)]++
		}
		for y, n := range count {
			if n != 1 {
				t.Fatalf("k=2 secret %#x: share byte %#x occurs %d times", s, y, n)
			}
		}
	}
	// k = 3: shares at x = 7 and x = 200.
	count := make([]uint8, 1<<16)
	for s := 0; s < 256; s++ {
		clear(count)
		for c1 := 0; c1 < 256; c1++ {
			for c2 := 0; c2 < 256; c2++ {
				y7 := byte(s) ^ mul(byte(c1), 7) ^ mul(byte(c2), mul(7, 7))
				y200 := byte(s) ^ mul(byte(c1), 200) ^ mul(byte(c2), mul(200, 200))
				count[int(y7)<<8|int(y200)]++
			}
		}
		for tup, n := range count {
			if n != 1 {
				t.Fatalf("k=3 secret %#x: tuple %#x occurs %d times", s, tup, n)
			}
		}
	}
	// The brute-forced model is what Split computes: byte 0 of the secret
	// with coefficient c at rnd[(c-1)*32].
	secret := make([]byte, SecretSize)
	secret[0] = 0x5a
	rndb := make([]byte, 64)
	rndb[0], rndb[32] = 0x11, 0x22
	shares, err := Split(secret, 3, []byte{7, 200, 9}, bytes.NewReader(rndb))
	if err != nil {
		t.Fatal(err)
	}
	if want := byte(0x5a) ^ mul(0x11, 7) ^ mul(0x22, mul(7, 7)); shares[0][1] != want {
		t.Errorf("Split model mismatch: %#x vs %#x", shares[0][1], want)
	}
	if want := byte(0x5a) ^ mul(0x11, 200) ^ mul(0x22, mul(200, 200)); shares[1][1] != want {
		t.Errorf("Split model mismatch: %#x vs %#x", shares[1][1], want)
	}
}

func TestRedistribution(t *testing.T) {
	rnd := newPRNG(7)
	for kOld := 1; kOld <= 4; kOld++ {
		for kNew := 1; kNew <= 4; kNew++ {
			t.Run(fmt.Sprintf("old%d_new%d", kOld, kNew), func(t *testing.T) {
				secret := make([]byte, SecretSize)
				rnd.Read(secret)
				oldXs := make([]byte, kOld+1)
				for i := range oldXs {
					oldXs[i] = byte(i + 1)
				}
				newXs := make([]byte, kNew+5)
				for i := range newXs {
					newXs[i] = byte(40 + 7*i)
				}
				oldShares, err := Split(secret, kOld, oldXs, rnd)
				if err != nil {
					t.Fatal(err)
				}
				// The last kOld old holders send.
				senders := oldShares[len(oldShares)-kOld:]
				senderXs := make([]byte, kOld)
				for i, s := range senders {
					senderXs[i] = s[0]
				}
				subs := make([][][]byte, kOld) // subs[sender][recipient]
				for i, s := range senders {
					subs[i], err = SubShares(s, kNew, newXs, rnd)
					if err != nil {
						t.Fatal(err)
					}
				}
				newShares := make([][]byte, len(newXs))
				for r := range newXs {
					col := make([][]byte, kOld)
					for i := range senders {
						col[i] = subs[i][r]
					}
					newShares[r], err = CombineSubShares(senderXs, col)
					if err != nil {
						t.Fatal(err)
					}
					if newShares[r][0] != newXs[r] {
						t.Fatalf("new share %d has x %d", r, newShares[r][0])
					}
				}
				// Any kNew new shares combine to the secret.
				subsets(len(newShares), kNew, func(idx []int) {
					got, err := Combine(pick(newShares, idx))
					if err != nil || !bytes.Equal(got, secret) {
						t.Fatalf("new subset %v: %x, %v", idx, got, err)
					}
				})
				if kOld == 1 && kNew == 1 {
					for _, ns := range newShares {
						if !bytes.Equal(ns[1:], secret) {
							t.Fatalf("k=1/1 new y %x, want the secret", ns[1:])
						}
					}
				}
				if kNew >= 2 {
					mixed := append(pick(newShares, seqIdx(kNew-1)), oldShares[0])
					got, err := Combine(mixed)
					if err != nil {
						t.Fatal(err)
					}
					if bytes.Equal(got, secret) {
						t.Error("kNew-1 new shares plus one old share recovered the secret")
					}
				}
				if kOld >= 2 {
					mixed := append(pick(oldShares, seqIdx(kOld-1)), newShares[0])
					got, err := Combine(mixed)
					if err != nil {
						t.Fatal(err)
					}
					if bytes.Equal(got, secret) {
						t.Error("kOld-1 old shares plus one new share recovered the secret")
					}
				}
			})
		}
	}
}

func seqIdx(n int) []int {
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	return idx
}

func TestRefuses(t *testing.T) {
	secret := seq(0, 32)
	rnd := func() io.Reader { return newPRNG(3) }
	cases := []struct {
		name   string
		secret []byte
		k      int
		xs     []byte
		rnd    io.Reader
	}{
		{"zero x", secret, 2, []byte{1, 0, 3}, rnd()},
		{"duplicate x", secret, 2, []byte{1, 2, 1}, rnd()},
		{"k zero", secret, 0, []byte{1, 2, 3}, rnd()},
		{"k negative", secret, -1, []byte{1, 2, 3}, rnd()},
		{"k above n", secret, 4, []byte{1, 2, 3}, rnd()},
		{"no xs", secret, 1, nil, rnd()},
		{"31-byte secret", secret[:31], 2, []byte{1, 2, 3}, rnd()},
		{"33-byte secret", append(append([]byte{}, secret...), 0), 2, []byte{1, 2, 3}, rnd()},
		{"nil rnd", secret, 2, []byte{1, 2, 3}, nil},
	}
	for _, c := range cases {
		out, err := Split(c.secret, c.k, c.xs, c.rnd)
		if !errors.Is(err, ErrParams) || out != nil {
			t.Errorf("%s: got %v, %v; want ErrParams and no shares", c.name, out, err)
		}
	}
	many := make([]byte, 256)
	for i := range many {
		many[i] = byte(i + 1)
	}
	if out, err := Split(secret, 2, many, rnd()); !errors.Is(err, ErrParams) || out != nil {
		t.Errorf("256 xs: got %v, %v", out, err)
	}
	// Short rnd: error and nothing returned.
	out, err := Split(secret, 3, []byte{1, 2, 3}, bytes.NewReader(make([]byte, 63)))
	if !errors.Is(err, ErrParams) || !errors.Is(err, io.ErrUnexpectedEOF) || out != nil {
		t.Errorf("short rnd: got %v, %v", out, err)
	}

	// Combine.
	good := katShares(t)
	bad := []struct {
		name   string
		shares [][]byte
	}{
		{"none", nil},
		{"short share", [][]byte{good[0][:32], good[1]}},
		{"long share", [][]byte{append(append([]byte{}, good[0]...), 0), good[1]}},
		{"zero x", [][]byte{append([]byte{0}, good[0][1:]...), good[1]}},
		{"duplicate x", [][]byte{good[0], good[0]}},
	}
	for _, c := range bad {
		out, err := Combine(c.shares)
		if !errors.Is(err, ErrShares) || out != nil {
			t.Errorf("Combine %s: got %x, %v", c.name, out, err)
		}
	}
	if _, err := Lagrange0(nil); !errors.Is(err, ErrParams) {
		t.Errorf("Lagrange0(nil): %v", err)
	}
	if _, err := Lagrange0([]byte{1, 1}); !errors.Is(err, ErrParams) {
		t.Errorf("Lagrange0 duplicate: %v", err)
	}
	if _, err := Lagrange0([]byte{0, 1}); !errors.Is(err, ErrParams) {
		t.Errorf("Lagrange0 zero: %v", err)
	}

	// SubShares and CombineSubShares.
	if _, err := SubShares(good[0][:32], 2, []byte{1, 2}, rnd()); !errors.Is(err, ErrShares) {
		t.Errorf("SubShares short share: %v", err)
	}
	if _, err := SubShares(good[0], 3, []byte{1, 2}, rnd()); !errors.Is(err, ErrParams) {
		t.Errorf("SubShares k>n: %v", err)
	}
	subA, err := SubShares(good[0], 1, []byte{9, 10}, rnd())
	if err != nil {
		t.Fatal(err)
	}
	subB, err := SubShares(good[1], 1, []byte{9, 10}, rnd())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CombineSubShares([]byte{1, 2}, [][]byte{subA[0], subB[0]}); err != nil {
		t.Fatalf("CombineSubShares good: %v", err)
	}
	for _, c := range []struct {
		name      string
		senderXs  []byte
		subs      [][]byte
		wantError error
	}{
		{"mixed recipient x", []byte{1, 2}, [][]byte{subA[0], subB[1]}, ErrShares},
		{"count mismatch", []byte{1, 2, 3}, [][]byte{subA[0], subB[0]}, ErrShares},
		{"none", nil, nil, ErrShares},
		{"duplicate sender x", []byte{1, 1}, [][]byte{subA[0], subB[0]}, ErrShares},
		{"zero sender x", []byte{0, 2}, [][]byte{subA[0], subB[0]}, ErrShares},
		{"short sub", []byte{1, 2}, [][]byte{subA[0][:32], subB[0]}, ErrShares},
		{"zero recipient x", []byte{1, 2}, [][]byte{append([]byte{0}, subA[0][1:]...), append([]byte{0}, subB[0][1:]...)}, ErrShares},
	} {
		out, err := CombineSubShares(c.senderXs, c.subs)
		if !errors.Is(err, c.wantError) || out != nil {
			t.Errorf("CombineSubShares %s: got %x, %v", c.name, out, err)
		}
	}
}
