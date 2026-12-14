// Package shamir implements Shamir secret sharing over GF(2^8), byte by
// byte, for 32-byte secrets, together with the helpers for Desmedt-Jajodia
// redistribution (a new sharing built from sub-shares of the old one,
// without ever reassembling the secret). It uses the standard library and
// coffer/internal/secmem (to wipe secrets) only.
//
// A share is x || y[32], with x in 1..255. The secret is the value of the
// polynomial at 0; k = 1 is the degree-0 case, where every y equals the
// secret.
package shamir

import (
	"errors"
	"fmt"
	"io"

	"coffer/internal/secmem"
)

const (
	// SecretSize is the size of a shared secret.
	SecretSize = 32
	// ShareSize is the size of a share: x followed by SecretSize bytes.
	ShareSize = 1 + SecretSize
)

var (
	// ErrParams reports invalid split parameters: k, the x-coordinates, the
	// secret length, a nil randomness source, or a randomness source that
	// cannot supply (k-1)*32 bytes (the read error is wrapped as well).
	ErrParams = errors.New("shamir: invalid parameters")
	// ErrShares reports malformed shares: wrong length, zero or duplicate x,
	// or sub-shares that do not belong together.
	ErrShares = errors.New("shamir: invalid shares")
)

// checkXs verifies 1 <= len(xs) <= 255 with distinct, non-zero entries.
func checkXs(xs []byte) bool {
	if len(xs) == 0 || len(xs) > 255 {
		return false
	}
	var seen [256]bool
	for _, x := range xs {
		if x == 0 || seen[x] {
			return false
		}
		seen[x] = true
	}
	return true
}

// Split shares secret among the points xs with threshold k. It reads
// exactly (k-1)*32 bytes from rnd; coefficient c (1..k-1) of secret byte j
// is rnd[(c-1)*32+j]. It returns one share per x, in the order of xs. The
// caller wipes the shares.
func Split(secret []byte, k int, xs []byte, rnd io.Reader) ([][]byte, error) {
	if len(secret) != SecretSize || k < 1 || k > len(xs) || !checkXs(xs) || rnd == nil {
		return nil, ErrParams
	}
	coef := make([]byte, (k-1)*SecretSize)
	defer secmem.Wipe(coef)
	if _, err := io.ReadFull(rnd, coef); err != nil {
		return nil, fmt.Errorf("%w: reading randomness: %w", ErrParams, err)
	}
	shares := make([][]byte, len(xs))
	for i, x := range xs {
		s := make([]byte, ShareSize)
		s[0] = x
		for j := 0; j < SecretSize; j++ {
			// Horner: ((c[k-1]*x + c[k-2])*x + ... + c[1])*x + secret.
			var acc byte
			for c := k - 1; c >= 1; c-- {
				acc = mul(acc, x) ^ coef[(c-1)*SecretSize+j]
			}
			s[1+j] = mul(acc, x) ^ secret[j]
		}
		shares[i] = s
	}
	return shares, nil
}

// Lagrange0 returns the Lagrange coefficients lambda_i for interpolation at
// 0 over the points xs: lambda_i = prod_{j!=i} x_j / (x_i + x_j). The xs
// are public, so the inverse runs on public differences only.
func Lagrange0(xs []byte) ([]byte, error) {
	if !checkXs(xs) {
		return nil, ErrParams
	}
	out := make([]byte, len(xs))
	for i, xi := range xs {
		num, den := byte(1), byte(1)
		for j, xj := range xs {
			if j == i {
				continue
			}
			num = mul(num, xj)
			den = mul(den, xi^xj)
		}
		out[i] = mul(num, inv(den))
	}
	return out, nil
}

// checkShares verifies each share is ShareSize bytes and returns the x's.
func checkShares(shares [][]byte) ([]byte, error) {
	if len(shares) == 0 || len(shares) > 255 {
		return nil, ErrShares
	}
	xs := make([]byte, len(shares))
	for i, s := range shares {
		if len(s) != ShareSize {
			return nil, ErrShares
		}
		xs[i] = s[0]
	}
	if !checkXs(xs) {
		return nil, ErrShares
	}
	return xs, nil
}

// lincomb returns sum_i lambda_i * shares[i].y.
func lincomb(lambda []byte, shares [][]byte) []byte {
	y := make([]byte, SecretSize)
	for i, s := range shares {
		for j := 0; j < SecretSize; j++ {
			y[j] ^= mul(lambda[i], s[1+j])
		}
	}
	return y
}

// Combine interpolates the shares at 0 and returns the 32-byte secret,
// which the caller wipes. It does not know k: fewer shares than the
// threshold return a wrong value, not an error.
func Combine(shares [][]byte) ([]byte, error) {
	xs, err := checkShares(shares)
	if err != nil {
		return nil, err
	}
	lambda, err := Lagrange0(xs)
	if err != nil {
		return nil, ErrShares
	}
	defer secmem.Wipe(lambda)
	return lincomb(lambda, shares), nil
}

// SubShares splits the y of share among newXs with threshold k. The old
// holder sends the result's i-th element to the new holder at newXs[i].
// The caller wipes the sub-shares.
func SubShares(share []byte, k int, newXs []byte, rnd io.Reader) ([][]byte, error) {
	if len(share) != ShareSize {
		return nil, ErrShares
	}
	return Split(share[1:], k, newXs, rnd)
}

// CombineSubShares builds one new holder's share from the sub-shares of the
// old holders at senderXs. subs[i] is sender i's sub-share for this
// recipient. The result is x || sum_i lambda_i(senderXs) * y_i, with x the
// recipient's x. The caller wipes it.
func CombineSubShares(senderXs []byte, subs [][]byte) ([]byte, error) {
	if len(subs) != len(senderXs) || !checkXs(senderXs) {
		return nil, ErrShares
	}
	for _, s := range subs {
		if len(s) != ShareSize || s[0] == 0 || s[0] != subs[0][0] {
			return nil, ErrShares
		}
	}
	lambda, err := Lagrange0(senderXs)
	if err != nil {
		return nil, ErrShares
	}
	defer secmem.Wipe(lambda)
	out := make([]byte, ShareSize)
	out[0] = subs[0][0]
	y := lincomb(lambda, subs)
	copy(out[1:], y)
	secmem.Wipe(y)
	return out, nil
}
