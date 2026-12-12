// No build tag: unlike the rest of machw, the peer-point generator is pure
// Go, so it compiles and is tested on every platform (including Windows).

package machw

import (
	"crypto/ecdh"
	"errors"
	"io"
	"math/big"
)

// P-256 domain parameters (FIPS 186-4 D.1.2.3 / SEC 2 secp256r1):
// y² = x³ − 3x + b over GF(p).
var (
	p256P, _ = new(big.Int).SetString("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
	p256B, _ = new(big.Int).SetString("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
)

// newPeerPoint returns a uniformly chosen P-256 point (65-byte uncompressed
// X9.63) whose discrete logarithm nobody knows, coffer included: x is 32
// random bytes (retried while x ≥ p or x³ − 3x + b is not a square), y is
// a square root of the curve equation with a random parity. No scalar is
// ever generated, so there is nothing to wipe and nothing that, together
// with the public SE key, yields the vault's hw_secret. The result is
// checked by crypto/ecdh (on the curve, not the identity). The values are
// public, so math/big's variable time does not matter here.
func newPeerPoint(rnd io.Reader) ([]byte, error) {
	buf := make([]byte, 33)
	for range 256 { // each try succeeds with probability ~1/2
		if _, err := io.ReadFull(rnd, buf); err != nil {
			return nil, err
		}
		x := new(big.Int).SetBytes(buf[:32])
		if x.Cmp(p256P) >= 0 {
			continue
		}
		// rhs = x³ − 3x + b mod p
		rhs := new(big.Int).Mul(x, x)
		rhs.Mul(rhs, x)
		rhs.Sub(rhs, new(big.Int).Lsh(x, 1))
		rhs.Sub(rhs, x)
		rhs.Add(rhs, p256B)
		rhs.Mod(rhs, p256P)
		y := new(big.Int).ModSqrt(rhs, p256P)
		if y == nil {
			continue
		}
		if y.Bit(0) != uint(buf[32]&1) {
			y.Sub(p256P, y)
		}
		pt := make([]byte, 65)
		pt[0] = 4
		x.FillBytes(pt[1:33])
		y.FillBytes(pt[33:])
		if _, err := ecdh.P256().NewPublicKey(pt); err != nil {
			return nil, err
		}
		return pt, nil
	}
	return nil, errors.New("machw: no P-256 point found (bad randomness source)")
}
