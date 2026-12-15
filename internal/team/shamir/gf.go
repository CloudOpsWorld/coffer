package shamir

// GF(2^8) over the AES polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).
//
// Both functions run on secret bytes. They contain no branch, no table
// lookup and no loop whose bound depends on a value; TestGFNoSecretBranches
// checks this by parsing this file.

// mul returns a*b in GF(2^8): Russian-peasant multiplication with an xtime
// step, selecting by masks instead of branches.
func mul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		p ^= a & -(b & 1)
		hi := a >> 7
		a = a<<1 ^ 0x1b&-hi
		b >>= 1
	}
	return p
}

// inv returns a^254 = a^-1 for a != 0, and 0 for a == 0. The exponent chain
// is fixed: six rounds of r = r^2 * a take a to a^127, and one more
// squaring gives a^254.
func inv(a byte) byte {
	r := a
	for i := 0; i < 6; i++ {
		r = mul(mul(r, r), a)
	}
	return mul(r, r)
}
