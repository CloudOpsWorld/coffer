// Package totp parses TOTP seeds (RFC 6238; the otpauth Key Uri Format or a
// bare base32 secret) and generates codes. Errors never contain the seed.
package totp

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"strconv"
	"time"

	"coffer/internal/secmem"
)

// Limits on the decoded secret, in bytes.
const (
	MinSecret = 10
	MaxSecret = 128
)

// Key is a parsed TOTP seed.
type Key struct {
	Secret    []byte
	Algorithm string // "SHA1", "SHA256" or "SHA512"
	Digits    int    // 6 or 8
	Period    time.Duration
}

const uriPrefix = "otpauth://"

var (
	errBase32  = errors.New("totp: secret is not valid base32")
	errSize    = errors.New("totp: secret must be 10 to 128 bytes")
	errNoKey   = errors.New("totp: no secret")
	errDup     = errors.New("totp: parameter given twice")
	errType    = errors.New("totp: only otpauth://totp is supported")
	errAlg     = errors.New("totp: algorithm must be SHA1, SHA256 or SHA512")
	errDigits  = errors.New("totp: digits must be 6 or 8")
	errPeriod  = errors.New("totp: period must be 1 to 300 seconds")
	errMissing = errors.New("totp: empty seed")
)

// Parse reads an otpauth://totp/...?secret=&algorithm=&digits=&period= URI
// or a bare base32 secret. The seed is never copied into a string; the
// caller wipes the result with Wipe.
func Parse(b []byte) (*Key, error) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil, errMissing
	}
	k := &Key{Algorithm: "SHA1", Digits: 6, Period: 30 * time.Second}
	var secret []byte
	if len(b) >= len(uriPrefix) && bytes.EqualFold(b[:len(uriPrefix)], []byte(uriPrefix)) {
		var err error
		if secret, err = k.parseURI(b[len(uriPrefix):]); err != nil {
			return nil, err
		}
	} else {
		secret = b
	}
	dec, err := decodeBase32(secret)
	if err != nil {
		return nil, err
	}
	if len(dec) < MinSecret || len(dec) > MaxSecret {
		secmem.Wipe(dec)
		return nil, errSize
	}
	k.Secret = dec
	return k, nil
}

// parseURI reads the part after "otpauth://": it sets k's parameters and
// returns the (aliased) secret parameter.
func (k *Key) parseURI(rest []byte) ([]byte, error) {
	head, query, _ := bytes.Cut(rest, []byte("?"))
	typ, _, _ := bytes.Cut(head, []byte("/"))
	if !bytes.EqualFold(typ, []byte("totp")) {
		return nil, errType
	}
	var secret []byte
	var seenSecret, seenAlg, seenDigits, seenPeriod bool
	for _, kv := range bytes.Split(query, []byte("&")) {
		name, val, _ := bytes.Cut(kv, []byte("="))
		switch {
		case bytes.EqualFold(name, []byte("secret")):
			if seenSecret {
				return nil, errDup
			}
			seenSecret, secret = true, val
		case bytes.EqualFold(name, []byte("algorithm")):
			if seenAlg {
				return nil, errDup
			}
			seenAlg = true
			switch alg := string(bytes.ToUpper(val)); alg {
			case "SHA1", "SHA256", "SHA512":
				k.Algorithm = alg
			default:
				return nil, errAlg
			}
		case bytes.EqualFold(name, []byte("digits")):
			if seenDigits {
				return nil, errDup
			}
			seenDigits = true
			if n, err := strconv.Atoi(string(val)); err != nil || n != 6 && n != 8 {
				return nil, errDigits
			} else {
				k.Digits = n
			}
		case bytes.EqualFold(name, []byte("period")):
			if seenPeriod {
				return nil, errDup
			}
			seenPeriod = true
			if n, err := strconv.Atoi(string(val)); err != nil || n < 1 || n > 300 {
				return nil, errPeriod
			} else {
				k.Period = time.Duration(n) * time.Second
			}
		}
	}
	if len(secret) == 0 {
		return nil, errNoKey
	}
	return secret, nil
}

// decodeBase32 decodes RFC 4648 base32, case-insensitively, ignoring
// spaces, tabs, CR, LF and '-', with optional trailing '=' padding.
// Trailing bits that do not make a whole byte are dropped.
func decodeBase32(in []byte) ([]byte, error) {
	out := make([]byte, 0, len(in)*5/8+1)
	var acc uint32
	var bits uint
	chars, pad := 0, 0
	for _, c := range in {
		switch {
		case c == ' ' || c == '-' || c == '\t' || c == '\r' || c == '\n':
			continue
		case c == '=':
			pad++
			continue
		case pad > 0:
			secmem.Wipe(out)
			return nil, errBase32 // data after padding
		}
		var v byte
		switch {
		case c >= 'A' && c <= 'Z':
			v = c - 'A'
		case c >= 'a' && c <= 'z':
			v = c - 'a'
		case c >= '2' && c <= '7':
			v = c - '2' + 26
		default:
			secmem.Wipe(out)
			return nil, errBase32
		}
		chars++
		acc = acc<<5 | uint32(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
			acc &= 1<<bits - 1
		}
	}
	// A valid length leaves fewer than 5 spare bits (1, 3, 6 characters
	// mod 8 cannot come from whole bytes).
	if pad > 6 || bits >= 5 || chars == 0 {
		secmem.Wipe(out)
		return nil, errBase32
	}
	return out, nil
}

func (k *Key) newHash() func() hash.Hash {
	switch k.Algorithm {
	case "SHA256":
		return sha256.New
	case "SHA512":
		return sha512.New
	}
	return sha1.New
}

// Code returns the code valid at t and the time left until it changes.
func (k *Key) Code(t time.Time) (string, time.Duration) {
	b, left := k.CodeBytes(t)
	return string(b), left
}

// CodeBytes is Code with the code in a buffer the caller can wipe.
func (k *Key) CodeBytes(t time.Time) ([]byte, time.Duration) {
	// Seconds and nanoseconds apart: UnixNano overflows after the year 2262
	// (RFC 6238 lists T=20000000000).
	sec, nsec := t.Unix(), int64(t.Nanosecond())
	if sec < 0 {
		sec, nsec = 0, 0
	}
	ps := int64(k.Period / time.Second)
	if ps < 1 {
		ps = 30
	}
	counter := uint64(sec / ps)
	left := time.Duration(ps)*time.Second - time.Duration(sec%ps)*time.Second - time.Duration(nsec)

	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(k.newHash(), k.Secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	secmem.Wipe(sum)

	mod := uint32(1_000_000)
	if k.Digits == 8 {
		mod = 100_000_000
	}
	n %= mod
	out := make([]byte, k.Digits)
	for i := k.Digits - 1; i >= 0; i-- {
		out[i] = byte('0' + n%10)
		n /= 10
	}
	return out, left
}

// Wipe zeroes the secret.
func (k *Key) Wipe() {
	secmem.Wipe(k.Secret)
	k.Secret = nil
}
