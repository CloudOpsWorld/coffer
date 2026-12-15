package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/mail"
	"net/url"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/crypto/ssh"

	"coffer/internal/secmem"
	"coffer/internal/totp"
)

// FieldKind says how a field's value is validated and presented.
type FieldKind string

const (
	KindText          FieldKind = "text"
	KindMultiline     FieldKind = "multiline"
	KindURL           FieldKind = "url"
	KindEmail         FieldKind = "email"
	KindPassword      FieldKind = "password"
	KindTOTP          FieldKind = "totp"
	KindSSHPrivateKey FieldKind = "ssh-private-key"
	KindSSHPublicKey  FieldKind = "ssh-public-key"
	KindPEM           FieldKind = "pem"
	KindCardNumber    FieldKind = "card-number"
	KindExpiry        FieldKind = "expiry"
	KindPIN           FieldKind = "pin"
	KindDate          FieldKind = "date"
	KindFile          FieldKind = "file"
	// KindPGPPrivateKey and KindPGPPublicKey are ASCII-armored OpenPGP
	// key blocks (later additions; stored ids, never changed).
	KindPGPPrivateKey FieldKind = "pgp-private-key"
	KindPGPPublicKey  FieldKind = "pgp-public-key"
)

// Kinds returns every known kind, in a fixed order (for help text).
func Kinds() []FieldKind {
	return []FieldKind{KindText, KindMultiline, KindURL, KindEmail, KindPassword, KindTOTP,
		KindSSHPrivateKey, KindSSHPublicKey, KindPEM, KindPGPPrivateKey, KindPGPPublicKey,
		KindCardNumber, KindExpiry, KindPIN, KindDate, KindFile}
}

// Valid reports whether k is a known kind.
func (k FieldKind) Valid() bool {
	switch k {
	case KindText, KindMultiline, KindURL, KindEmail, KindPassword, KindTOTP,
		KindSSHPrivateKey, KindSSHPublicKey, KindPEM, KindCardNumber, KindExpiry,
		KindPIN, KindDate, KindFile, KindPGPPrivateKey, KindPGPPublicKey:
		return true
	}
	return false
}

// Level is a field's protection level.
type Level string

const (
	LevelPlain  Level = "plain"
	LevelSecret Level = "secret"
	LevelLocked Level = "locked"
)

// Valid reports whether l is a known level.
func (l Level) Valid() bool {
	switch l {
	case LevelPlain, LevelSecret, LevelLocked:
		return true
	}
	return false
}

// Rank orders levels: plain 0 < secret 1 < locked 2. Unknown levels rank -1.
func (l Level) Rank() int {
	switch l {
	case LevelPlain:
		return 0
	case LevelSecret:
		return 1
	case LevelLocked:
		return 2
	}
	return -1
}

var errValue = errors.New("vault: invalid field value")

func oneLine(v []byte) bool { return !bytes.ContainsAny(v, "\r\n") }

// ValidateValue checks v against kind k. fileName is used only for KindFile.
// Errors never include the value.
func ValidateValue(k FieldKind, v []byte, fileName string) error {
	if !k.Valid() {
		return errors.New("vault: unknown field kind")
	}
	if len(v) == 0 {
		return errors.New("vault: empty field value")
	}
	limit := MaxFieldValue
	if k == KindFile {
		limit = MaxFileValue
	}
	if len(v) > limit {
		return errors.New("vault: field value too large")
	}
	switch k {
	case KindText:
		if !oneLine(v) {
			return errors.New("vault: value must be a single line")
		}
	case KindTOTP:
		if !oneLine(v) {
			return errors.New("vault: value must be a single line")
		}
		k, err := totp.Parse(v)
		if err != nil {
			return errors.New("vault: not a TOTP seed (base32 or otpauth://totp URI): " + strings.TrimPrefix(err.Error(), "totp: "))
		}
		k.Wipe()
	case KindMultiline, KindPassword:
	case KindURL:
		// Parsed through an alias of v, not a string copy (the value may be
		// a secret); what the parser allocates itself cannot be wiped
		// (known-limitations §6).
		u, err := url.Parse(alias(v))
		if err != nil || !oneLine(v) || u.Scheme == "" || u.Host == "" {
			return errors.New("vault: value is not a URL with scheme and host")
		}
	case KindEmail:
		a, err := mail.ParseAddress(alias(v)) // as for KindURL
		if err != nil || a.Name != "" || a.Address != alias(v) {
			return errors.New("vault: value is not a bare email address")
		}
	case KindCardNumber:
		if !validCardNumber(v) {
			return errors.New("vault: not a valid card number")
		}
	case KindExpiry:
		if len(v) != 5 || v[2] != '/' || !digits(v[:2]) || !digits(v[3:]) || v[0:2][0] > '1' ||
			(v[0] == '0' && v[1] == '0') || (v[0] == '1' && v[1] > '2') {
			return errors.New("vault: expiry must be MM/YY")
		}
	case KindDate:
		if !validDate(v) {
			return errors.New("vault: date must be YYYY-MM-DD")
		}
	case KindPIN:
		if len(v) > 16 || !digits(v) {
			return errors.New("vault: PIN must be 1-16 digits")
		}
	case KindSSHPublicKey:
		line := bytes.TrimRight(v, "\r\n")
		if !oneLine(line) {
			return errors.New("vault: value must be a single line")
		}
		if _, _, _, rest, err := ssh.ParseAuthorizedKey(line); err != nil || len(bytes.TrimSpace(rest)) != 0 {
			return errors.New("vault: not an SSH public key")
		}
	case KindSSHPrivateKey:
		// pem.Decode returns the decoded key in a fresh buffer: wipe it.
		b, _ := pem.Decode(v)
		if b == nil || !strings.HasSuffix(b.Type, "PRIVATE KEY") {
			if b != nil {
				secmem.Wipe(b.Bytes)
			}
			return errors.New("vault: not a PEM private key")
		}
		secmem.Wipe(b.Bytes)
	case KindPEM:
		b, _ := pem.Decode(v)
		if b == nil {
			return errors.New("vault: not a PEM block")
		}
		secmem.Wipe(b.Bytes)
	case KindPGPPrivateKey:
		if !validArmor(v, "PGP PRIVATE KEY BLOCK", tagSecretKey) {
			return errors.New("vault: not an ASCII-armored OpenPGP private key block")
		}
	case KindPGPPublicKey:
		if !validArmor(v, "PGP PUBLIC KEY BLOCK", tagPublicKey) {
			return errors.New("vault: not an ASCII-armored OpenPGP public key block")
		}
	case KindFile:
		if fileName == "" || len(fileName) > MaxFileName || strings.ContainsAny(fileName, "/\\") ||
			strings.ContainsAny(fileName, "\x00\r\n") {
			return errors.New("vault: invalid file name")
		}
	}
	return nil
}

// validArmor reports whether v is exactly one ASCII-armored OpenPGP block
// labelled label (RFC 9580 §6.2): its BEGIN line, optional "Key: value"
// armor headers ended by a blank line (the blank line may be missing when
// there are no headers), base64 data whose first packet has tag wantTag,
// an optional checksum line starting with "=" (ignored whatever it holds:
// RFC 9580 §6.1 says a decoder must not reject data because the CRC24 is
// present, missing, malformed or wrong), and the matching END line. Blank
// lines may surround the block; lines may end in CRLF and trailing
// spaces. Only the first packet's header is read. v is read in place
// (never copied to a string); the base64 copy and the decoded data are
// wiped.
func validArmor(v []byte, label string, wantTag byte) bool {
	const (
		stBegin = iota
		stHeaders
		stBody
		stCRC
		stDone
	)
	begin := "-----BEGIN " + label + "-----"
	end := "-----END " + label + "-----"
	// Capacity len(v): appending never reallocates, so the one buffer
	// wiped below is the only copy.
	b64 := make([]byte, 0, len(v))
	defer func() { secmem.Wipe(b64[:cap(b64)]) }()
	st, headers := stBegin, false
	for rest := v; len(rest) > 0; {
		line := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i], rest[i+1:]
		} else {
			rest = nil
		}
		line = bytes.TrimRight(line, " \t\r")
		switch st {
		case stBegin, stDone:
			switch {
			case len(line) == 0:
			case st == stBegin && string(line) == begin:
				st = stHeaders
			default:
				return false
			}
			continue
		case stHeaders:
			if len(line) == 0 {
				st = stBody
				continue
			}
			if bytes.IndexByte(line, ':') >= 0 {
				if !armorHeader(line) {
					return false
				}
				headers = true
				continue
			}
			if headers {
				return false // headers must end with a blank line
			}
			st = stBody // no headers and no blank line: data starts here
		case stCRC:
			if string(line) != end {
				return false
			}
			st = stDone
			continue
		}
		// stBody
		switch {
		case string(line) == end:
			st = stDone
		case len(line) == 0:
			return false
		case line[0] == '=':
			st = stCRC // checksum line: ignored (RFC 9580 §6.1)
		default:
			b64 = append(b64, line...)
		}
	}
	if st != stDone || len(b64) == 0 {
		return false
	}
	out := make([]byte, base64.StdEncoding.DecodedLen(len(b64)))
	defer secmem.Wipe(out)
	n, err := base64.StdEncoding.Decode(out, b64)
	return err == nil && n > 0 && packetTag(out[0]) == int(wantTag)
}

// OpenPGP packet tags (RFC 9580 §5) of the key packets an armored key
// block starts with.
const (
	tagSecretKey = 5
	tagPublicKey = 6
)

// packetTag returns the packet tag in the packet header octet b (RFC 9580
// §4.2), or -1 if b is not a header octet (top bit clear). New format
// (bit 6 set): tag in bits 5-0. Legacy format: tag in bits 5-2.
func packetTag(b byte) int {
	switch {
	case b&0x80 == 0:
		return -1
	case b&0x40 != 0:
		return int(b & 0x3f)
	default:
		return int(b>>2) & 0x0f
	}
}

// armorHeader reports whether line is an armor header "Key: value": a
// non-empty key of printable ASCII without spaces or colons.
func armorHeader(line []byte) bool {
	i := bytes.Index(line, []byte(": "))
	if i <= 0 {
		return false
	}
	for _, c := range line[:i] {
		if c <= ' ' || c > '~' || c == ':' {
			return false
		}
	}
	return true
}

// alias returns b as a string without copying it, for parsers that take
// a string and do not keep it (the value may be a secret: a copy in a
// string could not be wiped). b must not change while the string is used.
func alias(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

// validDate reports whether v is a calendar date YYYY-MM-DD. It reads v
// in place: no copy (time.Parse would clone an invalid value into its
// error).
func validDate(v []byte) bool {
	if len(v) != 10 || v[4] != '-' || v[7] != '-' || !digits(v[:4]) || !digits(v[5:7]) || !digits(v[8:]) {
		return false
	}
	num := func(b []byte) int {
		n := 0
		for _, c := range b {
			n = n*10 + int(c-'0')
		}
		return n
	}
	y, m, d := num(v[:4]), num(v[5:7]), num(v[8:])
	if m < 1 || m > 12 || d < 1 {
		return false
	}
	// time.Date normalises an out-of-range day into the next month.
	return time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC).Day() == d
}

func digits(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// validCardNumber: 12-19 digits after removing spaces and '-', Luhn. It scans
// v in place (right to left) and never copies the digits.
func validCardNumber(v []byte) bool {
	n, sum, alt := 0, 0, false
	for i := len(v) - 1; i >= 0; i-- {
		c := v[i]
		if c == ' ' || c == '-' {
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if alt {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
		n++
	}
	return n >= 12 && n <= 19 && sum%10 == 0
}
