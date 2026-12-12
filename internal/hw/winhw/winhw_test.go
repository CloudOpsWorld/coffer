//go:build windows

package winhw

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"coffer/internal/hw"
)

const testSID = "S-1-5-21-1-2-3-1001"

// fakeKey is a key in the fake NGC provider. Every fake key shares one
// RSA-2048 key pair (fakeRSA), generated once: per-key generation would make
// the suite slow.
type fakeKey struct {
	name      string // as created: <SID>//<dom>//<dom>
	finalized bool
	props     map[string][]byte
}

var (
	fakeRSAOnce sync.Once
	fakeRSAKey  *rsa.PrivateKey
)

func fakeRSA() *rsa.PrivateKey {
	fakeRSAOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, rsaBits)
		if err != nil {
			panic(err)
		}
		fakeRSAKey = k
	})
	return fakeRSAKey
}

// rsaPublicBlob is pub as a BCRYPT_RSAPUBLIC_BLOB.
func rsaPublicBlob(pub *rsa.PublicKey) []byte {
	e := big.NewInt(int64(pub.E)).Bytes()
	n := pub.N.FillBytes(make([]byte, rsaModLen))
	b := binary.LittleEndian.AppendUint32(nil, bcryptRSAPublicMagic)
	for _, v := range []int{rsaBits, len(e), len(n), 0, 0} {
		b = binary.LittleEndian.AppendUint32(b, uint32(v))
	}
	return append(append(b, e...), n...)
}

// fakeDecrypt decrypts ct with the shared fake key.
func fakeDecrypt(ct []byte, pad padding) ([]byte, error) {
	switch pad {
	case padOAEPSHA256:
		return rsa.DecryptOAEP(sha256.New(), nil, fakeRSA(), ct, nil)
	case padPKCS1v15:
		return rsa.DecryptPKCS1v15(nil, fakeRSA(), ct)
	}
	return nil, nteBadFlags
}

// fakeNCrypt is an in-memory NGC provider; the ncrypt table it returns
// records every call.
type fakeNCrypt struct {
	mu      sync.Mutex
	keys    map[string]*fakeKey // by name
	handles map[handle]*fakeKey
	silent  map[handle]bool // opened with NCRYPT_SILENT_FLAG
	next    handle
	calls   []string

	provErr   error
	openErr   error
	decErr    error
	exportErr error
	finalErr  error
	decWrong  bool                    // decrypt returns a wrong plaintext
	reported  func(k *fakeKey) string // Name property; default the probe's form
	decBlock  chan struct{}           // if set, decrypt waits on it
	useCtx    []string                // Use Context values set
	pads      []padding               // paddings decrypt was called with
}

func newFake() *fakeNCrypt {
	return &fakeNCrypt{keys: map[string]*fakeKey{}, handles: map[handle]*fakeKey{}, silent: map[handle]bool{}, next: 100}
}

func (f *fakeNCrypt) call(s string) {
	f.mu.Lock()
	f.calls = append(f.calls, s)
	f.mu.Unlock()
}

func (f *fakeNCrypt) ncalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeNCrypt) has(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// probeName is the Name the NGC KSP reports: <SID>/<guid>/<dom>//<dom>.
func probeName(k *fakeKey) string {
	sid, rest, _ := strings.Cut(k.name, "//")
	return sid + "/6c8a2b87-29ad-46cb-9962-4e88df569312/" + rest
}

func u16(s string) []byte { return utf16Bytes(s) }

func (f *fakeNCrypt) table() *ncrypt {
	return &ncrypt{
		openProvider: func() (handle, error) {
			f.call("openProvider")
			if f.provErr != nil {
				return 0, f.provErr
			}
			return 1, nil
		},
		createKey: func(prov handle, name string) (handle, error) {
			f.call("createKey " + name)
			f.mu.Lock()
			defer f.mu.Unlock()
			if _, ok := f.keys[name]; ok {
				return 0, nteExists
			}
			k := &fakeKey{name: name, props: map[string][]byte{}}
			f.next++
			f.handles[f.next] = k
			return f.next, nil
		},
		openKey: func(prov handle, name string, silent bool) (handle, error) {
			f.call("openKey " + name)
			if f.openErr != nil {
				return 0, f.openErr
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			k, ok := f.keys[name]
			if !ok {
				return 0, nteBadKeyset
			}
			f.next++
			f.handles[f.next] = k
			if silent {
				f.silent[f.next] = true
			}
			return f.next, nil
		},
		setProperty: func(h handle, name string, val []byte) error {
			f.call("setProperty " + name)
			f.mu.Lock()
			defer f.mu.Unlock()
			k := f.handles[h]
			if k == nil {
				return errors.New("fake: bad handle")
			}
			if name == propUseContext {
				s, _ := fromUTF16Bytes(val)
				f.useCtx = append(f.useCtx, s)
			}
			if k.finalized && (name == propNgcCacheType || name == propLength || name == propKeyUsage) {
				return errors.New("fake: persisted property set after finalize")
			}
			if !k.finalized && name == propGestureRequired {
				return errors.New("fake: PinCacheIsGestureRequired set before finalize (the probe never did)")
			}
			k.props[name] = bytes.Clone(val)
			return nil
		},
		getProperty: func(h handle, name string) ([]byte, error) {
			f.call("getProperty " + name)
			f.mu.Lock()
			defer f.mu.Unlock()
			if h == 1 && name == propImplType {
				return dword(3), nil
			}
			k := f.handles[h]
			if k == nil {
				return nil, errors.New("fake: bad handle")
			}
			if name == propName {
				rep := probeName
				if f.reported != nil {
					rep = f.reported
				}
				return u16(rep(k)), nil
			}
			v, ok := k.props[name]
			if !ok {
				return nil, nteNotSupported
			}
			return v, nil
		},
		finalize: func(key handle) error {
			f.call("finalize")
			if f.finalErr != nil {
				return f.finalErr
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			k := f.handles[key]
			k.finalized = true
			f.keys[k.name] = k
			return nil
		},
		exportPublic: func(key handle) ([]byte, error) {
			f.call("exportPublic")
			if f.exportErr != nil {
				return nil, f.exportErr
			}
			f.mu.Lock()
			k := f.handles[key]
			f.mu.Unlock()
			if k == nil || !k.finalized {
				return nil, errors.New("fake: export of an unfinalized key")
			}
			return rsaPublicBlob(&fakeRSA().PublicKey), nil
		},
		decrypt: func(key handle, ct []byte, pad padding) ([]byte, error) {
			f.call("decrypt")
			f.mu.Lock()
			block := f.decBlock
			f.pads = append(f.pads, pad)
			f.mu.Unlock()
			if block != nil {
				<-block
			}
			if f.decErr != nil {
				return nil, f.decErr
			}
			f.mu.Lock()
			k, silent := f.handles[key], f.silent[key]
			f.mu.Unlock()
			if silent {
				return nil, nteSilentContext // a silently opened handle cannot prompt
			}
			if !bytes.Equal(k.props[propGestureRequired], dword(1)) {
				return nil, errors.New("fake: decrypt without PinCacheIsGestureRequired=1")
			}
			if len(k.props[propHWND]) == 0 {
				return nil, errors.New("fake: decrypt without an owner window")
			}
			if u := k.props[propKeyUsage]; len(u) != 4 || binary.LittleEndian.Uint32(u)&ncryptAllowDecrypt == 0 {
				return nil, ntePerm
			}
			if len(ct) != rsaModLen {
				return nil, nteInvalidParameter
			}
			pt, err := fakeDecrypt(ct, pad)
			if err != nil {
				return nil, nteBadData
			}
			if f.decWrong {
				pt[0] ^= 1
			}
			return pt, nil
		},
		deleteKey: func(key handle) error {
			f.call("deleteKey")
			f.mu.Lock()
			defer f.mu.Unlock()
			k := f.handles[key]
			delete(f.keys, k.name)
			delete(f.handles, key)
			return nil
		},
		free:    func(h handle) {},
		userSID: func() (string, error) { return testSID, nil },
		tpm20:   func() bool { return true },
		window:  func() (uintptr, func(), error) { return 0x1234, func() {}, nil },
	}
}

// domOf is the key domain of a v2 handle.
func domOf(t *testing.T, h []byte) string {
	t.Helper()
	hd, err := parseHandle(h, VaultKeyPrefix)
	if err != nil {
		t.Fatal(err)
	}
	return hd.dom
}

// mkHandle builds a v2 handle (version, padding, domain, ciphertext).
func mkHandle(pad padding, dom string, ct []byte) []byte {
	return append(append([]byte{handleVersion, byte(pad)}, dom...), ct...)
}

func vid(b byte) []byte { return bytes.Repeat([]byte{b}, vaultIDLen) }

func TestSecretDeterministic(t *testing.T) {
	f := newFake()
	b := newHello(f.table(), VaultKeyPrefix)
	h, err := b.Enroll(vid(0xab))
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 2+62+rsaModLen || h[0] != 2 || h[1] != byte(padOAEPSHA256) ||
		!strings.HasPrefix(string(h[2:]), "coffer-vault-abababababababababababababababab-") {
		t.Fatalf("handle %q", h)
	}
	p := hw.Prompt{Item: "vault", Requester: "coffer", Reason: "unlock"}
	s1, err := b.Secret(h, p)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := b.Secret(h, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(s1) != 32 || !bytes.Equal(s1, s2) {
		t.Fatalf("secrets differ or wrong length: %x %x", s1, s2)
	}
	// The exact derivation of the brief: the handle carries an RSA-OAEP
	// (SHA-256) ciphertext of a random 32-byte value; the secret is
	// HKDF-SHA256(plaintext, vaultID, "coffer hello secret v2").
	pt, err := rsa.DecryptOAEP(sha256.New(), nil, fakeRSA(), h[2+62:], nil)
	if err != nil || len(pt) != 32 {
		t.Fatalf("handle ciphertext: %d bytes, %v", len(pt), err)
	}
	want, _ := hkdf.Key(sha256.New, pt, vid(0xab), "coffer hello secret v2", 32)
	if !bytes.Equal(s1, want) {
		t.Fatalf("secret = %x, want %x", s1, want)
	}
	// Enroll itself never decrypts (no gesture beyond the creation).
	if len(f.pads) != 2 || f.pads[0] != padOAEPSHA256 {
		t.Fatalf("decrypt calls %v", f.pads)
	}
	// A PKCS#1 v1.5 handle (the documented fallback padding) works too.
	ct15, _ := rsa.EncryptPKCS1v15(rand.Reader, &fakeRSA().PublicKey, pt)
	s3, err := b.Secret(mkHandle(padPKCS1v15, string(h[2:2+62]), ct15), p)
	if err != nil || !bytes.Equal(s3, s1) {
		t.Fatalf("PKCS#1 v1.5 handle: %x, %v", s3, err)
	}
	// A second enrollment of the same vault (passwd) is a different key.
	h2, err := b.Enroll(vid(0xab))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(h, h2) {
		t.Fatal("re-enroll reused the handle")
	}
	if b.Strength() != hw.StrengthHardware {
		t.Fatal("TPM 2.0 + hardware provider flag should be StrengthHardware")
	}
}

func TestDeleteRefusesForeignKeyName(t *testing.T) {
	f := newFake()
	b := newHello(f.table(), VaultKeyPrefix)
	h, err := b.Enroll(vid(1))
	if err != nil {
		t.Fatal(err)
	}
	// A handle without the coffer-vault- prefix never reaches NCrypt.
	n := f.ncalls()
	foreign := mkHandle(padOAEPSHA256, "someone-else-"+strings.Repeat("0", 32)+"-"+strings.Repeat("0", 16), make([]byte, rsaModLen))
	if err := b.Delete(foreign); err == nil {
		t.Fatal("deleted a foreign key name")
	}
	if f.ncalls() != n {
		t.Fatal("a foreign handle reached NCrypt")
	}
	// The key's own Name must carry our SID and the coffer domain.
	for _, rep := range []func(*fakeKey) string{
		func(k *fakeKey) string { return "S-1-5-21-9-9-9-500/" + strings.SplitN(probeName(k), "/", 2)[1] },
		func(k *fakeKey) string { return testSID + "//KeePass//KeePass" },
		func(k *fakeKey) string { return probeName(k) + "/x" },
		func(k *fakeKey) string { return strings.Replace(probeName(k), "6c8a2b87", "../../..", 1) },
	} {
		f.reported = rep
		if err := b.Delete(h); err == nil {
			t.Fatalf("deleted a key reporting Name %q", rep(&fakeKey{name: keyName(testSID, domOf(t, h))}))
		}
		if f.has("deleteKey") {
			t.Fatal("NCryptDeleteKey called for a mismatched key")
		}
	}
	f.reported = nil
	if err := b.Delete(h); err != nil {
		t.Fatal(err)
	}
	if !f.has("deleteKey") {
		t.Fatal("matching key not deleted")
	}
	if err := b.Delete(h); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("second delete: %v, want ErrHardwareGone", err)
	}
	// The created-form Name is accepted too.
	h2, _ := b.Enroll(vid(2))
	f.reported = func(k *fakeKey) string { return k.name }
	if err := b.Delete(h2); err != nil {
		t.Fatal(err)
	}
}

func TestCancelIsDenied(t *testing.T) {
	for _, st := range []secStatus{nteUserCancelled, hrCancelled, scardCancelledByUser} {
		f := newFake()
		b := newHello(f.table(), VaultKeyPrefix)
		h, err := b.Enroll(vid(3))
		if err != nil {
			t.Fatal(err)
		}
		f.decErr = st
		if _, err := b.Secret(h, hw.Prompt{Item: "v", Reason: "unlock"}); !errors.Is(err, hw.ErrDenied) {
			t.Fatalf("Secret with %v: %v, want ErrDenied", st, err)
		}
		pr := newPresence(f.table(), presenceKeyName)
		f.decErr = nil
		if err := pr.Confirm(context.Background(), hw.Prompt{Item: "x", Reason: "get"}); err != nil {
			t.Fatal(err)
		}
		f.decErr = st
		if err := pr.Confirm(context.Background(), hw.Prompt{Item: "x", Reason: "get"}); !errors.Is(err, hw.ErrDenied) {
			t.Fatalf("Confirm with %v: %v, want ErrDenied", st, err)
		}
	}
	// Cancelling the enrollment prompt is a denial too.
	f := newFake()
	f.finalErr = nteUserCancelled
	if _, err := newHello(f.table(), VaultKeyPrefix).Enroll(vid(4)); !errors.Is(err, hw.ErrDenied) {
		t.Fatalf("Enroll: %v, want ErrDenied", err)
	}
	// A lockout is reported as one.
	f = newFake()
	b := newHello(f.table(), VaultKeyPrefix)
	h, _ := b.Enroll(vid(5))
	f.decErr = tpm20Lockout
	var le *hw.LockoutError
	if _, err := b.Secret(h, hw.Prompt{}); !errors.As(err, &le) {
		t.Fatalf("lockout: %v", err)
	}
	// The presence reports a lockout as one too, not as "unavailable"
	// (final-review I3).
	pr := newPresence(f.table(), presenceKeyName)
	err := pr.Confirm(context.Background(), hw.Prompt{Item: "x", Reason: "get"})
	if !errors.As(err, &le) || errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("presence lockout: %v", err)
	}
}

func TestMissingHelloKey(t *testing.T) {
	f := newFake()
	b := newHello(f.table(), VaultKeyPrefix)
	h := mkHandle(padOAEPSHA256, VaultKeyPrefix+strings.Repeat("ab", 16)+"-"+strings.Repeat("cd", 8), make([]byte, rsaModLen))
	if _, err := b.Secret(h, hw.Prompt{}); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("Secret of a missing key: %v, want ErrHardwareGone", err)
	}
	if f.has("decrypt") {
		t.Fatal("decrypted with a missing key")
	}
	for _, st := range []secStatus{nteNotFound, nteNoKey} {
		f.openErr = st
		if _, err := b.Secret(h, hw.Prompt{}); !errors.Is(err, hw.ErrHardwareGone) {
			t.Fatalf("%v: %v, want ErrHardwareGone", st, err)
		}
	}
	// No Windows Hello: the provider does not open.
	f = newFake()
	f.provErr = nteProvDLLNotFound
	if err := newPresence(f.table(), presenceKeyName).Confirm(context.Background(), hw.Prompt{}); !errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("presence without Hello: %v, want ErrUnavailable", err)
	}
	if _, err := newHello(f.table(), VaultKeyPrefix).Secret(h, hw.Prompt{}); !errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("Secret without Hello: %v, want ErrUnavailable", err)
	}
	// Hello not set up: creating the presence key fails as not ready.
	f = newFake()
	f.finalErr = nteDeviceNotReady
	if err := newPresence(f.table(), presenceKeyName).Confirm(context.Background(), hw.Prompt{}); !errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("presence, Hello not set up: %v, want ErrUnavailable", err)
	}
	// Any other failure of a presence check is still ErrUnavailable.
	f = newFake()
	f.decErr = secStatus(0x80090020)
	if err := newPresence(f.table(), presenceKeyName).Confirm(context.Background(), hw.Prompt{}); !errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("presence NTE_FAIL: %v, want ErrUnavailable", err)
	}
}

func TestPresenceKeyCreatedOnceAndChecked(t *testing.T) {
	f := newFake()
	pr := newPresence(f.table(), presenceKeyName)
	for i := 0; i < 2; i++ {
		if err := pr.Confirm(context.Background(), hw.Prompt{Item: "x", Reason: "get"}); err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	creates := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, "createKey") {
			creates++
		}
	}
	k := f.keys[keyName(testSID, presenceKeyName)]
	f.mu.Unlock()
	if creates != 1 || k == nil {
		t.Fatalf("presence key created %d times", creates)
	}
	// A presence key without the per-use gesture policy is refused.
	f.mu.Lock()
	k.props[propNgcCacheType] = dword(0)
	f.mu.Unlock()
	if err := pr.Confirm(context.Background(), hw.Prompt{}); !errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("cached presence key: %v, want ErrUnavailable", err)
	}
}

func TestPresenceHonoursContext(t *testing.T) {
	f := newFake()
	pr := newPresence(f.table(), presenceKeyName)
	if err := pr.Confirm(context.Background(), hw.Prompt{}); err != nil {
		t.Fatal(err)
	}
	block := make(chan struct{})
	f.mu.Lock()
	f.decBlock = block
	f.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := pr.Confirm(ctx, hw.Prompt{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Confirm: %v, want deadline exceeded", err)
	}
	// The next prompt waits for the stuck one, but gives up with its ctx.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	if err := pr.Confirm(ctx2, hw.Prompt{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued Confirm: %v, want deadline exceeded", err)
	}
	f.mu.Lock()
	f.decBlock = nil
	f.mu.Unlock()
	close(block)
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := pr.Confirm(context.Background(), hw.Prompt{})
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

func TestPromptTextSanitisedAndTruncated(t *testing.T) {
	f := newFake()
	b := newHello(f.table(), VaultKeyPrefix)
	h, err := b.Enroll(vid(6))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Secret(h, hw.Prompt{Item: "github\x1b[2J‮", Requester: "git\nssh", Reason: "unlock"}); err != nil {
		t.Fatal(err)
	}
	got := f.useCtx[len(f.useCtx)-1]
	if got != "coffer: unlock github?[2J? for git?ssh" {
		t.Fatalf("prompt %q", got)
	}
	long := strings.Repeat("😀", 300) // 2 UTF-16 units each
	if _, err := b.Secret(h, hw.Prompt{Item: long, Requester: strings.Repeat("r", 300), Reason: "unlock"}); err != nil {
		t.Fatal(err)
	}
	got = f.useCtx[len(f.useCtx)-1]
	units := utf16.Encode([]rune(got))
	if len(units) > 256 || len(units) < 254 || !strings.HasPrefix(got, "coffer: unlock 😀") ||
		!strings.HasSuffix(got, "😀… for "+strings.Repeat("r", 47)+"…"+strings.Repeat("r", 48)) {
		t.Fatalf("truncated prompt: %d UTF-16 units, %q", len(units), got)
	}
	for _, r := range got {
		if r == '�' {
			t.Fatal("split surrogate pair")
		}
	}
	if s := promptText(hw.Prompt{Item: "vault", Reason: "unlock"}); s != "coffer: unlock vault" {
		t.Fatalf("no requester: %q", s)
	}
	// Presence uses the same text.
	pr := newPresence(f.table(), presenceKeyName)
	if err := pr.Confirm(context.Background(), hw.Prompt{Item: "a\tb", Requester: "ssh", Reason: "sign with"}); err != nil {
		t.Fatal(err)
	}
	if got := f.useCtx[len(f.useCtx)-1]; got != "coffer: sign with a?b for ssh" {
		t.Fatalf("presence prompt %q", got)
	}
}

func TestHandleBounds(t *testing.T) {
	dom := VaultKeyPrefix + strings.Repeat("0a", 16) + "-" + strings.Repeat("1b", 8)
	ct := bytes.Repeat([]byte{0x5c}, rsaModLen)
	good := string(mkHandle(padOAEPSHA256, dom, ct))
	v := func(ver, pad byte, d string, c []byte) string {
		return string(append(append([]byte{ver, pad}, d...), c...))
	}
	bad := []string{
		"",
		"\x02",
		"\x02\x01",
		good[:len(good)-1],
		good + "0",
		v(1, 1, dom, ct),
		v(3, 1, dom, ct),
		v(0, 1, dom, ct),
		v(2, 0, dom, ct),
		v(2, 3, dom, ct),
		v(2, 1, strings.ToUpper(dom), ct),
		v(2, 1, VaultKeyPrefix+strings.Repeat("0A", 16)+"-"+strings.Repeat("1b", 8), ct),
		v(2, 1, VaultKeyPrefix+strings.Repeat("0a", 16)+"_"+strings.Repeat("1b", 8), ct),
		v(2, 1, VaultKeyPrefix+strings.Repeat("0a", 16)+"-"+strings.Repeat("1b", 7)+"/x", ct),
		v(2, 1, VaultKeyPrefix+strings.Repeat("0a", 15)+"/."+"-"+strings.Repeat("1b", 8), ct),
		v(2, 1, VaultKeyPrefix+strings.Repeat("0a", 16)+"-"+strings.Repeat("1b", 7)+"\x00b", ct),
		v(2, 1, "coffer-vaulx-"+strings.Repeat("0a", 16)+"-"+strings.Repeat("1b", 8), ct),
		v(2, 1, "coffer-presence"+strings.Repeat("0", 47), ct),
		v(2, 1, dom, ct[:255]),
		v(2, 1, dom, append(bytes.Clone(ct), 0)),
		strings.Repeat("a", hw.MaxHandleLen+1),
		good + strings.Repeat("0", 10000),
		// A version-1 (sign-based) handle: the bare key domain.
		dom,
	}
	for _, h := range bad {
		f := newFake()
		b := newHello(f.table(), VaultKeyPrefix)
		if _, err := b.Secret([]byte(h), hw.Prompt{}); err == nil {
			t.Errorf("Secret accepted handle %q", h)
		}
		if err := b.Delete([]byte(h)); err == nil {
			t.Errorf("Delete accepted handle %q", h)
		}
		if f.ncalls() != 0 {
			t.Errorf("handle %q reached NCrypt: %v", h, f.calls)
		}
	}
	// The old sign-based handle gets a clear message.
	if _, err := parseHandle([]byte(dom), VaultKeyPrefix); err == nil || !strings.Contains(err.Error(), "signature-based") {
		t.Fatalf("v1 handle: %v", err)
	}
	hd, err := parseHandle([]byte(good), VaultKeyPrefix)
	if err != nil || !bytes.Equal(hd.vaultID, bytes.Repeat([]byte{0x0a}, 16)) || hd.dom != dom ||
		hd.pad != padOAEPSHA256 || !bytes.Equal(hd.ct, ct) {
		t.Fatalf("good handle: %+v %v", hd, err)
	}
	// KeyID (A-02): handles that differ in padding byte or ciphertext name
	// the same key; a bad handle has no identity.
	hb := newHello(newFake().table(), VaultKeyPrefix)
	other := bytes.Clone(ct)
	other[0] ^= 0xff
	for _, h := range []string{good, v(2, 2, dom, ct), v(2, 1, dom, other)} {
		if id, err := hb.KeyID([]byte(h)); err != nil || id != dom {
			t.Fatalf("KeyID = %q %v, want %q", id, err, dom)
		}
	}
	if _, err := hb.KeyID([]byte(dom)); err == nil {
		t.Fatal("KeyID accepted a bad handle")
	}
	// Enroll refuses a vault id of the wrong length.
	for _, n := range []int{0, 15, 17, 64} {
		if _, err := newHello(newFake().table(), VaultKeyPrefix).Enroll(make([]byte, n)); err == nil {
			t.Errorf("Enroll accepted a %d-byte vault id", n)
		}
	}
}

func TestParseRSAPublicBlob(t *testing.T) {
	pub := &fakeRSA().PublicKey
	good := rsaPublicBlob(pub)
	got, err := parseRSAPublicBlob(good)
	if err != nil || !got.Equal(pub) {
		t.Fatalf("good blob: %v", err)
	}
	mut := func(f func(b []byte) []byte) []byte { return f(bytes.Clone(good)) }
	put := func(i int, v uint32) func([]byte) []byte {
		return func(b []byte) []byte { binary.LittleEndian.PutUint32(b[4*i:], v); return b }
	}
	for name, b := range map[string][]byte{
		"empty":      nil,
		"short":      good[:20],
		"truncated":  good[:len(good)-1],
		"trailing":   append(bytes.Clone(good), 0),
		"magic":      mut(put(0, 0x32415352)), // RSA2: a private blob
		"bits":       mut(put(1, 1024)),
		"cbExp 0":    mut(put(2, 0)),
		"cbExp 9":    mut(put(2, 9)),
		"cbMod":      mut(put(3, 255)),
		"primes":     mut(put(4, 128)),
		"even exp":   mut(func(b []byte) []byte { b[24+2] = 2; return b }),
		"short mod":  mut(func(b []byte) []byte { b[len(b)-rsaModLen] = 0x7f; return b }),
		"huge cbExp": mut(put(2, 0xffffffff)),
	} {
		if _, err := parseRSAPublicBlob(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestKeyUsageChecked: a key whose usage does not allow decryption (the
// old signing-only keys) or allows import is refused before any prompt.
func TestKeyUsageChecked(t *testing.T) {
	for _, u := range []uint32{ncryptAllowSigning, ncryptAllowDecrypt | ncryptAllowKeyImport} {
		f := newFake()
		b := newHello(f.table(), VaultKeyPrefix)
		h, err := b.Enroll(vid(9))
		if err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.keys[keyName(testSID, domOf(t, h))].props[propKeyUsage] = dword(u)
		f.mu.Unlock()
		if _, err := b.Secret(h, hw.Prompt{}); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Fatalf("usage 0x%x: %v", u, err)
		}
		if f.has("decrypt") {
			t.Fatalf("usage 0x%x: decrypted", u)
		}
	}
	// The key is created with decrypt|sign (KeePassWinHello's usage).
	f := newFake()
	h, _ := newHello(f.table(), VaultKeyPrefix).Enroll(vid(10))
	if u := f.keys[keyName(testSID, domOf(t, h))].props[propKeyUsage]; !bytes.Equal(u, dword(3)) {
		t.Fatalf("created usage %x", u)
	}
}

func TestEnrollDeletesKeyWhenExportFails(t *testing.T) {
	f := newFake()
	f.exportErr = nteNotSupported
	if _, err := newHello(f.table(), VaultKeyPrefix).Enroll(vid(11)); !errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("Enroll: %v, want ErrUnavailable", err)
	}
	if !f.has("deleteKey") || len(f.keys) != 0 {
		t.Fatalf("key left behind: %d keys", len(f.keys))
	}
}

func TestPresenceWrongPlaintextRefused(t *testing.T) {
	f := newFake()
	pr := newPresence(f.table(), presenceKeyName)
	if err := pr.Confirm(context.Background(), hw.Prompt{}); err != nil {
		t.Fatal(err)
	}
	f.decWrong = true
	if err := pr.Confirm(context.Background(), hw.Prompt{}); !errors.Is(err, hw.ErrUnavailable) || errors.Is(err, hw.ErrDenied) {
		t.Fatalf("wrong plaintext: %v, want ErrUnavailable", err)
	}
	if f.pads[0] != usePadding {
		t.Fatalf("presence padding %v", f.pads[0])
	}
}

func TestNameMatches(t *testing.T) {
	dom := "coffer-vault-x"
	for _, c := range []struct {
		name string
		ok   bool
	}{
		{testSID + "//" + dom + "//" + dom, true},
		{testSID + "/6C8A2B87-29AD-46CB-9962-4E88DF569312/" + dom + "//" + dom, true},
		{testSID + "/not-a-guid/" + dom + "//" + dom, false},
		{testSID + "//" + dom + "/sub/" + dom, false},
		{testSID + "//" + dom + "//" + dom + "x", false},
		{"S-1-5-18//" + dom + "//" + dom, false},
		{testSID + "//" + dom + "//", false},
	} {
		if got := nameMatches(c.name, testSID, dom); got != c.ok {
			t.Errorf("nameMatches(%q) = %v", c.name, got)
		}
	}
}

func TestStrengthSoftwareWithoutProof(t *testing.T) {
	f := newFake()
	tb := f.table()
	tb.tpm20 = func() bool { return false }
	if s := newHello(tb, VaultKeyPrefix).Strength(); s != hw.StrengthSoftware {
		t.Fatalf("no TPM: %v", s)
	}
	tb = f.table()
	tb.getProperty = func(h handle, name string) ([]byte, error) { return dword(2), nil }
	if s := newHello(tb, VaultKeyPrefix).Strength(); s != hw.StrengthSoftware {
		t.Fatalf("software provider: %v", s)
	}
}

func TestRegistered(t *testing.T) {
	be, err := hw.Lookup(BackendName, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if be.Name() != "windows-hello" {
		t.Fatal(be.Name())
	}
}

func TestStatusMapping(t *testing.T) {
	if err := mapStatus("x", nteExists, hw.ErrHardwareGone); errors.Is(err, hw.ErrHardwareGone) || errors.Is(err, hw.ErrDenied) {
		t.Fatalf("NTE_EXISTS: %v", err)
	}
	// TPM_20_E_ATTRIBUTES is a key/TPM fault seen at once on real hardware,
	// not an unanswered prompt: never ErrDenied, code kept.
	err := mapStatus("x", tpm20Attributes, hw.ErrHardwareGone)
	if errors.Is(err, hw.ErrDenied) || errors.Is(err, hw.ErrHardwareGone) || !strings.Contains(err.Error(), "0x80280082") {
		t.Fatalf("0x80280082: %v", err)
	}
	f := newFake()
	b := newHello(f.table(), VaultKeyPrefix)
	h, _ := b.Enroll(vid(12))
	f.decErr = tpm20Attributes
	if _, err := b.Secret(h, hw.Prompt{}); err == nil || errors.Is(err, hw.ErrDenied) {
		t.Fatalf("Secret with 0x80280082: %v", err)
	}
}

// TestDecryptingHandlesNotSilent: every handle that decrypts is opened with
// flags 0; a silent open is only for delete.
func TestDecryptingHandlesNotSilent(t *testing.T) {
	f := newFake()
	tb := f.table()
	var opens []bool
	open := tb.openKey
	tb.openKey = func(prov handle, name string, silent bool) (handle, error) {
		opens = append(opens, silent)
		return open(prov, name, silent)
	}
	b := newHello(tb, VaultKeyPrefix)
	h, err := b.Enroll(vid(7))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Secret(h, hw.Prompt{Reason: "unlock"}); err != nil {
		t.Fatal(err)
	}
	if err := newPresence(tb, presenceKeyName).Confirm(context.Background(), hw.Prompt{}); err != nil {
		t.Fatal(err)
	}
	for i, s := range opens {
		if s {
			t.Fatalf("open %d before a decryption used NCRYPT_SILENT_FLAG", i)
		}
	}
	if err := b.Delete(h); err != nil || !opens[len(opens)-1] {
		t.Fatalf("delete: %v, silent open %v", err, opens[len(opens)-1])
	}
	// NTE_SILENT_CONTEXT on a decrypt is reported as a coffer bug, not "no
	// Hello" (audit E-03: never hw.ErrUnavailable).
	f.decErr = nteSilentContext
	h2, _ := b.Enroll(vid(8))
	_, err = b.Secret(h2, hw.Prompt{})
	if err == nil || errors.Is(err, hw.ErrUnavailable) || !strings.Contains(err.Error(), "silent context") || !strings.Contains(err.Error(), "0x80090022") {
		t.Fatalf("silent-context decrypt: %v", err)
	}
}
