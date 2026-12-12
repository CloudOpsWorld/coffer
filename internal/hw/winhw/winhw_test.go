//go:build windows

package winhw

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"coffer/internal/hw"
)

const testSID = "S-1-5-21-1-2-3-1001"

// fakeKey is a key in the fake NGC provider.
type fakeKey struct {
	name      string // as created: <SID>//<dom>//<dom>
	seed      []byte
	finalized bool
	props     map[string][]byte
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
	signErr   error
	finalErr  error
	reported  func(k *fakeKey) string // Name property; default the probe's form
	signBlock chan struct{}           // if set, sign waits on it
	useCtx    []string                // Use Context values set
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
			k := &fakeKey{name: name, props: map[string][]byte{}, seed: []byte(name)}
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
		signPKCS1: func(key handle, digest []byte) ([]byte, error) {
			f.call("sign")
			f.mu.Lock()
			block := f.signBlock
			f.mu.Unlock()
			if block != nil {
				<-block
			}
			if f.signErr != nil {
				return nil, f.signErr
			}
			f.mu.Lock()
			k, silent := f.handles[key], f.silent[key]
			f.mu.Unlock()
			if silent {
				return nil, nteSilentContext // a silently opened handle cannot prompt
			}
			if !bytes.Equal(k.props[propGestureRequired], dword(1)) {
				return nil, errors.New("fake: sign without PinCacheIsGestureRequired=1")
			}
			if len(k.props[propHWND]) == 0 {
				return nil, errors.New("fake: sign without an owner window")
			}
			return fakeSig(k.seed, digest), nil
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

// fakeSig is a deterministic 256-byte "signature" (key seed, digest).
func fakeSig(seed, digest []byte) []byte {
	m := hmac.New(sha512.New, seed)
	var out []byte
	for i := byte(0); len(out) < rsaSigLen; i++ {
		m.Reset()
		m.Write([]byte{i})
		m.Write(digest)
		out = m.Sum(out)
	}
	return out[:rsaSigLen]
}

func vid(b byte) []byte { return bytes.Repeat([]byte{b}, vaultIDLen) }

func TestSecretDeterministic(t *testing.T) {
	f := newFake()
	b := newHello(f.table(), VaultKeyPrefix)
	h, err := b.Enroll(vid(0xab))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(h), "coffer-vault-abababababababababababababababab-") || len(h) != 62 {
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
	// The exact derivation of the brief.
	f.mu.Lock()
	k := f.keys[keyName(testSID, string(h))]
	f.mu.Unlock()
	d := sha256.Sum256(append([]byte("coffer device challenge v1"), vid(0xab)...))
	want, _ := hkdf.Key(sha256.New, fakeSig(k.seed, d[:]), vid(0xab), "coffer hello secret v1", 32)
	if !bytes.Equal(s1, want) {
		t.Fatalf("secret = %x, want %x", s1, want)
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
	foreign := []byte("someone-else-" + strings.Repeat("0", 32) + "-" + strings.Repeat("0", 16))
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
			t.Fatalf("deleted a key reporting Name %q", rep(&fakeKey{name: keyName(testSID, string(h))}))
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
	for _, st := range []secStatus{nteUserCancelled, hrCancelled, scardCancelledByUser, tpm20Attributes} {
		f := newFake()
		b := newHello(f.table(), VaultKeyPrefix)
		h, err := b.Enroll(vid(3))
		if err != nil {
			t.Fatal(err)
		}
		f.signErr = st
		if _, err := b.Secret(h, hw.Prompt{Item: "v", Reason: "unlock"}); !errors.Is(err, hw.ErrDenied) {
			t.Fatalf("Secret with %v: %v, want ErrDenied", st, err)
		}
		pr := newPresence(f.table(), presenceKeyName)
		f.signErr = nil
		if err := pr.Confirm(context.Background(), hw.Prompt{Item: "x", Reason: "get"}); err != nil {
			t.Fatal(err)
		}
		f.signErr = st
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
	f.signErr = tpm20Lockout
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
	h := []byte(VaultKeyPrefix + strings.Repeat("ab", 16) + "-" + strings.Repeat("cd", 8))
	if _, err := b.Secret(h, hw.Prompt{}); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("Secret of a missing key: %v, want ErrHardwareGone", err)
	}
	if f.has("sign") {
		t.Fatal("signed with a missing key")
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
	f.signErr = secStatus(0x80090020)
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
	f.signBlock = block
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
	f.signBlock = nil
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
	good := VaultKeyPrefix + strings.Repeat("0a", 16) + "-" + strings.Repeat("1b", 8)
	bad := []string{
		"",
		VaultKeyPrefix,
		good[:len(good)-1],
		good + "0",
		strings.ToUpper(good),
		VaultKeyPrefix + strings.Repeat("0A", 16) + "-" + strings.Repeat("1b", 8),
		VaultKeyPrefix + strings.Repeat("0a", 16) + "_" + strings.Repeat("1b", 8),
		VaultKeyPrefix + strings.Repeat("0a", 16) + "-" + strings.Repeat("1b", 7) + "/x",
		VaultKeyPrefix + strings.Repeat("0a", 15) + "/." + "-" + strings.Repeat("1b", 8),
		VaultKeyPrefix + strings.Repeat("0a", 16) + "-" + strings.Repeat("1b", 7) + "\x00b",
		"coffer-vaulx-" + strings.Repeat("0a", 16) + "-" + strings.Repeat("1b", 8),
		"coffer-presence" + strings.Repeat("0", 47),
		strings.Repeat("a", hw.MaxHandleLen+1),
		VaultKeyPrefix + strings.Repeat("0a", 16) + "-" + strings.Repeat("1b", 8) + strings.Repeat("0", 10000),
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
	id, dom, err := parseHandle([]byte(good), VaultKeyPrefix)
	if err != nil || !bytes.Equal(id, bytes.Repeat([]byte{0x0a}, 16)) || dom != good {
		t.Fatalf("good handle: %x %q %v", id, dom, err)
	}
	// Enroll refuses a vault id of the wrong length.
	for _, n := range []int{0, 15, 17, 64} {
		if _, err := newHello(newFake().table(), VaultKeyPrefix).Enroll(make([]byte, n)); err == nil {
			t.Errorf("Enroll accepted a %d-byte vault id", n)
		}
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
	if !strings.Contains(mapStatus("x", tpm20Attributes, hw.ErrHardwareGone).Error(), "0x80280082") {
		t.Fatal("0x80280082 code lost from the message")
	}
	_ = binary.LittleEndian
}

// TestSigningHandlesNotSilent: every handle that signs is opened with
// flags 0; a silent open is only for delete.
func TestSigningHandlesNotSilent(t *testing.T) {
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
			t.Fatalf("open %d before a signature used NCRYPT_SILENT_FLAG", i)
		}
	}
	if err := b.Delete(h); err != nil || !opens[len(opens)-1] {
		t.Fatalf("delete: %v, silent open %v", err, opens[len(opens)-1])
	}
	// NTE_SILENT_CONTEXT on a sign is reported as a coffer bug, not "no Hello".
	f.signErr = nteSilentContext
	h2, _ := b.Enroll(vid(8))
	_, err = b.Secret(h2, hw.Prompt{})
	if !errors.Is(err, hw.ErrUnavailable) || !strings.Contains(err.Error(), "silent context") || !strings.Contains(err.Error(), "0x80090022") {
		t.Fatalf("silent-context sign: %v", err)
	}
}
