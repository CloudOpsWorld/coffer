package tpm2

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

func golden(t *testing.T, name string) []byte {
	t.Helper()
	f, err := os.Open("testdata/golden.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, " ")
		if ok && k == name {
			b, err := hex.DecodeString(v)
			if err != nil {
				t.Fatalf("golden %s: %v", name, err)
			}
			return b
		}
	}
	t.Fatalf("golden %s not found", name)
	return nil
}

func TestMarshalRoundTrip(t *testing.T) {
	t.Run("TPM2B", func(t *testing.T) {
		for _, v := range [][]byte{nil, {}, {1}, bytes.Repeat([]byte{0xAB}, 300)} {
			var b buf
			b.tpm2b(v)
			if got := binary.BigEndian.Uint16(b); int(got) != len(v) {
				t.Fatalf("size prefix %d, want %d", got, len(v))
			}
			r := reader{p: b}
			out := r.tpm2b(maxBuffer)
			if r.err != nil || !bytes.Equal(out, v) || len(r.p) != 0 {
				t.Fatalf("round trip of %d bytes: %x err=%v rest=%d", len(v), out, r.err, len(r.p))
			}
		}
		// A size field beyond the data, or beyond the per-type cap, fails.
		r := reader{p: []byte{0x00, 0x05, 1, 2}}
		if r.tpm2b(maxBuffer); r.err == nil {
			t.Fatal("truncated TPM2B accepted")
		}
		r = reader{p: append([]byte{0x00, 0x05}, 1, 2, 3, 4, 5)}
		if r.tpm2b(4); r.err == nil {
			t.Fatal("TPM2B over its cap accepted")
		}
	})

	t.Run("TPMS_NV_PUBLIC", func(t *testing.T) {
		// TPMS_NV_PUBLIC (Part 2 §13.5): nvIndex u32 | nameAlg u16 |
		// attributes u32 | authPolicy TPM2B | dataSize u16.
		// 01ac0ffe | 000b (SHA256) | 02040014 (NO_DA bit25, AUTHREAD bit18,
		// TPM_NT_COUNTER<<4, AUTHWRITE bit2) | 0000 | 0008.
		want := golden(t, "nv_public_01AC0FFE")
		p := CounterPublic(CofferNVIndex)
		if got := p.marshal(); !bytes.Equal(got, want) {
			t.Fatalf("CounterPublic marshal\n got %x\nwant %x", got, want)
		}
		back, err := parseNVPublic(want)
		if err != nil {
			t.Fatal(err)
		}
		if !back.Equal(p) || !bytes.Equal(back.marshal(), want) {
			t.Fatalf("parse/marshal mismatch: %+v", back)
		}
		if back.Written() {
			t.Fatal("template has WRITTEN set")
		}
		// WRITTEN is ignored by MatchesTemplate but not by Equal.
		w := back
		w.Attributes |= NVWritten
		if !w.MatchesTemplate(p) || w.Equal(p) || !w.Written() {
			t.Fatal("WRITTEN handling wrong")
		}
		// Trailing bytes are rejected.
		if _, err := parseNVPublic(append(append([]byte(nil), want...), 0)); err == nil {
			t.Fatal("trailing byte accepted")
		}
		// Name = nameAlg || SHA-256(TPMS_NV_PUBLIC) (Part 1 §16).
		h := sha256.Sum256(want)
		if n := p.Name(); !bytes.Equal(n, append([]byte{0x00, 0x0b}, h[:]...)) {
			t.Fatalf("Name %x", n)
		}
	})

	t.Run("TPMT_PUBLIC SRK", func(t *testing.T) {
		// TPMT_PUBLIC (Part 2 §12.2.4) for the ECC storage key:
		// 0023 (ECC) | 000b (SHA256) | 00030472 (fixedTPM, fixedParent,
		// sensitiveDataOrigin, userWithAuth, noDA, restricted, decrypt) |
		// 0000 authPolicy | 0006 0080 0043 (AES-128-CFB) | 0010 scheme NULL |
		// 0003 (NIST P-256) | 0010 kdf NULL | 0000 0000 (unique x, y empty).
		want := golden(t, "srk_template")
		if got := srkTemplate(); !bytes.Equal(got, want) {
			t.Fatalf("srkTemplate\n got %x\nwant %x", got, want)
		}
		p, err := ParsePublic(want)
		if err != nil {
			t.Fatal(err)
		}
		if p.Type != AlgECC || p.NameAlg != AlgSHA256 || p.CurveID != ECCNistP256 ||
			p.Attributes != 0x00030472 || p.Symmetric != (SymDef{AlgAES, 128, AlgCFB}) {
			t.Fatalf("parsed %+v", p)
		}
		if !bytes.Equal(p.Bytes(), want) {
			t.Fatal("Bytes() differs from input")
		}
		// An ECC public with a real point (as CreatePrimary returns it).
		pt := append(append([]byte(nil), want[:len(want)-4]...), 0, 32)
		pt = append(pt, bytes.Repeat([]byte{1}, 32)...)
		pt = append(pt, 0, 32)
		pt = append(pt, bytes.Repeat([]byte{2}, 32)...)
		q, err := ParsePublic(pt)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(q.X, bytes.Repeat([]byte{1}, 32)) || !bytes.Equal(q.Y, bytes.Repeat([]byte{2}, 32)) {
			t.Fatal("point not parsed")
		}
		h := sha256.Sum256(pt)
		if n := q.Name(); !bytes.Equal(n, append([]byte{0x00, 0x0b}, h[:]...)) {
			t.Fatalf("Name %x", n)
		}
	})

	t.Run("TPMT_PUBLIC sealed", func(t *testing.T) {
		// 0008 (KEYEDHASH) | 000b | 00000452 (fixedTPM, fixedParent,
		// userWithAuth, noDA) | 0000 | 0010 (scheme NULL) | 0000 (unique).
		want := golden(t, "sealed_template")
		if got := sealedTemplate(true); !bytes.Equal(got, want) {
			t.Fatalf("sealedTemplate\n got %x\nwant %x", got, want)
		}
		da := sealedTemplate(false)
		if binary.BigEndian.Uint32(da[4:8]) != 0x00000052 {
			t.Fatalf("DA-protected sealed template attrs %x", da[4:8])
		}
		p, err := ParsePublic(want)
		if err != nil || p.Type != AlgKeyedHash || !bytes.Equal(p.Bytes(), want) {
			t.Fatalf("parse sealed: %+v %v", p, err)
		}
	})

	t.Run("ParsePublic rejects", func(t *testing.T) {
		good := golden(t, "srk_template")
		for i := 0; i < len(good); i++ {
			if _, err := ParsePublic(good[:i]); err == nil {
				t.Fatalf("truncated public (%d bytes) accepted", i)
			}
		}
		if _, err := ParsePublic(append(append([]byte(nil), good...), 0)); err == nil {
			t.Fatal("trailing byte accepted")
		}
		bad := append([]byte(nil), good...)
		bad[1] = 0x01 // RSA: unsupported in this client
		if _, err := ParsePublic(bad); err == nil {
			t.Fatal("unsupported type accepted")
		}
	})
}

// TestCommandGolden checks whole command encodings against the bytes the
// real Windows TPM accepted (probe run).
func TestCommandGolden(t *testing.T) {
	t.Run("CreatePrimary", func(t *testing.T) {
		ft := &fakeTransport{replies: [][]byte{rcOnly(0x101)}}
		_, _, _ = New(ft).CreatePrimaryECC(RHOwner, nil)
		if want := golden(t, "createprimary_cmd_owner"); len(ft.sent) != 1 || !bytes.Equal(ft.sent[0], want) {
			t.Fatalf("CreatePrimary\n got %x\nwant %x", ft.sent, want)
		}
	})
	t.Run("NV_DefineSpace", func(t *testing.T) {
		ft := &fakeTransport{replies: [][]byte{rcOnly(0x101)}}
		_ = New(ft).NVDefineCounter(CofferNVIndex, nil)
		if want := golden(t, "nvdefine_cmd"); len(ft.sent) != 1 || !bytes.Equal(ft.sent[0], want) {
			t.Fatalf("NV_DefineSpace\n got %x\nwant %x", ft.sent, want)
		}
	})
	t.Run("GetCapability", func(t *testing.T) {
		ft := &fakeTransport{replies: [][]byte{rcOnly(0x101)}}
		_, _ = New(ft).getCapability(capTPMProperties, ptFixed, 64)
		if want := golden(t, "getcap_cmd"); len(ft.sent) != 1 || !bytes.Equal(ft.sent[0], want) {
			t.Fatalf("GetCapability\n got %x\nwant %x", ft.sent, want)
		}
	})
	t.Run("Unseal", func(t *testing.T) {
		ft := &fakeTransport{replies: [][]byte{rcOnly(0x101)}}
		_, _ = New(ft).Unseal(0x80000001, PasswordSession(nil))
		if want := golden(t, "unseal_cmd"); len(ft.sent) != 1 || !bytes.Equal(ft.sent[0], want) {
			t.Fatalf("Unseal\n got %x\nwant %x", ft.sent, want)
		}
	})
}

func TestResponseCodeDecode(t *testing.T) {
	cases := []struct {
		rc                                   uint32
		lockout, authFail, nvDefined, handle bool
		text                                 string
	}{
		{0x921, true, false, false, false, "TPM_RC_LOCKOUT"},
		{0x98e, false, true, false, false, "TPM_RC_AUTH_FAIL (session 1)"},
		{0x9a2, false, true, false, false, "TPM_RC_BAD_AUTH (session 1)"},
		{0x14c, false, false, true, false, "TPM_RC_NV_DEFINED"},
		{0x18b, false, false, false, true, "TPM_RC_HANDLE (handle 1)"},
		{0x14a, false, false, false, false, "TPM_RC_NV_UNINITIALIZED"},
		{0x1c4, false, false, false, false, "TPM_RC_VALUE (parameter 1)"},
		{0x80280400, false, false, false, false, "TPM_E_COMMAND_BLOCKED (blocked by Windows TBS)"},
		// An HRESULT whose low bits look like AUTH_FAIL must not decode as one.
		{0x8028098e, false, false, false, false, "HRESULT 0x8028098E (not a TPM_RC)"},
	}
	for _, c := range cases {
		e := &RCError{Code: c.rc}
		if e.IsLockout() != c.lockout || e.IsAuthFail() != c.authFail || e.IsNVDefined() != c.nvDefined || e.IsHandle() != c.handle {
			t.Errorf("0x%x: lockout=%v authFail=%v nvDefined=%v handle=%v", c.rc, e.IsLockout(), e.IsAuthFail(), e.IsNVDefined(), e.IsHandle())
		}
		if !strings.Contains(e.Error(), c.text) {
			t.Errorf("0x%x: Error() = %q, want it to contain %q", c.rc, e.Error(), c.text)
		}
	}
	if !(&RCError{Code: 0x14a}).IsNVUninitialized() {
		t.Error("NV_UNINITIALIZED")
	}
	if !(&RCError{Code: 0x80280400}).IsCommandBlocked() {
		t.Error("COMMAND_BLOCKED")
	}
	var e error = &RCError{Code: 0x921}
	var rc *RCError
	if !errors.As(e, &rc) || rc.Code != 0x921 {
		t.Error("errors.As")
	}
}

func TestParseResponse(t *testing.T) {
	// Good: no sessions, one handle, params.
	r := okResp(false, []uint32{0x80000001}, []byte{1, 2, 3})
	h, p, areas, err := parseResponse(r, 1, 0)
	if err != nil || len(h) != 1 || h[0] != 0x80000001 || !bytes.Equal(p, []byte{1, 2, 3}) || len(areas) != 0 {
		t.Fatalf("no-session parse: %v %x %v", h, p, err)
	}
	// Good: sessions.
	r = okResp(true, nil, []byte{9, 9})
	_, p, areas, err = parseResponse(r, 0, 1)
	if err != nil || !bytes.Equal(p, []byte{9, 9}) || len(areas) != 1 {
		t.Fatalf("session parse: %x %v", p, err)
	}
	// Error code surfaces as *RCError.
	if _, _, _, err := parseResponse(rcOnly(0x921), 0, 0); err == nil {
		t.Fatal("rc not reported")
	} else if rc := (*RCError)(nil); !errors.As(err, &rc) || !rc.IsLockout() {
		t.Fatalf("got %v", err)
	}
	bad := map[string][]byte{
		"short":           {0x80, 0x01, 0, 0},
		"size mismatch":   {0x80, 0x01, 0, 0, 0, 11, 0, 0, 0, 0},
		"bad tag":         {0x12, 0x34, 0, 0, 0, 10, 0, 0, 0, 0},
		"huge size":       {0x80, 0x01, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0},
		"missing handle":  okResp(false, nil, nil),
		"sessions on ST1": okResp(false, nil, []byte{1}),
	}
	for name, raw := range bad {
		nh, ns := 0, 0
		switch name {
		case "missing handle":
			nh = 1
		case "sessions on ST1":
			ns = 1
		}
		if _, _, _, err := parseResponse(raw, nh, ns); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// parameterSize beyond the response.
	r = okResp(true, nil, []byte{1, 2})
	binary.BigEndian.PutUint32(r[10:], 1000)
	if _, _, _, err := parseResponse(r, 0, 1); err == nil {
		t.Fatal("oversized parameterSize accepted")
	}
	// Oversize input refused before parsing.
	big := make([]byte, maxResponse+1)
	copy(big, okResp(false, nil, nil))
	binary.BigEndian.PutUint32(big[2:], uint32(len(big)))
	if _, _, _, err := parseResponse(big, 0, 0); err == nil {
		t.Fatal("oversize response accepted")
	}
}

// FuzzParseResponse: parsing never panics and never returns slices outside
// the input. The seeds run under plain go test.
func FuzzParseResponse(f *testing.F) {
	f.Add(okResp(false, []uint32{0x80000001}, []byte{1, 2, 3}), 1, 0)
	f.Add(okResp(true, nil, []byte{0, 4, 1, 2, 3, 4}), 0, 1)
	f.Add(rcOnly(0x98e), 0, 1)
	f.Add([]byte{0x80, 0x02, 0, 0, 0, 14, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}, 0, 1)
	f.Fuzz(func(t *testing.T, raw []byte, nh, ns int) {
		if nh < 0 || nh > 3 || ns < 0 || ns > 3 {
			return
		}
		h, p, areas, err := parseResponse(raw, nh, ns)
		if err != nil {
			return
		}
		if len(h) != nh || len(areas) != ns || len(p) > len(raw) {
			t.Fatalf("inconsistent parse: %d handles %d areas %d params of %d", len(h), len(areas), len(p), len(raw))
		}
		_, _ = parseNVPublic(p)
		_, _ = ParsePublic(p)
	})
}

func FuzzParsePublic(f *testing.F) {
	for _, s := range []string{
		"0023000b00030472000000060080004300100003001000000000",
		"0008000b00000452000000100000",
	} {
		b, _ := hex.DecodeString(s)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParsePublic(b)
		if err != nil {
			return
		}
		if !bytes.Equal(p.Bytes(), b) {
			t.Fatal("Bytes() differs from accepted input")
		}
	})
}

func TestNVUndefineRefusesMismatch(t *testing.T) {
	foreign := CounterPublic(CofferNVIndex)
	foreign.DataSize = 16 // someone else's index at our handle
	ft := &fakeTransport{replies: [][]byte{nvReadPublicResp(foreign)}}
	err := New(ft).NVUndefine(CofferNVIndex, PasswordSession(nil), CounterPublic(CofferNVIndex))
	if !errors.Is(err, ErrForeignIndex) {
		t.Fatalf("err = %v, want ErrForeignIndex", err)
	}
	if len(ft.sent) != 1 {
		t.Fatalf("%d commands sent; only NV_ReadPublic allowed", len(ft.sent))
	}
	// A matching (written) index is undefined: ReadPublic, then UndefineSpace.
	ours := CounterPublic(CofferNVIndex)
	ours.Attributes |= NVWritten
	ft = &fakeTransport{replies: [][]byte{nvReadPublicResp(ours), okResp(true, nil, nil)}}
	if err := New(ft).NVUndefine(CofferNVIndex, PasswordSession(nil), CounterPublic(CofferNVIndex)); err != nil {
		t.Fatal(err)
	}
	if len(ft.sent) != 2 || binary.BigEndian.Uint32(ft.sent[1][6:]) != ccNVUndefineSpace {
		t.Fatalf("commands: %x", ft.sent)
	}
	// The expected public must itself name the index being undefined.
	ft = &fakeTransport{}
	if err := New(ft).NVUndefine(CofferNVIndex, PasswordSession(nil), CounterPublic(CofferNVIndex+1)); !errors.Is(err, ErrForeignIndex) || len(ft.sent) != 0 {
		t.Fatalf("mismatched expect: %v, %d sent", err, len(ft.sent))
	}
}

func TestNVReadPublicChecksName(t *testing.T) {
	p := CounterPublic(CofferNVIndex)
	raw := nvReadPublicResp(p)
	// Corrupt the last byte of the returned name.
	raw[len(raw)-1] ^= 1
	if _, err := New(&fakeTransport{replies: [][]byte{raw}}).NVReadPublic(CofferNVIndex); err == nil {
		t.Fatal("name mismatch accepted")
	}
	// Index mismatch.
	q := CounterPublic(CofferNVIndex + 1)
	if _, err := New(&fakeTransport{replies: [][]byte{nvReadPublicResp(q)}}).NVReadPublic(CofferNVIndex); err == nil {
		t.Fatal("index mismatch accepted")
	}
	got, err := New(&fakeTransport{replies: [][]byte{nvReadPublicResp(p)}}).NVReadPublic(CofferNVIndex)
	if err != nil || !got.Equal(p) {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestNVReadCounter(t *testing.T) {
	var d buf
	d.tpm2b([]byte{0, 0, 0, 0, 0, 0, 1, 2})
	ft := &fakeTransport{replies: [][]byte{okResp(true, nil, d)}}
	v, err := New(ft).NVReadCounter(CofferNVIndex)
	if err != nil || v != 0x0102 {
		t.Fatalf("%d %v", v, err)
	}
	// Wrong size refused.
	var s buf
	s.tpm2b([]byte{1, 2, 3})
	if _, err := New(&fakeTransport{replies: [][]byte{okResp(true, nil, s)}}).NVReadCounter(CofferNVIndex); err == nil {
		t.Fatal("3-byte counter accepted")
	}
	// Uninitialized counter surfaces as an RCError.
	_, err = New(&fakeTransport{replies: [][]byte{rcOnly(0x14a)}}).NVReadCounter(CofferNVIndex)
	var rc *RCError
	if !errors.As(err, &rc) || !rc.IsNVUninitialized() {
		t.Fatalf("got %v", err)
	}
}

func TestGetRandomBounds(t *testing.T) {
	if _, err := New(&fakeTransport{}).GetRandom(0); err == nil {
		t.Fatal("n=0 accepted")
	}
	if _, err := New(&fakeTransport{}).GetRandom(maxRandom + 1); err == nil {
		t.Fatal("n too large accepted")
	}
	var a, b buf
	a.tpm2b(bytes.Repeat([]byte{7}, 32))
	b.tpm2b(bytes.Repeat([]byte{8}, 8))
	ft := &fakeTransport{replies: [][]byte{okResp(false, nil, a), okResp(false, nil, b)}}
	got, err := New(ft).GetRandom(40)
	if err != nil || len(got) != 40 || got[39] != 8 {
		t.Fatalf("%x %v", got, err)
	}
	// A TPM returning more than asked is an error.
	var c buf
	c.tpm2b(bytes.Repeat([]byte{7}, 33))
	if _, err := New(&fakeTransport{replies: [][]byte{okResp(false, nil, c)}}).GetRandom(32); err == nil {
		t.Fatal("oversized GetRandom reply accepted")
	}
}

func TestGetCapabilityProperties(t *testing.T) {
	capResp := func(more byte, props ...uint32) []byte {
		var b buf
		b.u8(more)
		b.u32(capTPMProperties)
		b.u32(uint32(len(props) / 2))
		for _, p := range props {
			b.u32(p)
		}
		return okResp(false, nil, b)
	}
	ft := &fakeTransport{replies: [][]byte{
		capResp(1, 0x100, 0x322E3000, 0x105, 0x49424D00),
		capResp(0, 0x106, 1, 0x200, 99), // 0x200 belongs to PT_VAR: stop the fixed group
		capResp(0, 0x200, 0x00000004, 0x20E, 0),
	}}
	m, err := New(ft).GetCapabilityProperties()
	if err != nil {
		t.Fatal(err)
	}
	if m[0x100] != 0x322E3000 || m[0x105] != 0x49424D00 || m[0x106] != 1 || m[0x200] != 4 || len(m) != 5 {
		t.Fatalf("%v", m)
	}
}

// nvReadPublicResp builds an NV_ReadPublic response for p.
func nvReadPublicResp(p NVPublic) []byte {
	var b buf
	b.tpm2b(p.marshal())
	b.tpm2b(p.Name())
	return okResp(false, nil, b)
}
