package vault

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"coffer/internal/hw/soft"
)

func validFile(t *testing.T) (*env, []byte) {
	t.Helper()
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	putAll(t, v, sampleItems()[:1])
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	b, err := os.ReadFile(e.path)
	if err != nil {
		t.Fatal(err)
	}
	return e, b
}

func TestFileLayout(t *testing.T) {
	_, b := validFile(t)
	if !bytes.HasPrefix(b, []byte("COFFER\x00\x01")) {
		t.Fatalf("bad prefix %q", b[:8])
	}
	hl := binary.BigEndian.Uint32(b[8:12])
	hdr := b[12 : 12+hl]
	var m map[string]any
	if err := json.Unmarshal(hdr, &m); err != nil {
		t.Fatalf("header not JSON: %v", err)
	}
	for _, k := range []string{"vault_id", "generation", "kdf", "slots", "recovery_pub", "backup_sign_pub"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("header lacks %s", k)
		}
	}
	bl := binary.BigEndian.Uint32(b[12+hl : 16+hl])
	if int(16+hl+bl) != len(b) {
		t.Fatal("body length does not end the file")
	}
}

func TestParseFileRejectsMalformed(t *testing.T) {
	_, good := validFile(t)
	hl := binary.BigEndian.Uint32(good[8:12])
	mut := func(f func(b []byte) []byte) []byte { return f(bytes.Clone(good)) }
	cases := map[string][]byte{
		"empty":     {},
		"short":     good[:10],
		"bad magic": mut(func(b []byte) []byte { b[0] = 'X'; return b }),
		"version 2": mut(func(b []byte) []byte { b[7] = 2; return b }),
		"header len past EOF": mut(func(b []byte) []byte {
			binary.BigEndian.PutUint32(b[8:12], uint32(len(b)))
			return b
		}),
		"header len huge": mut(func(b []byte) []byte {
			binary.BigEndian.PutUint32(b[8:12], 0xFFFFFFFF)
			return b
		}),
		"body len past EOF": mut(func(b []byte) []byte {
			binary.BigEndian.PutUint32(b[12+hl:16+hl], uint32(len(b)))
			return b
		}),
		"trailing bytes": append(bytes.Clone(good), 0),
		"truncated body": good[:len(good)-1],
	}
	for name, b := range cases {
		if _, _, _, err := parseFile(b); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: err = %v, want ErrFormat", name, err)
		}
	}
	if _, _, _, err := parseFile(good); err != nil {
		t.Fatalf("good file: %v", err)
	}
}

// rewriteHeader decodes the header into a generic map, applies f, and
// reassembles the file with the original body.
func rewriteHeader(t *testing.T, file []byte, f func(m map[string]any) []byte) []byte {
	t.Helper()
	_, hb, body, err := parseFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(hb, &m); err != nil {
		t.Fatal(err)
	}
	return mustEncodeFile(t, f(m), body)
}

func remarshal(m map[string]any) []byte {
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

func TestHeaderValidation(t *testing.T) {
	e, good := validFile(t)
	kdf := func(k string, v any) func(map[string]any) []byte {
		return func(m map[string]any) []byte {
			m["kdf"].(map[string]any)[k] = v
			return remarshal(m)
		}
	}
	slot0 := func(k string, v any) func(map[string]any) []byte {
		return func(m map[string]any) []byte {
			m["slots"].([]any)[0].(map[string]any)[k] = v
			return remarshal(m)
		}
	}
	cases := map[string]func(map[string]any) []byte{
		"time 0":           kdf("time", 0),
		"threads 0":        kdf("threads", 0),
		"memory too small": kdf("memory", 1024),
		"memory too big":   kdf("memory", 8*1024*1024),
		// A-04: an edited header must not make every unlock allocate
		// gigabytes or run for minutes before anything is authenticated.
		"memory over 1 GiB": kdf("memory", 1024*1024+1),
		"time over 8":       kdf("time", 9),
		"threads over 16":   kdf("threads", 17),
		"short salt":        kdf("salt", "AAAA"),
		"unknown field": func(m map[string]any) []byte {
			m["evil"] = true
			return remarshal(m)
		},
		"unknown kdf field": kdf("extra", 1),
		"trailing token": func(m map[string]any) []byte {
			return append(remarshal(m), []byte(` {}`)...)
		},
		"bad vault id":      func(m map[string]any) []byte { m["vault_id"] = "AAAA"; return remarshal(m) },
		"bad recovery pub":  func(m map[string]any) []byte { m["recovery_pub"] = "AAAA"; return remarshal(m) },
		"bad backup pub":    func(m map[string]any) []byte { m["backup_sign_pub"] = "AAAA"; return remarshal(m) },
		"no slots":          func(m map[string]any) []byte { m["slots"] = []any{}; return remarshal(m) },
		"unknown slot type": slot0("type", "team"),
		"expires on device": slot0("expires", "2030-01-01T00:00:00Z"),
		// Final-review M5: the backend name reaches error text and the
		// audit log, so it is bounded.
		"long backend name":     slot0("backend", strings.Repeat("a", 65)),
		"backend name controls": slot0("backend", "tpm2\n\u202elinux"),
		"backend name upper":    slot0("backend", "TPM2"),
		"two recovery slots": func(m map[string]any) []byte {
			s := m["slots"].([]any)
			for _, x := range s {
				x.(map[string]any)["type"] = "recovery"
			}
			return remarshal(m)
		},
		"not json": func(map[string]any) []byte { return []byte("{") },
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			b := rewriteHeader(t, good, f)
			// Rejected by header parsing itself, before any key derivation.
			if _, _, _, perr := parseFile(b); !errors.Is(perr, ErrFormat) {
				t.Fatalf("parseFile err = %v, want ErrFormat", perr)
			}
			if err := os.WriteFile(e.path, b, 0o600); err != nil {
				t.Fatal(err)
			}
			var err error
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("panic: %v", r)
					}
				}()
				_, err = Open(e.path, pass, e.be, e.ctr)
			}()
			if !errors.Is(err, ErrFormat) {
				t.Fatalf("err = %v, want ErrFormat", err)
			}
		})
	}
}

func TestBodyGenerationMismatch(t *testing.T) {
	// A header with a bumped generation but an otherwise authentic body
	// cannot be produced without the VDK; simulate via the internal sealer.
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	b, err := v.encodeWith(v.hdr.Generation+1, v.hdr.Generation+8)
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	if err := os.WriteFile(e.path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(e.path, pass, e.be, e.ctr); !errors.Is(err, ErrFormat) {
		t.Fatalf("err = %v, want ErrFormat", err)
	}
}

// mustEncodeFile is encodeFile for test fixtures, which pass valid lengths.
func mustEncodeFile(t testing.TB, hdr, body []byte) []byte {
	t.Helper()
	b, err := encodeFile(hdr, body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// encodeFile refuses a header parseFile would refuse, so a save can never
// write a vault that does not open (a body over the u32 field, 4 GiB, is
// refused the same way; too large to allocate in a test).
func TestEncodeFileRefusesBadHeader(t *testing.T) {
	for name, hdr := range map[string][]byte{
		"empty":    nil,
		"too long": bytes.Repeat([]byte{' '}, maxHeaderLen+1),
	} {
		if _, err := encodeFile(hdr, []byte("body")); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v, want ErrFormat", name, err)
		}
	}
	at := bytes.Repeat([]byte{' '}, maxHeaderLen)
	b, err := encodeFile(at, []byte("body"))
	if err != nil {
		t.Fatalf("header at the limit: %v", err)
	}
	if got := binary.BigEndian.Uint32(b[len(magic)+1 : prefixLen]); got != maxHeaderLen {
		t.Fatalf("header length field %d", got)
	}
}
