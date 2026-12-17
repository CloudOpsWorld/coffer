package proto

import (
	"bytes"
	"testing"

	"coffer/internal/team/wire"
)

// FuzzUnmarshalSetting: a decoded setting is canonical, so the same
// setting has exactly one encoding (the server matches pending bodies by
// their bytes).
func FuzzUnmarshalSetting(f *testing.F) {
	for _, s := range [][]byte{testRulesSetting().Marshal(), testDecoySetting().Marshal(), nil} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := UnmarshalSetting(b)
		if err != nil {
			return
		}
		if !bytes.Equal(s.Marshal(), b) {
			t.Fatal("a decoded setting does not re-encode to its bytes")
		}
	})
}

func FuzzUnmarshalSettingList(f *testing.F) {
	body := testRulesSetting().Marshal()
	sig := wire.Signed{Alg: wire.AlgEd25519, Signer: [32]byte{1}, Sig: make([]byte, 64)}
	l := SettingList{Entries: []SettingEntry{{Body: body, Sigs: []wire.Signed{sig}, Pending: true}}, More: true}
	fuzzRoundTrip(f, [][]byte{l.Marshal(), SettingList{}.Marshal(), nil}, UnmarshalSettingList)
}

func FuzzUnmarshalSettingsReq(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{SettingsReq{Kind: SettingAlertRules}.Marshal(), SettingsReq{Kind: SettingDecoy, Scope: "ops", After: [16]byte{9}}.Marshal(), nil},
		UnmarshalSettingsReq)
}

func FuzzUnmarshalSettingResult(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{SettingResult{Applied: true, Have: 2, Need: 2}.Marshal(), {0, 1, 2}, nil}, UnmarshalSettingResult)
}

// FuzzUnmarshalSettingEntry: one entry (a chain record's body, Task 11)
// decodes canonically: what decodes re-encodes to its bytes.
func FuzzUnmarshalSettingEntry(f *testing.F) {
	body := testDecoySetting().Marshal()
	sigs := []wire.Signed{{Alg: wire.AlgEd25519, Signer: [32]byte{1}, Sig: make([]byte, 64)}, {Alg: wire.AlgEd25519, Signer: [32]byte{2}, Sig: make([]byte, 64)}}
	for _, s := range [][]byte{SettingEntry{Body: body, Sigs: sigs}.Marshal(), SettingEntry{Body: body, Sigs: sigs[:1], Pending: true}.Marshal(), nil} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := UnmarshalSettingEntry(b)
		if err != nil {
			return
		}
		if !bytes.Equal(e.Marshal(), b) {
			t.Fatal("a decoded entry does not re-encode to its bytes")
		}
		for _, sg := range e.Sigs {
			if sg.Domain != DomainSetting || !bytes.Equal(sg.Body, e.Body) {
				t.Fatal("a signature's implied domain or body is not set")
			}
		}
	})
}
