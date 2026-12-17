package chain

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"coffer/internal/team/wire"
)

func sample(k Kind) Record {
	return Record{
		Kind: k, Time: 1_700_000_000,
		Actor: [32]byte{1}, Subject: [32]byte{2},
		Scope: "ops", Item: [16]byte{3}, V: 7,
		Grant: [16]byte{4}, Group: [16]byte{5},
		Digest: [32]byte{6}, Body: []byte("signed object"),
	}
}

func TestRecordRoundTrip(t *testing.T) {
	names := []string{"version", "request", "approval", "grant", "release", "revoke", "deny",
		"event", "group-key", "wraps", "rewraps", "setting", "alert", "flag", "bad-report"}
	for i, name := range names {
		k := Kind(i + 1)
		if k.String() != name {
			t.Errorf("kind %d is %q, want %q", k, k.String(), name)
		}
		r := sample(k)
		b := r.Marshal()
		if !bytes.HasPrefix(b, []byte("coffer-chain-v1")) || len(Label) != 15 {
			t.Fatalf("%s: encoding does not start with the label", name)
		}
		got, err := Unmarshal(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Kind != r.Kind || got.Time != r.Time || got.Actor != r.Actor || got.Subject != r.Subject ||
			got.Scope != r.Scope || got.Item != r.Item || got.V != r.V || got.Grant != r.Grant ||
			got.Group != r.Group || got.Digest != r.Digest || !bytes.Equal(got.Body, r.Body) {
			t.Fatalf("%s: round trip changed the record: %+v", name, got)
		}
		if !bytes.Equal(got.Marshal(), b) {
			t.Fatalf("%s: re-marshal differs", name)
		}
	}
	// An empty body and a negative time round-trip too.
	r := sample(KindEvent)
	r.Body, r.Time = nil, -5
	got, err := Unmarshal(r.Marshal())
	if err != nil || got.Time != -5 || len(got.Body) != 0 {
		t.Fatalf("empty body: %+v %v", got, err)
	}
}

func TestRecordRefuses(t *testing.T) {
	good := sample(KindVersion)
	if _, err := Unmarshal(good.Marshal()); err != nil {
		t.Fatal(err)
	}
	for name, mk := range map[string]func() []byte{
		"kind 0":     func() []byte { r := good; r.Kind = 0; return r.Marshal() },
		"kind 18":    func() []byte { r := good; r.Kind = KindFetch + 1; return r.Marshal() },
		"scope 129":  func() []byte { r := good; r.Scope = strings.Repeat("s", MaxScope+1); return r.Marshal() },
		"body 16K+1": func() []byte { r := good; r.Body = make([]byte, MaxBody+1); return r.Marshal() },
		"trailing":   func() []byte { return append(good.Marshal(), 0) },
		"truncated":  func() []byte { b := good.Marshal(); return b[:len(b)-1] },
		"bad label":  func() []byte { b := good.Marshal(); b[0] ^= 1; return b },
		"empty":      func() []byte { return nil },
	} {
		if _, err := Unmarshal(mk()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, c := range []struct {
		name string
		r    Record
	}{
		{"scope 128", func() Record { r := good; r.Scope = strings.Repeat("s", MaxScope); return r }()},
		{"body 16K", func() Record { r := good; r.Body = make([]byte, MaxBody); return r }()},
	} {
		b := c.r.Marshal()
		if len(b) > MaxRecord {
			t.Errorf("%s: %d bytes exceed MaxRecord", c.name, len(b))
		}
		if _, err := Unmarshal(b); err != nil {
			t.Errorf("%s refused: %v", c.name, err)
		}
	}
	if _, err := Unmarshal(append(good.Marshal(), 0)); !errors.Is(err, wire.ErrTrailing) {
		t.Errorf("trailing byte: %v", err)
	}
	if _, err := Unmarshal(func() []byte { r := good; r.Kind = KindFetch + 1; return r.Marshal() }()); !errors.Is(err, ErrKind) {
		t.Errorf("kind 16: %v", err)
	}
}

func TestRefRoundTrip(t *testing.T) {
	r := Ref{Shard: [32]byte{1}, Size: 9, Root: [32]byte{2}}
	b := r.Marshal()
	if len(b) != 72 {
		t.Fatalf("Ref is %d bytes", len(b))
	}
	got, err := UnmarshalRef(b)
	if err != nil || got != r {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := UnmarshalRef(b[:71]); err == nil {
		t.Error("short Ref accepted")
	}
	if _, err := UnmarshalRef(append(b, 0)); err == nil {
		t.Error("long Ref accepted")
	}
}

func TestFlagRoundTrip(t *testing.T) {
	for reason := FlagReleased; reason <= FlagGroupGrant; reason++ {
		f := Flag{Item: [16]byte{1}, V: 3, Scope: "ops", Reason: reason, Member: [32]byte{4}, Time: 99}
		b := f.Marshal()
		got, err := UnmarshalFlag(b)
		if err != nil || got != f || !bytes.Equal(got.Marshal(), b) {
			t.Fatalf("reason %d: %+v %v", reason, got, err)
		}
	}
	good := Flag{Scope: "x", Reason: FlagReleased}
	for name, b := range map[string][]byte{
		"reason 0":  Flag{Reason: 0}.Marshal(),
		"reason 5":  Flag{Reason: 5}.Marshal(),
		"scope 129": Flag{Reason: 1, Scope: strings.Repeat("s", MaxScope+1)}.Marshal(),
		"trailing":  append(good.Marshal(), 1),
		"truncated": good.Marshal()[:10],
	} {
		if _, err := UnmarshalFlag(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestFilterMatch(t *testing.T) {
	r := sample(KindApproval)
	r.Time = 100
	other := [32]byte{9}
	for _, c := range []struct {
		name string
		f    Filter
		want bool
	}{
		{"item", Filter{By: ByItem, Item: r.Item}, true},
		{"other item", Filter{By: ByItem, Item: [16]byte{8}}, false},
		{"member as actor", Filter{By: ByMember, Member: r.Actor}, true},
		{"member as subject", Filter{By: ByMember, Member: r.Subject}, true},
		{"other member", Filter{By: ByMember, Member: other}, false},
		{"scope", Filter{By: ByScope, Scope: "ops"}, true},
		{"other scope", Filter{By: ByScope, Scope: "dev"}, false},
		{"no by", Filter{Item: r.Item, Scope: "ops", Member: r.Actor}, false},
	} {
		if got := c.f.Match(r); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
		// Since at or before the record's time keeps the verdict; after drops it.
		for _, since := range []int64{0, 99, 100} {
			f := c.f
			f.Since = since
			if got := f.Match(r); got != c.want {
				t.Errorf("%s since %d: %v", c.name, since, got)
			}
		}
		f := c.f
		f.Since = 101
		if f.Match(r) {
			t.Errorf("%s since 101 matched", c.name)
		}
	}
}

func TestFilterRoundTrip(t *testing.T) {
	f := Filter{By: ByScope, Item: [16]byte{1}, Member: [32]byte{2}, Scope: "ops", Since: -4}
	b := f.Marshal()
	got, err := UnmarshalFilter(b)
	if err != nil || got != f {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := UnmarshalFilter(Filter{By: ByMember, Member: [32]byte{2}}.Marshal()); err != nil {
		t.Fatal("a member filter refused")
	}
	for name, bad := range map[string][]byte{
		"by 0":      Filter{}.Marshal(),
		"by 4":      Filter{By: 4}.Marshal(),
		"trailing":  append(b, 0),
		"truncated": b[:len(b)-1],
		"scope 129": Filter{By: ByScope, Scope: strings.Repeat("s", MaxScope+1)}.Marshal(),
		// A zero member would match every record with no subject.
		"by member, zero member": Filter{By: ByMember, Item: [16]byte{1}}.Marshal(),
	} {
		if _, err := UnmarshalFilter(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestLogChainID: the log chain's id is SHA-256 of the label and the team
// id, so it is the same for a team whatever its log node's key, and differs
// between teams.
func TestLogChainID(t *testing.T) {
	a, b := [16]byte{1}, [16]byte{2}
	if LogChainID(a) != sha256.Sum256(append([]byte("coffer chain log\x00"), a[:]...)) {
		t.Fatal("not SHA-256(label ‖ team)")
	}
	if LogChainID(a) != LogChainID(a) || LogChainID(a) == LogChainID(b) {
		t.Fatal("not a function of the team id alone")
	}
}
