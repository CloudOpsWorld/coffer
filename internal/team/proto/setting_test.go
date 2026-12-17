package proto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"strings"
	"testing"

	"coffer/internal/team/wire"
)

// ruleOf is rs's setting of rule r (the zero value if none).
func ruleOf(rs []RuleSetting, r uint8) RuleSetting {
	for _, x := range rs {
		if x.Rule == r {
			return x
		}
	}
	return RuleSetting{}
}

// withRule is DefaultRules with rule r replaced by edit(r's default).
func withRule(r uint8, edit func(*RuleSetting)) []RuleSetting {
	rs := DefaultRules()
	for i := range rs {
		if rs[i].Rule == r {
			edit(&rs[i])
		}
	}
	return rs
}

// TestDefaultRulesPinned: the defaults are the plan's table (P6-9).
func TestDefaultRulesPinned(t *testing.T) {
	want := []RuleSetting{
		{Rule: RuleRequestBurst, N: 20, Window: 3600},
		{Rule: RuleOffHours, N: 20, Share: 2},
		{Rule: RuleLateUse, N: 5, Share: 80, Part: 10},
		{Rule: RuleAfterDenial, N: 2, Window: 7 * 24 * 3600},
		{Rule: RuleRefusedConnections, N: 50, Window: 600},
	}
	if got := DefaultRules(); !slices.Equal(got, want) {
		t.Fatalf("DefaultRules %+v, want %+v", got, want)
	}
}

// TestCheckRules: the defaults pass; each bound passes and one step past
// it is refused; a missing rule, a duplicate, an unsorted list, rule 6
// and a non-zero field the table does not list are refused.
func TestCheckRules(t *testing.T) {
	if err := CheckRules(DefaultRules()); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	type bound struct {
		rule   uint8
		field  string
		lo, hi uint32
	}
	set := func(rs *RuleSetting, field string, v uint32) {
		switch field {
		case "n":
			rs.N = v
		case "window":
			rs.Window = v
		case "share":
			rs.Share = uint8(v)
		case "part":
			rs.Part = uint8(v)
		}
	}
	for _, b := range []bound{
		{RuleRequestBurst, "n", 3, 500}, {RuleRequestBurst, "window", 600, 86400},
		{RuleOffHours, "n", 10, 1000}, {RuleOffHours, "share", 1, 20},
		{RuleLateUse, "n", 2, 100}, {RuleLateUse, "share", 50, 100}, {RuleLateUse, "part", 5, 50},
		{RuleAfterDenial, "n", 1, 10}, {RuleAfterDenial, "window", 3600, 30 * 24 * 3600},
		{RuleRefusedConnections, "n", 10, 100_000}, {RuleRefusedConnections, "window", 60, 86400},
	} {
		for _, c := range []struct {
			v  uint32
			ok bool
		}{{b.lo, true}, {b.hi, true}, {b.lo - 1, false}, {b.hi + 1, false}} {
			rs := withRule(b.rule, func(r *RuleSetting) { set(r, b.field, c.v) })
			if err := CheckRules(rs); (err == nil) != c.ok {
				t.Errorf("rule %s %s = %d: %v, want ok %v", RuleName(b.rule), b.field, c.v, err, c.ok)
			}
		}
	}
	bad := map[string][]RuleSetting{
		"a missing rule":      DefaultRules()[:4],
		"a duplicate rule":    append(DefaultRules()[:4], DefaultRules()[3]),
		"unsorted":            append([]RuleSetting{DefaultRules()[1], DefaultRules()[0]}, DefaultRules()[2:]...),
		"rule 6":              append(DefaultRules(), RuleSetting{Rule: RuleTopUse, N: 5}),
		"rule 0":              append([]RuleSetting{{Rule: 0}}, DefaultRules()...),
		"none":                nil,
		"window on off-hours": withRule(RuleOffHours, func(r *RuleSetting) { r.Window = 3600 }),
		"part on off-hours":   withRule(RuleOffHours, func(r *RuleSetting) { r.Part = 10 }),
		"share on burst":      withRule(RuleRequestBurst, func(r *RuleSetting) { r.Share = 10 }),
		"part on burst":       withRule(RuleRequestBurst, func(r *RuleSetting) { r.Part = 10 }),
		"window on late-use":  withRule(RuleLateUse, func(r *RuleSetting) { r.Window = 3600 }),
		"share on denial":     withRule(RuleAfterDenial, func(r *RuleSetting) { r.Share = 10 }),
		"part on refused":     withRule(RuleRefusedConnections, func(r *RuleSetting) { r.Part = 10 }),
	}
	for name, rs := range bad {
		if err := CheckRules(rs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestMoreSensitive (P6-9): for each rule, each field moved one step
// tighter is accepted and one step looser refused; a change that tightens
// one field and loosens another is refused; another rule is refused.
func TestMoreSensitive(t *testing.T) {
	type step struct {
		rule  uint8
		field string
		// tighter is the field moved one step in the sensitive direction.
		tighter func(r *RuleSetting)
		looser  func(r *RuleSetting)
	}
	steps := []step{
		{RuleRequestBurst, "n", func(r *RuleSetting) { r.N-- }, func(r *RuleSetting) { r.N++ }},
		{RuleRequestBurst, "window", func(r *RuleSetting) { r.Window++ }, func(r *RuleSetting) { r.Window-- }},
		{RuleOffHours, "n", func(r *RuleSetting) { r.N-- }, func(r *RuleSetting) { r.N++ }},
		{RuleOffHours, "share", func(r *RuleSetting) { r.Share++ }, func(r *RuleSetting) { r.Share-- }},
		{RuleLateUse, "n", func(r *RuleSetting) { r.N-- }, func(r *RuleSetting) { r.N++ }},
		{RuleLateUse, "share", func(r *RuleSetting) { r.Share-- }, func(r *RuleSetting) { r.Share++ }},
		{RuleLateUse, "part", func(r *RuleSetting) { r.Part++ }, func(r *RuleSetting) { r.Part-- }},
		{RuleAfterDenial, "n", func(r *RuleSetting) { r.N-- }, func(r *RuleSetting) { r.N++ }},
		{RuleAfterDenial, "window", func(r *RuleSetting) { r.Window++ }, func(r *RuleSetting) { r.Window-- }},
		{RuleRefusedConnections, "n", func(r *RuleSetting) { r.N-- }, func(r *RuleSetting) { r.N++ }},
		{RuleRefusedConnections, "window", func(r *RuleSetting) { r.Window++ }, func(r *RuleSetting) { r.Window-- }},
	}
	for _, s := range steps {
		cur := ruleOf(DefaultRules(), s.rule)
		if !MoreSensitive(cur, cur) {
			t.Errorf("%s: unchanged refused", RuleName(s.rule))
		}
		tight, loose := cur, cur
		s.tighter(&tight)
		s.looser(&loose)
		if !MoreSensitive(cur, tight) {
			t.Errorf("%s %s one step tighter: refused", RuleName(s.rule), s.field)
		}
		if MoreSensitive(cur, loose) {
			t.Errorf("%s %s one step looser: accepted", RuleName(s.rule), s.field)
		}
	}
	// One field tighter, another looser, in each rule with two fields.
	for i := 0; i+1 < len(steps); i++ {
		a, b := steps[i], steps[i+1]
		if a.rule != b.rule {
			continue
		}
		cur := ruleOf(DefaultRules(), a.rule)
		mixed := cur
		a.tighter(&mixed)
		b.looser(&mixed)
		if MoreSensitive(cur, mixed) {
			t.Errorf("%s: %s tighter and %s looser accepted", RuleName(a.rule), a.field, b.field)
		}
		mixed = cur
		a.looser(&mixed)
		b.tighter(&mixed)
		if MoreSensitive(cur, mixed) {
			t.Errorf("%s: %s looser and %s tighter accepted", RuleName(a.rule), a.field, b.field)
		}
	}
	if MoreSensitive(ruleOf(DefaultRules(), RuleRequestBurst), ruleOf(DefaultRules(), RuleRefusedConnections)) {
		t.Error("another rule accepted")
	}
}

func testRulesSetting() Setting {
	return Setting{TeamID: [16]byte{7}, Kind: SettingAlertRules, Seq: 3, LogSize: 12, Rules: withRule(RuleRequestBurst, func(r *RuleSetting) { r.N = 10 })}
}

func testDecoySetting() Setting {
	return Setting{TeamID: [16]byte{7}, Kind: SettingDecoy, Seq: 1, LogSize: 4, Scope: "ops", Item: [16]byte{0xbe}, Decoy: true}
}

// TestSettingCodec: both kinds round-trip; a malformed setting is refused.
func TestSettingCodec(t *testing.T) {
	for _, s := range []Setting{testRulesSetting(), testDecoySetting(), {TeamID: [16]byte{1}, Kind: SettingDecoy, Seq: 9, LogSize: 1, Scope: "x", Item: [16]byte{1}}} {
		b := s.Marshal()
		got, err := UnmarshalSetting(b)
		if err != nil || !slices.Equal(got.Rules, s.Rules) || got.Kind != s.Kind || got.Seq != s.Seq || got.LogSize != s.LogSize || got.Scope != s.Scope ||
			got.Item != s.Item || got.Decoy != s.Decoy || got.TeamID != s.TeamID {
			t.Fatalf("round trip of %+v: %+v %v", s, got, err)
		}
		if !bytes.Equal(got.Marshal(), b) {
			t.Fatal("re-encoding differs")
		}
	}
	bad := map[string]Setting{
		"unknown kind":        {Kind: 3, Seq: 1},
		"kind 0":              {Kind: 0, Seq: 1, Rules: DefaultRules()},
		"seq 0":               func() Setting { s := testRulesSetting(); s.Seq = 0; return s }(),
		"log size 0":          func() Setting { s := testDecoySetting(); s.LogSize = 0; return s }(),
		"rules with a scope":  func() Setting { s := testRulesSetting(); s.Scope = "ops"; return s }(),
		"rules with an item":  func() Setting { s := testRulesSetting(); s.Item[0] = 1; return s }(),
		"rules with decoy":    func() Setting { s := testRulesSetting(); s.Decoy = true; return s }(),
		"rules out of bounds": func() Setting { s := testRulesSetting(); s.Rules[0].N = 501; return s }(),
		"rules missing one":   func() Setting { s := testRulesSetting(); s.Rules = s.Rules[1:]; return s }(),
		"decoy with rules":    func() Setting { s := testDecoySetting(); s.Rules = DefaultRules(); return s }(),
		"decoy no scope":      func() Setting { s := testDecoySetting(); s.Scope = ""; return s }(),
		"decoy no item":       func() Setting { s := testDecoySetting(); s.Item = [16]byte{}; return s }(),
		"decoy bad scope":     func() Setting { s := testDecoySetting(); s.Scope = "a\nb"; return s }(),
		"decoy long scope":    func() Setting { s := testDecoySetting(); s.Scope = strings.Repeat("s", 129); return s }(),
	}
	for name, s := range bad {
		if _, err := UnmarshalSetting(s.Marshal()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	b := testDecoySetting().Marshal()
	i := bytes.LastIndexByte(b, 1) // the decoy flag
	b2 := slices.Clone(b)
	b2[i] = 2
	if _, err := UnmarshalSetting(b2); err == nil {
		t.Error("decoy flag 2 accepted")
	}
	if _, err := UnmarshalSetting(append(testRulesSetting().Marshal(), 0)); err == nil {
		t.Error("trailing byte accepted")
	}
	if _, err := UnmarshalSetting(make([]byte, MaxBodySetting+1)); err == nil {
		t.Error("over-long body accepted")
	}
}

// TestSettingMessages: SettingResult, SettingsReq and SettingList
// round-trip; their decoders refuse what is malformed.
func TestSettingMessages(t *testing.T) {
	r := SettingResult{Applied: true, Have: 2, Need: 2}
	if got, err := UnmarshalSettingResult(r.Marshal()); err != nil || got != r {
		t.Fatalf("result %+v %v", got, err)
	}
	if _, err := UnmarshalSettingResult([]byte{2, 1, 2}); err == nil {
		t.Error("result applied 2 accepted")
	}
	if _, err := UnmarshalSettingResult([]byte{0, 1, 2, 0}); err == nil {
		t.Error("result trailing byte accepted")
	}
	for _, q := range []SettingsReq{{Kind: SettingAlertRules}, {Kind: SettingDecoy, Scope: "ops"}, {Kind: SettingDecoy, Scope: "ops", After: [16]byte{1, 2}}} {
		if got, err := UnmarshalSettingsReq(q.Marshal()); err != nil || got != q {
			t.Fatalf("req %+v: %+v %v", q, got, err)
		}
	}
	for name, q := range map[string]SettingsReq{
		"rules with a scope": {Kind: SettingAlertRules, Scope: "ops"},
		"rules with a page":  {Kind: SettingAlertRules, After: [16]byte{1}},
		"unknown kind":       {Kind: 9},
		"decoys no scope":    {Kind: SettingDecoy},
		"long scope":         {Kind: SettingDecoy, Scope: strings.Repeat("s", 129)},
	} {
		if _, err := UnmarshalSettingsReq(q.Marshal()); err == nil {
			t.Errorf("req %s: accepted", name)
		}
	}
	if n, _ := MaxBody(TypeSettings); n != 1+4+128+16 || len(SettingsReq{Kind: SettingDecoy, Scope: strings.Repeat("s", 128), After: [16]byte{1}}.Marshal()) != n {
		t.Errorf("TypeSettings cap %d", n)
	}
	if n, _ := MaxBody(TypePostSetting); n != 4+MaxBodySetting {
		t.Errorf("TypePostSetting cap %d", n)
	}

	_, k1, _ := ed25519.GenerateKey(rand.Reader)
	_, k2, _ := ed25519.GenerateKey(rand.Reader)
	body := testRulesSetting().Marshal()
	s1, s2 := wire.Sign(k1, DomainSetting, body), wire.Sign(k2, DomainSetting, body)
	if bytes.Compare(s1.Signer[:], s2.Signer[:]) > 0 {
		s1, s2 = s2, s1
	}
	l := SettingList{Entries: []SettingEntry{{Body: body, Sigs: []wire.Signed{s1, s2}}, {Body: body, Sigs: []wire.Signed{s1}, Pending: true}}, More: true}
	got, err := UnmarshalSettingList(l.Marshal())
	if err != nil || len(got.Entries) != 2 || !got.Entries[1].Pending || got.Entries[0].Pending || !got.More {
		t.Fatalf("list %+v %v", got, err)
	}
	for _, e := range got.Entries {
		for _, s := range e.Sigs {
			if s.Domain != DomainSetting || !bytes.Equal(s.Body, body) {
				t.Fatalf("decoded signature %+v not bound to the entry's body and domain", s)
			}
		}
	}
	keys := map[[32]byte]ed25519.PublicKey{}
	for _, k := range []ed25519.PrivateKey{k1, k2} {
		pub := k.Public().(ed25519.PublicKey)
		keys[wire.KeyID(pub)] = pub
	}
	for _, s := range got.Entries[0].Sigs {
		if err := s.Verify(keys[s.Signer]); err != nil {
			t.Fatalf("decoded signature does not verify: %v", err)
		}
	}
	if !bytes.Equal(got.Marshal(), l.Marshal()) {
		t.Fatal("list re-encoding differs")
	}
	for name, l := range map[string]SettingList{
		"unsorted signers": {Entries: []SettingEntry{{Body: body, Sigs: []wire.Signed{s2, s1}}}},
		"same signer":      {Entries: []SettingEntry{{Body: body, Sigs: []wire.Signed{s1, s1}}}},
		"empty body":       {Entries: []SettingEntry{{Sigs: []wire.Signed{s1}}}},
		"no signature":     {Entries: []SettingEntry{{Body: body}}},
	} {
		if _, err := UnmarshalSettingList(l.Marshal()); err == nil {
			t.Errorf("list %s: accepted", name)
		}
	}
	if bad := (SettingList{}).Marshal(); true {
		bad[len(bad)-1] = 2
		if _, err := UnmarshalSettingList(bad); err == nil {
			t.Error("list more flag 2 accepted")
		}
	}
	full := SettingList{}
	big := SettingEntry{Body: make([]byte, MaxBodySetting), Pending: true}
	for range MaxSettingSigs {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		big.Sigs = append(big.Sigs, wire.Sign(k, DomainSetting, big.Body))
	}
	slices.SortFunc(big.Sigs, func(a, b wire.Signed) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
	for range MaxSettingList {
		full.Entries = append(full.Entries, big)
	}
	full.More = true
	if n := len(full.Marshal()); n > MaxFrame {
		t.Fatalf("a full SettingList is %d bytes, over MaxFrame", n)
	}
	if _, err := UnmarshalSettingList(full.Marshal()); err != nil {
		t.Fatalf("full list: %v", err)
	}
	full.Entries = append(full.Entries, big)
	if _, err := UnmarshalSettingList(full.Marshal()); err == nil {
		t.Error("a list over MaxSettingList accepted")
	}
}

// TestStricter (T6-1): field by field the more sensitive of two rules, in
// each rule's direction, so it is MoreSensitive than both; another rule
// leaves the first as it is.
func TestStricter(t *testing.T) {
	defs := DefaultRules()
	for i, d := range defs {
		a, b := d, d
		a.N, b.Window = d.N-1, d.Window*2
		if d.Share > 0 {
			a.Share, b.Share = d.Share-1, d.Share+1
		}
		if d.Part > 0 {
			b.Part = d.Part + 1
		}
		s := Stricter(a, b)
		if !MoreSensitive(a, s) || !MoreSensitive(b, s) {
			t.Errorf("%s: %+v is not stricter than %+v and %+v", RuleName(d.Rule), s, a, b)
		}
		if s != Stricter(b, a) {
			t.Errorf("%s: not symmetric", RuleName(d.Rule))
		}
		if i > 0 && Stricter(a, defs[0]) != a {
			t.Errorf("%s: another rule changed it", RuleName(d.Rule))
		}
	}
	// The share's direction: higher for off-hours, lower for late-use.
	if s := Stricter(RuleSetting{Rule: RuleOffHours, N: 20, Share: 2}, RuleSetting{Rule: RuleOffHours, N: 20, Share: 5}); s.Share != 5 {
		t.Errorf("off-hours share %d", s.Share)
	}
	if s := Stricter(RuleSetting{Rule: RuleLateUse, N: 5, Share: 80, Part: 10}, RuleSetting{Rule: RuleLateUse, N: 5, Share: 70, Part: 10}); s.Share != 70 {
		t.Errorf("late-use share %d", s.Share)
	}
}
