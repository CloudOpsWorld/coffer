package server

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"coffer/internal/team/proto"
)

// TestRefusalRecordNoAddress (T12-8): a refused-connections alert's
// chain record names its source only as a tag (an HMAC under the month's
// key): no record holds the address, as text or as bytes; the alert
// mailed to the team admins names it. The same source within the month
// has the same tag again (an hour on, past the cooldown); another source
// another tag.
func TestRefusalRecordNoAddress(t *testing.T) {
	f := settingsFx(t)
	f.tighten(func(rs []proto.RuleSetting) { rs[4].N = 10 })
	now := f.clk.Now().UTC()
	f.clk.Add(time.Date(now.Year(), now.Month()+1, 2, 12, 0, 0, 0, time.UTC).Sub(now)) // the hour below stays in one month
	from := f.s.ChainLen()
	f.refuse("192.0.2.7", 10)
	f.refuse("2001:db8:0:1::5", 10)
	f.s.tick(f.clk.Now())
	f.clk.Add(AlertCooldown + time.Minute)
	f.refuse("192.0.2.7", 10)
	f.s.tick(f.clk.Now())
	var tags []string
	for _, a := range f.alertRecs(from) {
		if a.Rule == proto.RuleRefusedConnections {
			if !sourceTagRE.MatchString(a.Source) {
				t.Fatalf("recorded source %q", a.Source)
			}
			tags = append(tags, a.Source)
		}
	}
	if len(tags) != 3 || tags[0] == tags[1] || tags[2] != tags[0] {
		t.Fatalf("tags %q: want the first source's twice, the other's once", tags)
	}
	v4, v6 := netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8:0:1::")
	for i, r := range f.chainRecs(from) {
		leaf := r.Marshal()
		for _, b := range [][]byte{[]byte("192.0.2.7"), []byte("2001:db8:0:1::/64"), []byte("2001:db8:0:1"), v4.AsSlice(), v6.AsSlice()[:8]} {
			if bytes.Contains(leaf, b) {
				t.Fatalf("record %d holds the source %q", from+uint64(i), b)
			}
		}
	}
	var mailed []string
	for _, a := range f.ruleAlerts(f.f1, proto.RuleRefusedConnections) {
		mailed = append(mailed, a.Source)
	}
	if !slices.Equal(mailed, []string{"192.0.2.7", "2001:db8:0:1::/64", "192.0.2.7"}) {
		t.Fatalf("mailed sources %q", mailed)
	}
}

// keyFiles is the server's source key files, by name.
func (f *fx) keyFiles() []string {
	f.t.Helper()
	des, err := os.ReadDir(filepath.Join(f.dir, sourceKeyDir))
	if err != nil && !os.IsNotExist(err) {
		f.t.Fatal(err)
	}
	var out []string
	for _, d := range des {
		out = append(out, d.Name())
	}
	return out
}

// TestSourceKeyRotation (T12-8): each UTC month has its own key, made
// when its first tag is: the same source has another tag the next month.
// A key is deleted at a tick once its month began more than 90 days ago
// (the newer ones kept); its month's tags then name no source anyone can
// find again.
func TestSourceKeyRotation(t *testing.T) {
	f := settingsFx(t)
	now := f.clk.Now().UTC()
	f.clk.Add(time.Date(now.Year(), now.Month()+1, 1, 12, 0, 0, 0, time.UTC).Sub(now)) // noon on the 1st
	jan := f.clk.Now()
	t1 := f.tagOf("192.0.2.7", jan.Unix())
	if f.tagOf("192.0.2.7", jan.Unix()) != t1 {
		t.Fatal("one source, one month: two tags")
	}
	f.clk.Add(31 * 24 * time.Hour)
	feb := f.clk.Now()
	t2 := f.tagOf("192.0.2.7", feb.Unix())
	if t2 == t1 || t2[5:12] == t1[5:12] {
		t.Fatalf("the next month's tag %q, the first month's %q", t2, t1)
	}
	m1, m2 := sourceKeyMonth(jan)+".key", sourceKeyMonth(feb)+".key"
	if k := f.keyFiles(); !slices.Equal(k, []string{m1, m2}) {
		t.Fatalf("key files %q, want %q", k, []string{m1, m2})
	}
	// 90 days after the first month began: kept; past it, deleted.
	start := time.Date(jan.Year(), jan.Month(), 1, 0, 0, 0, 0, time.UTC)
	f.s.tick(f.clk.Add(start.Add(sourceKeyLife).Sub(f.clk.Now())))
	if k := f.keyFiles(); !slices.Contains(k, m1) {
		t.Fatalf("the first month's key deleted %v after it began: %q", sourceKeyLife, k)
	}
	f.s.tick(f.clk.Add(time.Hour))
	if k := f.keyFiles(); !slices.Equal(k, []string{m2}) {
		t.Fatalf("key files %q after the first month's 90 days, want %q", k, []string{m2})
	}
	f.s.mu.Lock()
	kept := f.s.srcKeyMonth
	f.s.mu.Unlock()
	if kept == sourceKeyMonth(jan) {
		t.Fatal("the deleted key is still in memory")
	}
}

// TestSourceKeyPruneRestart (T12-8): a key past its 90 days while the
// server was down is deleted when it starts again, before any tick; a
// newer one is kept, and tags the same as before the restart.
func TestSourceKeyPruneRestart(t *testing.T) {
	f := settingsFx(t)
	now := f.clk.Now().UTC()
	f.clk.Add(time.Date(now.Year(), now.Month()+1, 1, 12, 0, 0, 0, time.UTC).Sub(now))
	old := f.clk.Now()
	f.tagOf("192.0.2.7", old.Unix())
	f.clk.Add(80 * 24 * time.Hour)
	cur := f.clk.Now()
	tag := f.tagOf("192.0.2.7", cur.Unix())
	f.s.Close()
	f.clk.Add(15 * 24 * time.Hour) // the first month began 95 days ago
	f.open()
	if k := f.keyFiles(); !slices.Equal(k, []string{sourceKeyMonth(cur) + ".key"}) {
		t.Fatalf("key files after a restart %q, want only %s's", k, sourceKeyMonth(cur))
	}
	if f.tagOf("192.0.2.7", cur.Unix()) != tag {
		t.Fatal("a kept key tags otherwise after a restart")
	}
}

// TestSourceKeyShortRemade (review m-1, m-4): the month's key file left
// short (a crash before its write was synced) is treated as absent: made
// again, the tag then a tag and stable. A key replaced in memory at the
// next month is wiped.
func TestSourceKeyShortRemade(t *testing.T) {
	f := settingsFx(t)
	now := f.clk.Now()
	dir := filepath.Join(f.dir, sourceKeyDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, sourceKeyMonth(now)+".key")
	if err := writeSourceKey(p, []byte("short")); err != nil {
		t.Fatal(err)
	}
	tag := f.tagOf("192.0.2.7", now.Unix())
	if !sourceTagRE.MatchString(tag) || f.tagOf("192.0.2.7", now.Unix()) != tag {
		t.Fatalf("tag %q with a short key file", tag)
	}
	if k, err := readSourceKey(p); err != nil || len(k) != sourceKeySize {
		t.Fatalf("the key file made again: %d bytes, %v", len(k), err)
	}
	f.s.mu.Lock()
	old := f.s.srcKey
	f.s.mu.Unlock()
	f.tagOf("192.0.2.7", now.AddDate(0, 1, 0).Unix())
	if !bytes.Equal(old, make([]byte, sourceKeySize)) {
		t.Fatal("the last month's key is not wiped in memory")
	}
}

// TestSourceKeyZeroRemade (final review M11): a month's key file of zero
// bytes (a crash that kept its size but not its data) is refused and made
// again; a new key whose write fails is wiped, the record naming no
// source.
func TestSourceKeyZeroRemade(t *testing.T) {
	f := settingsFx(t)
	now := f.clk.Now()
	dir := filepath.Join(f.dir, sourceKeyDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, sourceKeyMonth(now)+".key")
	if err := writeSourceKey(p, make([]byte, sourceKeySize)); err != nil {
		t.Fatal(err)
	}
	var made []byte
	sourceKeyFail = func(k []byte) error { made = k; return errors.New("injected") }
	defer func() { sourceKeyFail = nil }()
	if tag := f.tagOf("192.0.2.7", now.Unix()); tag != "" {
		t.Fatalf("tag %q with no key written", tag)
	}
	if len(made) != sourceKeySize || !bytes.Equal(made, make([]byte, sourceKeySize)) {
		t.Fatalf("the key whose write failed is not wiped: %d bytes", len(made))
	}
	sourceKeyFail = nil
	if err := writeSourceKey(p, make([]byte, sourceKeySize)); err != nil {
		t.Fatal(err)
	}
	if tag := f.tagOf("192.0.2.7", now.Unix()); !sourceTagRE.MatchString(tag) {
		t.Fatalf("tag %q with a zero key file", tag)
	}
	k, err := readSourceKey(p)
	if err != nil || bytes.Equal(k, make([]byte, sourceKeySize)) {
		t.Fatalf("the key file made again: %x, %v", k, err)
	}
}

// TestSourceKeyWipedAtClose (F-8): Close wipes the source key in memory,
// also while tags are being made, none of them under a wiped key, and no
// key is read or made after it.
func TestSourceKeyWipedAtClose(t *testing.T) {
	f := settingsFx(t)
	now := f.clk.Now()
	want := f.tagOf("192.0.2.7", now.Unix())
	if !sourceTagRE.MatchString(want) {
		t.Fatalf("tag %q", want)
	}
	f.s.mu.Lock()
	k := f.s.srcKey
	f.s.mu.Unlock()
	if len(k) != sourceKeySize || bytes.Equal(k, make([]byte, sourceKeySize)) {
		t.Fatalf("source key of %d bytes before Close", len(k))
	}
	started, done, begun := make(chan struct{}), make(chan string, 1), time.Now()
	go func() {
		for i := 0; ; i++ {
			f.s.mu.Lock()
			tag := f.s.sourceTag("192.0.2.7", now)
			f.s.mu.Unlock()
			if i == 0 {
				close(started)
			}
			if tag != want || time.Since(begun) > 20*time.Second {
				done <- tag
				return
			}
		}
	}()
	<-started
	f.s.Close()
	select {
	case tag := <-done:
		if tag != "" {
			t.Fatalf("a tag made during Close: %q, want %q or none", tag, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("tags are still made after Close")
	}
	if !bytes.Equal(k, make([]byte, sourceKeySize)) {
		t.Fatal("Close left the source key in memory")
	}
	f.s.mu.Lock()
	tag, kept := f.s.sourceTag("192.0.2.7", now), f.s.srcKey
	f.s.mu.Unlock()
	if tag != "" || kept != nil {
		t.Fatalf("after Close: tag %q, a key in memory: %v", tag, kept != nil)
	}
}
