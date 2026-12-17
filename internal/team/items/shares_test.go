package items

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"coffer/internal/team/identity"
	"coffer/internal/team/shamir"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// subsets calls f with every k-element subset of 0..n-1.
func subsets(n, k int, f func([]int)) {
	var rec func(start int, cur []int)
	rec = func(start int, cur []int) {
		if len(cur) == k {
			f(append([]int(nil), cur...))
			return
		}
		for i := start; i < n; i++ {
			rec(i+1, append(cur, i))
		}
	}
	rec(0, nil)
}

// TestVersionRoundTripK: with 4 admins and k in {1,2,3}, any k admins'
// shares (ShareOf) combined, with W, open the content; k-1 shares (k ≥ 2)
// give ErrSharesCorrupt.
func TestVersionRoundTripK(t *testing.T) {
	w := newWorld(t)
	ids := []*identity.Identity{newID(t), newID(t), newID(t), newID(t)}
	pubs := make([]identity.Public, len(ids))
	for i, id := range ids {
		pubs[i] = id.Public()
	}
	content := []byte("a k-of-N secret")
	for k := 1; k <= 3; k++ {
		b, err := NewVersion(testTeam, testItem, testScope, 1, TierStandard, content, uint8(k), pubs, w.sa)
		if err != nil {
			t.Fatal(err)
		}
		if int(b.Def.K) != k || len(b.Shares) != 4 {
			t.Fatalf("k %d: def %+v, %d records", k, b.Def, len(b.Shares))
		}
		combine := func(set []int) ([]byte, error) {
			var shares [][]byte
			for _, i := range set {
				s, err := shareOf(b, ids[i])
				if err != nil {
					t.Fatal(err)
				}
				if len(s) != shamir.ShareSize {
					t.Fatalf("share of %d bytes", len(s))
				}
				shares = append(shares, s)
			}
			a, err := shamir.Combine(shares)
			if err != nil {
				t.Fatal(err)
			}
			return OpenVersion(b.Version, a, b.Version.W)
		}
		subsets(4, k, func(set []int) {
			got, err := combine(set)
			if err != nil || !bytes.Equal(got, content) {
				t.Fatalf("k %d, shares %v: %q %v", k, set, got, err)
			}
		})
		if k >= 2 {
			subsets(4, k-1, func(set []int) {
				if _, err := combine(set); !errors.Is(err, ErrSharesCorrupt) {
					t.Fatalf("k %d, %d shares %v: %v, want ErrSharesCorrupt", k, k-1, set, err)
				}
			})
		}
	}
}

func TestShareDefCanonical(t *testing.T) {
	w := newWorld(t)
	b := w.version(t, 1, TierStandard, []byte("x"))
	enc := b.Def.Marshal()
	got, err := UnmarshalShareDef(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Marshal(), enc) || got.Hash() != b.Def.Hash() {
		t.Fatal("def does not round-trip")
	}
	want, err := DefFor(w.st, b.Version, VersionHash(b.Signed), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want.Marshal(), enc) {
		t.Fatal("DefFor differs from the def NewVersion built")
	}
	if b.Def.VersionHash != VersionHash(b.Signed) {
		t.Fatal("def names another version")
	}
	bad := map[string]func(*ShareDef){
		"unsorted holders": func(d *ShareDef) { d.Holders[0].Key, d.Holders[1].Key = d.Holders[1].Key, d.Holders[0].Key },
		"duplicate holder": func(d *ShareDef) { d.Holders[1].Key = d.Holders[0].Key },
		"x not index+1":    func(d *ShareDef) { d.Holders[1].X = 5 },
		"x from 0":         func(d *ShareDef) { d.Holders[0].X = 0 },
		"k 0":              func(d *ShareDef) { d.K = 0 },
		"k over n":         func(d *ShareDef) { d.K = uint8(len(d.Holders) + 1) },
		"no holders":       func(d *ShareDef) { d.Holders, d.K = nil, 1 },
		"version 0":        func(d *ShareDef) { d.V = 0 },
	}
	for name, f := range bad {
		d := b.Def
		d.Holders = append([]Holder(nil), b.Def.Holders...)
		f(&d)
		if _, err := UnmarshalShareDef(d.Marshal()); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := UnmarshalShareDef(append(bytes.Clone(enc), 0)); err == nil {
		t.Error("trailing byte accepted")
	}
	for i := 0; i < len(enc); i++ {
		if _, err := UnmarshalShareDef(enc[:i]); err == nil {
			t.Fatalf("truncated at %d accepted", i)
		}
	}
	// DefFor follows the state: the policy k and the admin set.
	st := w.st.Clone()
	st.Policies[teamlog.PolicyKey{Scope: testScope, Tier: teamlog.TierStandard}] = teamlog.Policy{K: 2}
	if d, err := DefFor(st, b.Version, VersionHash(b.Signed), 3); err != nil || d.K != 2 || d.Epoch != 3 {
		t.Fatalf("policy k 2: %+v %v", d, err)
	}
	st.Policies[teamlog.PolicyKey{Scope: testScope, Tier: teamlog.TierStandard}] = teamlog.Policy{K: 4}
	if _, err := DefFor(st, b.Version, VersionHash(b.Signed), 0); err == nil {
		t.Fatal("k over the admin count")
	}
}

func TestShareRecordMarshalStrict(t *testing.T) {
	w := newWorld(t)
	b := w.version(t, 1, TierStandard, []byte("x"))
	body := b.Shares[0].Body
	r, err := UnmarshalShareRecord(body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.Marshal(), body) {
		t.Fatal("record not canonical")
	}
	if _, err := UnmarshalShareRecord(append(bytes.Clone(body), 0)); err == nil {
		t.Fatal("trailing accepted")
	}
	bad := map[string]func(*ShareRecord){
		"x 0":             func(r *ShareRecord) { r.X = 0 },
		"short sealed":    func(r *ShareRecord) { r.Sealed = r.Sealed[:len(r.Sealed)-1] },
		"senders epoch 0": func(r *ShareRecord) { r.Senders[0] = 1 },
		"no sealed share": func(r *ShareRecord) { r.Sealed = nil },
	}
	for name, f := range bad {
		c := r
		f(&c)
		if _, err := UnmarshalShareRecord(c.Marshal()); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestShareRecordBinding: a record moved to another holder, epoch, def
// hash or version does not verify, and re-signed by the author it still
// does not open (ErrOpen).
func TestShareRecordBinding(t *testing.T) {
	w := newWorld(t)
	b := w.version(t, 1, TierStandard, []byte("x"))
	other := w.version(t, 2, TierStandard, []byte("y"))
	authorPub := w.sa.Public().Sign
	author := kid(w.sa)
	orig := recOf(b, w.ta1)
	idx := -1
	for i, s := range b.Shares {
		if r, _ := UnmarshalShareRecord(s.Body); r.Holder == kid(w.ta1) {
			idx = i
		}
	}
	if _, err := VerifyShareRecord(testTeam, b.Shares[idx], b.Def, authorPub, author); err != nil {
		t.Fatal(err)
	}
	if s, err := shareOf(b, w.ta1); err != nil || s[0] != orig.X {
		t.Fatalf("honest share: %v", err)
	}
	ta2 := recOf(b, w.ta2)
	cases := map[string]struct {
		mut func(*ShareRecord, *ShareDef)
		as  *identity.Identity // who opens it
	}{
		"another holder": {func(r *ShareRecord, d *ShareDef) { r.Holder, r.X = ta2.Holder, ta2.X }, w.ta2},
		"another x":      {func(r *ShareRecord, d *ShareDef) { r.X = ta2.X }, w.ta1},
		"another epoch": {func(r *ShareRecord, d *ShareDef) {
			d.Epoch = 1
			r.Epoch, r.DefHash = 1, d.Hash()
		}, w.ta1},
		"another def hash": {func(r *ShareRecord, d *ShareDef) { r.DefHash[0] ^= 1 }, w.ta1},
		"another version": {func(r *ShareRecord, d *ShareDef) {
			*d = other.Def
			r.V, r.DefHash = other.Def.V, other.Def.Hash()
		}, w.ta1},
	}
	for name, c := range cases {
		r, d := orig, b.Def
		c.mut(&r, &d)
		// The original signature no longer covers it.
		moved := b.Shares[idx]
		moved.Body = r.Marshal()
		if _, err := VerifyShareRecord(testTeam, moved, d, authorPub, author); err == nil {
			t.Errorf("%s: moved record verified", name)
		}
		// Re-signed by the author (a malicious author or server cannot do
		// better), it still does not open.
		resigned := wire.Sign(w.sa.Sign, DomainShare, r.Marshal())
		_, _ = VerifyShareRecord(testTeam, resigned, d, authorPub, author)
		ver := b.Version
		if name == "another version" {
			ver = other.Version
		}
		if _, err := ShareOf(ver, d, r, c.as); !errors.Is(err, ErrOpen) {
			t.Errorf("%s: opened: %v", name, err)
		}
	}
	// The record against another version's def, as is.
	if _, err := VerifyShareRecord(testTeam, b.Shares[idx], other.Def, authorPub, author); err == nil {
		t.Error("record verified against another version's def")
	}
	if _, err := ShareOf(other.Version, other.Def, orig, w.ta1); !errors.Is(err, ErrOpen) {
		t.Errorf("record opened for another version: %v", err)
	}
	// The def must be of the version given to ShareOf.
	if _, err := ShareOf(other.Version, b.Def, orig, w.ta1); !errors.Is(err, ErrOpen) {
		t.Errorf("def of another version: %v", err)
	}
	// Signers: epoch 0 only the author; a later epoch only the holder.
	if _, err := VerifyShareRecord(testTeam, b.Shares[idx], b.Def, w.ta1.Public().Sign, kid(w.ta1)); err == nil {
		t.Error("epoch 0 record verified with a non-author")
	}
	byHolder := wire.Sign(w.ta1.Sign, DomainShare, orig.Marshal())
	if _, err := VerifyShareRecord(testTeam, byHolder, b.Def, authorPub, author); err == nil {
		t.Error("epoch 0 record signed by its holder verified")
	}
	d1 := b.Def
	d1.Epoch = 1
	r1 := orig
	r1.Epoch, r1.DefHash, r1.Senders = 1, d1.Hash(), [32]byte{7}
	if _, err := VerifyShareRecord(testTeam, wire.Sign(w.ta1.Sign, DomainShare, r1.Marshal()), d1, w.ta1.Public().Sign, author); err != nil {
		t.Errorf("epoch 1 record by its holder: %v", err)
	}
	if _, err := VerifyShareRecord(testTeam, wire.Sign(w.sa.Sign, DomainShare, r1.Marshal()), d1, authorPub, author); err == nil {
		t.Error("epoch 1 record by the author verified")
	}
	if _, err := VerifyShareRecord(testTeam, wire.Sign(w.sa.Sign, DomainVersion, orig.Marshal()), b.Def, authorPub, author); err == nil {
		t.Error("wrong domain verified")
	}
	otherTeam := testTeam
	otherTeam[0] ^= 1
	if _, err := VerifyShareRecord(otherTeam, b.Shares[idx], b.Def, authorPub, author); err == nil {
		t.Error("other team verified")
	}
}

// accept runs AcceptVersion on a built version.
func accept(st *teamlog.State, b Built, prev *Version, apps []wire.Signed) (Version, error) {
	return AcceptVersion(st, b.Signed, b.Def, b.Shares, prev, apps, now)
}

// TestAcceptVersionShares: the epoch-0 share set must be DefFor's, with one
// author-signed record per holder.
func TestAcceptVersionShares(t *testing.T) {
	w := newWorld(t)
	good := w.version(t, 1, TierStandard, []byte("x"))
	if _, err := accept(w.st, good, nil, nil); err != nil {
		t.Fatal(err)
	}
	build := func(k uint8, admins []identity.Public) Built {
		b, err := NewVersion(testTeam, testItem, testScope, 1, TierStandard, []byte("x"), k, admins, w.sa)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	other := w.version(t, 1, TierStandard, []byte("y"))
	resigned := good
	resigned.Shares = append([]wire.Signed(nil), good.Shares...)
	resigned.Shares[1] = wire.Sign(w.ta1.Sign, DomainShare, good.Shares[1].Body)
	dup := good
	dup.Shares = []wire.Signed{good.Shares[0], good.Shares[0], good.Shares[2]}
	short := good
	short.Shares = good.Shares[:2]
	extra := good
	extra.Shares = append(append([]wire.Signed(nil), good.Shares...), good.Shares[0])
	otherHash := good
	otherHash.Def, otherHash.Shares = other.Def, other.Shares
	cases := []struct {
		name string
		b    Built
		want error
	}{
		{"shares to a non-admin", build(1, append(w.admins(), w.m1.Public())), ErrNotAdmin},
		{"a missing holder", build(1, w.admins()[:2]), ErrBadVersion},
		{"K is not the policy k", build(2, w.admins()), ErrBadVersion},
		{"a record not signed by the author", resigned, ErrBadVersion},
		{"a def for another version hash", otherHash, ErrBadVersion},
		{"a duplicate record", dup, ErrBadVersion},
		{"a missing record", short, ErrBadVersion},
		{"an extra record", extra, ErrBadVersion},
	}
	for _, c := range cases {
		if _, err := accept(w.st, c.b, nil, nil); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	// With a policy k of 2, a 2-of-3 set is accepted and a 1-of-3 refused.
	st := w.st.Clone()
	st.Policies[teamlog.PolicyKey{Scope: testScope, Tier: teamlog.TierStandard}] = teamlog.Policy{K: 2}
	if _, err := accept(st, build(2, w.admins()), nil, nil); err != nil {
		t.Fatalf("policy k 2: %v", err)
	}
	if _, err := accept(st, good, nil, nil); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("k 1 under policy k 2: %v", err)
	}
}

// moduleRoot is the directory holding go.mod, above the working directory.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		up := filepath.Dir(dir)
		if up == dir {
			t.Fatal("no go.mod above the test")
		}
		dir = up
	}
}

// TestCombineOnlyInGrantKey (PF-6, PF3-8, P6-15): no code outside
// items.GrantKey, items.GroupGrantKey and the commitment check inside
// items.NewRewraps combines shares into a_v. Every non-test Go file of the
// module is parsed. Each reference to Combine of
// coffer/internal/team/shamir (whatever its import name) must sit in func
// combine of internal/team/items/grant.go, and each reference to that
// combine (in package items) in func GrantKey, GroupGrantKey or
// NewRewraps.
func TestCombineOnlyInGrantKey(t *testing.T) {
	root := moduleRoot(t)
	const shamirPath = "coffer/internal/team/shamir"
	want := filepath.Join("internal", "team", "items", "grant.go")
	itemsDir := filepath.Join("internal", "team", "items")
	hits, calls := 0, map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); path != root && (strings.HasPrefix(n, ".") || n == "vendor" || n == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		names := map[string]bool{}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p != shamirPath {
				continue
			}
			switch {
			case imp.Name == nil:
				names["shamir"] = true
			case imp.Name.Name == "." || imp.Name.Name == "_":
				t.Errorf("%s imports shamir as %q", path, imp.Name.Name)
			default:
				names[imp.Name.Name] = true
			}
		}
		rel, _ := filepath.Rel(root, path)
		for _, decl := range f.Decls {
			fn, _ := decl.(*ast.FuncDecl)
			if filepath.Dir(rel) == itemsDir {
				ast.Inspect(decl, func(n ast.Node) bool {
					if id, ok := n.(*ast.Ident); ok && id.Name == "combine" {
						if fn != nil && fn.Name == id && fn.Recv == nil {
							return true // the declaration itself
						}
						if fn == nil || fn.Recv != nil || (fn.Name.Name != "GrantKey" && fn.Name.Name != "GroupGrantKey" && fn.Name.Name != "NewRewraps") {
							t.Errorf("items.combine referenced outside GrantKey, GroupGrantKey and NewRewraps: %s", fset.Position(n.Pos()))
						} else {
							calls[fn.Name.Name] = true
						}
					}
					return true
				})
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				x, ok := n.(*ast.SelectorExpr)
				if !ok || x.Sel.Name != "Combine" {
					return true
				}
				if id, ok := x.X.(*ast.Ident); !ok || !names[id.Name] {
					return true
				}
				hits++
				if rel != want || fn == nil || fn.Name.Name != "combine" || fn.Recv != nil {
					t.Errorf("shamir.Combine referenced outside items.combine: %s", fset.Position(n.Pos()))
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if hits == 0 {
		t.Fatal("found no shamir.Combine reference at all: the scan is not looking at the module")
	}
	if !calls["GrantKey"] || !calls["GroupGrantKey"] || !calls["NewRewraps"] {
		t.Fatalf("combine callers found: %v; want GrantKey, GroupGrantKey and NewRewraps", calls)
	}
}
