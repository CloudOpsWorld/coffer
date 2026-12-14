package shamir

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// refMul is a test-only reference multiplication built from log/antilog
// tables with generator 0x03. It is never used on secrets.
func refMul(exp, log *[256]byte, a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	s := int(log[a]) + int(log[b])
	return exp[s%255]
}

func refTables() (exp, log [256]byte) {
	x := byte(1)
	for i := 0; i < 255; i++ {
		exp[i] = x
		log[x] = byte(i)
		// x *= 0x03 (= x ^ xtime(x))
		hi := x >> 7
		x = x ^ (x<<1 ^ 0x1b&-hi)
	}
	return exp, log
}

func TestGFMulKAT(t *testing.T) {
	// FIPS-197 section 4.2.
	for _, c := range []struct{ a, b, want byte }{
		{0x57, 0x83, 0xc1},
		{0x57, 0x13, 0xfe},
		{0x83, 0x02, 0x1d},
	} {
		if got := mul(c.a, c.b); got != c.want {
			t.Errorf("mul(%#x,%#x) = %#x, want %#x", c.a, c.b, got, c.want)
		}
	}
}

func TestGFMulExhaustive(t *testing.T) {
	exp, log := refTables()
	// The generator must reach every non-zero element exactly once.
	seen := map[byte]bool{}
	for i := 0; i < 255; i++ {
		seen[exp[i]] = true
	}
	if len(seen) != 255 {
		t.Fatalf("reference generator 0x03 covers %d elements, want 255", len(seen))
	}
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			want := refMul(&exp, &log, byte(a), byte(b))
			if got := mul(byte(a), byte(b)); got != want {
				t.Fatalf("mul(%#x,%#x) = %#x, want %#x", a, b, got, want)
			}
		}
	}
}

func TestGFInv(t *testing.T) {
	if got := inv(0x53); got != 0xca {
		t.Errorf("inv(0x53) = %#x, want 0xca", got)
	}
	if got := inv(0); got != 0 {
		t.Errorf("inv(0) = %#x, want 0", got)
	}
	for a := 1; a < 256; a++ {
		if got := mul(byte(a), inv(byte(a))); got != 1 {
			t.Fatalf("mul(%#x, inv(%#x)) = %#x, want 1", a, a, got)
		}
	}
}

// TestGFNoSecretBranches parses gf.go: mul and inv may contain no if,
// switch or index expression, and only for loops with constant bounds.
func TestGFNoSecretBranches(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "gf.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || (fd.Name.Name != "mul" && fd.Name.Name != "inv") {
			continue
		}
		found[fd.Name.Name] = true
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.IfStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt,
				*ast.IndexExpr, *ast.IndexListExpr, *ast.SliceExpr, *ast.RangeStmt,
				*ast.FuncLit, *ast.GoStmt, *ast.DeferStmt,
				*ast.BranchStmt, *ast.LabeledStmt:
				t.Errorf("%s: forbidden %T at %s", fd.Name.Name, n, fset.Position(n.Pos()))
			case *ast.BinaryExpr:
				// && and || short-circuit, which compiles to a branch.
				if n.Op == token.LAND || n.Op == token.LOR {
					t.Errorf("%s: short-circuit %s at %s", fd.Name.Name, n.Op, fset.Position(n.Pos()))
				}
			case *ast.ForStmt:
				if !constBoundedFor(n) {
					t.Errorf("%s: for loop at %s does not have constant bounds", fd.Name.Name, fset.Position(n.Pos()))
				}
			}
			return true
		})
	}
	if !found["mul"] || !found["inv"] {
		t.Fatalf("mul/inv not found in gf.go: %v", found)
	}
}

// constBoundedFor accepts only `for i := C; i < C; i++` where the body never
// assigns i, so the iteration count is a compile-time constant.
func constBoundedFor(s *ast.ForStmt) bool {
	init, ok := s.Init.(*ast.AssignStmt)
	if !ok || init.Tok != token.DEFINE || len(init.Lhs) != 1 || len(init.Rhs) != 1 {
		return false
	}
	v, ok := init.Lhs[0].(*ast.Ident)
	if !ok {
		return false
	}
	if _, ok := init.Rhs[0].(*ast.BasicLit); !ok {
		return false
	}
	cond, ok := s.Cond.(*ast.BinaryExpr)
	if !ok || (cond.Op != token.LSS && cond.Op != token.LEQ) {
		return false
	}
	if x, ok := cond.X.(*ast.Ident); !ok || x.Name != v.Name {
		return false
	}
	if _, ok := cond.Y.(*ast.BasicLit); !ok {
		return false
	}
	post, ok := s.Post.(*ast.IncDecStmt)
	if !ok || post.Tok != token.INC {
		return false
	}
	if x, ok := post.X.(*ast.Ident); !ok || x.Name != v.Name {
		return false
	}
	clean := true
	isVar := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && id.Name == v.Name
	}
	ast.Inspect(s.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for _, l := range n.Lhs {
				if isVar(l) {
					clean = false
				}
			}
		case *ast.IncDecStmt:
			if isVar(n.X) {
				clean = false
			}
		case *ast.UnaryExpr:
			if n.Op == token.AND && isVar(n.X) {
				clean = false
			}
		}
		return true
	})
	return clean
}
