package exam

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// ownKinds reads the kinds of the hint table of the root package: every kind
// its own rules can report, as written there.
func ownKinds(t *testing.T) []string {
	t.Helper()
	names, err := filepath.Glob("../../*.go")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	// text is the value of a text constant, joined literals included.
	constants := map[string]ast.Expr{}
	var text func(e ast.Expr) string
	text = func(e ast.Expr) string {
		switch e := e.(type) {
		case *ast.BasicLit:
			s, err := strconv.Unquote(e.Value)
			if err != nil {
				t.Fatal(err)
			}
			return s
		case *ast.BinaryExpr:
			return text(e.X) + text(e.Y)
		case *ast.Ident:
			if value, ok := constants[e.Name]; ok {
				return text(value)
			}
		}
		t.Fatalf("a kind of the hint table cannot be read: %#v", e)
		return ""
	}
	var table *ast.FuncDecl
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ValueSpec:
				for i, name := range n.Names {
					if i < len(n.Values) {
						constants[name.Name] = n.Values[i]
					}
				}
			case *ast.FuncDecl:
				if n.Name.Name == "kindHints" {
					table = n
				}
			}
			return true
		})
	}
	if table == nil {
		t.Fatal("no hint table")
	}
	var kinds []string
	ast.Inspect(table, func(n ast.Node) bool {
		if kv, ok := n.(*ast.KeyValueExpr); ok {
			kinds = append(kinds, text(kv.Key))
		}
		return true
	})
	return kinds
}

func embedded(t *testing.T) Set {
	t.Helper()
	set, err := Load(Files())
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// covers: A3
func TestEveryOwnRuleHasBothCases(t *testing.T) {
	kinds := ownKinds(t)
	for _, known := range []string{"email", "card-number", "password-literal", "real-data", "tagger-email"} {
		if !slices.Contains(kinds, known) {
			t.Fatalf("the hint table is read without %s: %q", known, kinds)
		}
	}
	set := embedded(t)
	// The advisory rule, and the text rules applied to names: of files, of
	// refs, and of who commits and tags.
	for _, kind := range append(kinds, "generic-secret", "path", "ref", "name") {
		family := kind == "path" || kind == "ref" || kind == "name"
		var hit, pass bool
		for _, c := range set.Cases {
			for _, h := range c.Want {
				if h.Kind == kind || family && strings.HasPrefix(h.Kind, kind+"-") {
					hit = true
					if kind == "generic-secret" && !h.Warn {
						t.Errorf("%s: %s only advises", c.ID, kind)
					}
				}
			}
			// "<kind>-pass..." is the case of that kind which must pass.
			if (c.ID == kind+"-pass" || strings.HasPrefix(c.ID, kind+"-pass-")) && len(c.Want) == 0 {
				pass = true
			}
		}
		if !hit {
			t.Errorf("%s: no case that must hit", kind)
		}
		if !pass {
			t.Errorf("%s: no case that must pass (an id starting %q and no hit expected)", kind, kind+"-pass")
		}
	}
	for _, p := range problems(t, Files()) {
		t.Error(p)
	}
}

// covers: A6
func TestExamCoversNewFileTypes(t *testing.T) {
	types := func(commits []Commit) []string {
		var out []string
		for _, commit := range commits {
			for _, f := range commit.Files {
				out = append(out, path.Ext(string(f.Path)))
			}
		}
		return out
	}
	// newType: the case brings a .csv file, which is no listed type.
	brings := func(c Case) bool { return slices.Contains(types(c.Commits), ".csv") }
	refused := func(c Case, kind string, warn bool) bool {
		return slices.ContainsFunc(c.Want, func(h Hit) bool { return h.Kind == kind && h.Warn == warn })
	}
	missing := map[string]func(Case) bool{
		"public remote with content refuses a new type": func(c Case) bool {
			return c.Op == opPush && !c.Private && len(c.Base) > 0 && brings(c) &&
				!slices.Contains(types(c.Base), ".csv") && refused(c, "file-type-not-allowed", false)
		},
		"private remote with content only reminds": func(c Case) bool {
			return c.Op == opPush && c.Private && len(c.Base) > 0 && brings(c) && refused(c, "file-type-not-allowed", true)
		},
		"a type the remote has passes": func(c Case) bool {
			return c.Op == opPush && !c.Private && brings(c) && slices.Contains(types(c.Base), ".csv") && len(c.Want) == 0
		},
		"an empty remote takes the type": func(c Case) bool {
			return c.Op == opPush && !c.Private && len(c.Base) == 0 && brings(c) && len(c.Want) == 0
		},
		"an empty remote still has its content read": func(c Case) bool {
			return c.Op == opPush && !c.Private && len(c.Base) == 0 && brings(c) && refused(c, "email", false) &&
				!refused(c, "file-type-not-allowed", false)
		},
		"scan takes the types at HEAD": func(c Case) bool {
			return c.Op == opScan && brings(c) && len(c.Want) == 0
		},
	}
	for what, is := range missing {
		if !slices.ContainsFunc(embedded(t).Cases, is) {
			t.Errorf("no case: %s", what)
		}
	}
	for _, p := range problems(t, Files()) {
		t.Error(p)
	}
}
