package privguard

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The lists under docs/api hold the public declarations of 1.0 and what was
// added since. In 1.x a line is never removed or changed: other programs are
// built on it.
//
// covers: A1
func TestPublicAPIOnlyGrows(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	from := builtImports(t, fset, "./fake") // it imports the root package
	for _, c := range []struct {
		dir, list string
		// unstable is what docs/compatibility.md leaves out of the promise:
		// a name, or "Type.Method".
		unstable []string
	}{
		{dir: ".", list: "docs/api/privguard.txt",
			unstable: []string{"AddedTextsWithContext", "TreeTexts", "Scanner.Withheld",
				"TermPattern", "Scanner.CheckTagObject",
				"PinnedRefs", "PinRefs", "PublicationCheck.Judge", "PublicationCheck.Unregistered",
				"Verdict", "Refused", "Allowed", "Reminded", "Judged", "Leniency", "RemoteAllowReasons"}},
		{dir: "fake", list: "docs/api/fake.txt", unstable: []string{"Forms"}},
	} {
		listed, err := os.ReadFile(filepath.FromSlash(c.list))
		if err != nil {
			t.Errorf("the public declarations of %s are not listed: %v", c.dir, err)
		}
		current := declarations(typesOf(t, fset, from, c.dir), c.unstable...)
		if len(current) == 0 {
			t.Errorf("%s declares nothing", c.dir)
		}
		gone, added := compareAPI(strings.Split(string(listed), "\n"), current)
		for _, line := range gone {
			t.Errorf("%s: removed or changed, which breaks other programs: %s", c.list, line)
		}
		for _, line := range added {
			t.Errorf("%s: add this line: %s", c.list, line)
		}
	}
}

// compareAPI is the listed declarations that are not among the current ones,
// and the current ones that are not listed.
func compareAPI(listed, current []string) (gone, added []string) {
	for _, line := range listed {
		if line != "" && !strings.HasPrefix(line, "#") && !slices.Contains(current, line) {
			gone = append(gone, line)
		}
	}
	for _, line := range current {
		if !slices.Contains(listed, line) {
			added = append(added, line)
		}
	}
	return gone, added
}

// builtImports reads the packages that pkg needs as the go command builds them,
// which it did for this test already.
func builtImports(t *testing.T, fset *token.FileSet, pkg string) types.Importer {
	t.Helper()
	cmd := exec.Command("go", "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", pkg)
	var errs strings.Builder
	cmd.Stderr = &errs
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, errs.String())
	}
	files := map[string]string{}
	for line := range strings.Lines(string(out)) {
		path, file, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		files[path] = file
	}
	return importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		return os.Open(files[path])
	})
}

// typesOf checks the package in dir as it is built, without its tests.
func typesOf(t *testing.T, fset *token.FileSet, from types.Importer, dir string) *types.Package {
	t.Helper()
	pkg, err := build.ImportDir(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, name := range pkg.GoFiles {
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	conf := types.Config{Importer: from, IgnoreFuncBodies: true}
	checked, err := conf.Check(dir, fset, files, nil)
	if err != nil {
		t.Fatal(err)
	}
	return checked
}

// declarations is what other packages can use of pkg, one line for each
// constant, variable, function, type, field and method, sorted. Names of
// parameters are left out: they may change.
func declarations(pkg *types.Package, unstable ...string) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	write := func(t types.Type) string {
		return types.TypeString(withoutNames(t), func(p *types.Package) string {
			if p == pkg {
				return ""
			}
			return p.Path()
		})
	}
	for _, name := range pkg.Scope().Names() {
		obj := pkg.Scope().Lookup(name)
		if !obj.Exported() || slices.Contains(unstable, name) {
			continue
		}
		switch obj := obj.(type) {
		case *types.Const:
			add("const %s %s = %s", name, write(obj.Type()), constant(obj))
		case *types.Var:
			add("var %s %s", name, write(obj.Type()))
		case *types.Func:
			add("func %s%s", name, strings.TrimPrefix(write(obj.Type()), "func"))
		case *types.TypeName:
			addType(add, write, obj, unstable)
		}
	}
	slices.Sort(out)
	return out
}

// constant is the value; a text in Chinese is wording for people, which may
// change.
func constant(c *types.Const) string {
	value := c.Val().ExactString()
	if strings.ContainsFunc(value, func(r rune) bool { return r > 127 }) {
		return "(wording)"
	}
	return value
}

func addType(add func(string, ...any), write func(types.Type) string, obj *types.TypeName, unstable []string) {
	name := obj.Name()
	if obj.IsAlias() {
		add("type %s = %s", name, write(types.Unalias(obj.Type())))
		return
	}
	switch under := obj.Type().Underlying().(type) {
	case *types.Interface:
		// One more method breaks the types that implement it, so the names are
		// part of the line.
		var methods []string
		for m := range under.Methods() {
			methods = append(methods, m.Name())
			add("method %s.%s%s", name, m.Name(), strings.TrimPrefix(write(m.Type()), "func"))
		}
		add("type %s interface { %s }", name, strings.Join(methods, "; "))
		return
	case *types.Struct:
		add("type %s struct", name)
		for f := range under.Fields() {
			switch {
			case f.Exported() && f.Embedded():
				add("field %s.%s %s (embedded)", name, f.Name(), write(f.Type()))
			case f.Exported():
				add("field %s.%s %s", name, f.Name(), write(f.Type()))
			}
		}
	default:
		add("type %s %s", name, write(under))
	}
	onValue := types.NewMethodSet(obj.Type())
	for m := range types.NewMethodSet(types.NewPointer(obj.Type())).Methods() {
		if !m.Obj().Exported() || slices.Contains(unstable, name+"."+m.Obj().Name()) {
			continue
		}
		receiver := name
		if onValue.Lookup(m.Obj().Pkg(), m.Obj().Name()) == nil {
			receiver = "*" + name
		}
		add("method (%s) %s%s", receiver, m.Obj().Name(), strings.TrimPrefix(write(m.Type()), "func"))
	}
}

// withoutNames is a function type without the names of its parameters; other
// types stay as they are.
func withoutNames(t types.Type) types.Type {
	f, ok := t.(*types.Signature)
	if !ok {
		return t
	}
	bare := func(vars *types.Tuple) *types.Tuple {
		var out []*types.Var
		for v := range vars.Variables() {
			out = append(out, types.NewParam(token.NoPos, nil, "", withoutNames(v.Type())))
		}
		return types.NewTuple(out...)
	}
	return types.NewSignatureType(nil, nil, nil, bare(f.Params()), bare(f.Results()), f.Variadic())
}

// The guard above is worth something only when it notices a change.
func TestPublicAPIComparisonFindsChanges(t *testing.T) {
	t.Parallel()
	const before = `package p
const Size = 1
const Hint = "词"
var Err error
type Code int
type Finder interface { Find(line string) int }
type Base struct{}
func (Base) Name() string { return "" }
type Options struct { Base; Seed int64; Warn func(text string); hidden int }
func (o *Options) Check(line string) error { return nil }
func Scan(name string, more ...string) []int { return nil }
func Forms() string { return "" }
`
	declared := func(source string) []string {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "p.go", source, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		pkg, err := new(types.Config).Check("p", fset, []*ast.File{file}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return declarations(pkg, "Forms")
	}
	listed := declared(before)
	for name, c := range map[string]struct {
		old, new string
		// gone is the listed line that is missed; "" when nothing may be.
		gone string
		adds bool
	}{
		"function removed":    {"func Scan(name string, more ...string) []int { return nil }\n", "", "func Scan(string, ...string) []int", false},
		"parameter added":     {"Scan(name string,", "Scan(name string, n int,", "func Scan(string, ...string) []int", true},
		"result changed":      {"[]int { return nil }", "[]string { return nil }", "func Scan(string, ...string) []int", true},
		"field removed":       {"Seed int64; ", "", "field Options.Seed int64", false},
		"field changed":       {"Seed int64", "Seed int", "field Options.Seed int64", true},
		"method removed":      {"func (o *Options) Check(line string) error { return nil }\n", "", "method (*Options) Check(string) error", false},
		"method of pointer":   {"(Base) Name", "(b *Base) Name", "method (Base) Name() string", true},
		"embedding removed":   {"{ Base; ", "{ ", "method (Options) Name() string", false},
		"constant changed":    {"Size = 1", "Size = 2", "const Size untyped int = 1", true},
		"variable changed":    {"Err error", "Err string", "var Err error", true},
		"type changed":        {"Code int", "Code string", "type Code int", true},
		"interface has more":  {"Find(line string) int }", "Find(line string) int; Close() }", "type Finder interface { Find }", true},
		"function added":      {"var Err", "func More() {}\nvar Err", "", true},
		"field added":         {"hidden int", "Extra int", "", true},
		"parameter renamed":   {"line string", "text string", "", false},
		"wording changed":     {`"词"`, `"词表"`, "", false},
		"unexported changed":  {"hidden int", "hidden string", "", false},
		"left out of promise": {"func Forms() string { return \"\" }\n", "", "", false},
	} {
		after := strings.ReplaceAll(before, c.old, c.new)
		if after == before {
			t.Fatalf("%s: nothing was replaced", name)
		}
		gone, added := compareAPI(listed, declared(after))
		if (c.gone == "") != (len(gone) == 0) || c.gone != "" && !slices.Contains(gone, c.gone) {
			t.Errorf("%s: missed %q, want %q", name, gone, c.gone)
		}
		if (len(added) > 0) != c.adds {
			t.Errorf("%s: added %q, want some: %v", name, added, c.adds)
		}
	}
}
