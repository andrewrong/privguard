package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func compatibility(t *testing.T) string {
	t.Helper()
	return readFile(t, filepath.Join("..", "..", "docs", "compatibility.md"))
}

// table is the rows of the first table under the heading, without its head.
func table(doc, heading string) [][]string {
	_, rest, _ := strings.Cut(doc, "\n"+heading+"\n")
	var rows [][]string
	for line := range strings.Lines(rest) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			if rows != nil || strings.HasPrefix(line, "#") {
				break
			}
			continue
		}
		var row []string
		for cell := range strings.SplitSeq(strings.Trim(line, "|"), " | ") {
			row = append(row, strings.TrimSpace(cell))
		}
		rows = append(rows, row)
	}
	if len(rows) < 2 {
		return nil
	}
	return rows[2:]
}

var quotedRE = regexp.MustCompile("`([^`]+)`")

// quoted are the texts in backquotes.
func quoted(cell string) []string {
	var out []string
	for _, m := range quotedRE.FindAllStringSubmatch(cell, -1) {
		out = append(out, m[1])
	}
	return out
}

// surface is what a user of the command line relies on, one line for each
// command, flag, exit code and key.
type surface []string

func (s *surface) add(format string, args ...any) {
	if line := fmt.Sprintf(format, args...); !slices.Contains(*s, line) {
		*s = append(*s, line)
	}
}

// documented is the surface docs/compatibility.md promises.
func documented(doc string) surface {
	var s surface
	for _, row := range table(doc, "## Commands") {
		if len(row) != 4 {
			s.add("a row of the commands with %d cells", len(row))
			continue
		}
		name := strings.Join(quoted(row[0]), " ")
		s.add("command %s", name)
		for _, f := range quoted(row[2]) {
			s.add("command %s: flag %s", name, f)
		}
		for code := range strings.SplitSeq(row[3], ", ") {
			s.add("command %s: exit %s", name, code)
		}
	}
	for _, row := range table(doc, "## Exit codes") {
		s.add("exit code %s", row[0])
	}
	for _, row := range table(doc, "### Keys") {
		s.add("key %s", strings.Join(quoted(row[0]), " "))
	}
	return s
}

// implemented is the surface the source of this package has.
func implemented(t *testing.T) surface {
	t.Helper()
	var s surface
	src := parseSource(t)
	for _, code := range src.codes {
		s.add("exit code %s", code)
	}
	for _, f := range src.funcs {
		for _, name := range f.commands {
			s.add("command %s", name)
			for _, flag := range f.flags {
				s.add("command %s: flag --%s", name, flag)
			}
			for _, code := range src.exits(f, map[string]bool{}) {
				s.add("command %s: exit %s", name, code)
			}
		}
	}
	for _, key := range configKeys() {
		s.add("key %s", key)
	}
	return s
}

// cliSource is what the functions of this package say about the command line.
type cliSource struct {
	codes map[string]string // the exit codes by the names of their constants
	funcs map[string]*function
}

type function struct {
	// commands are those whose flags it defines: a flag set has the name of
	// its command, or the function compares the name with some.
	commands, flags []string
	exits           []string // the codes it names
	calls           []string
}

// exits are the exit codes of f and of what it calls, other commands left out.
func (s cliSource) exits(f *function, seen map[string]bool) []string {
	out := slices.Clone(f.exits)
	for _, name := range f.calls {
		if called := s.funcs[name]; called != nil && called.commands == nil && !seen[name] {
			seen[name] = true
			out = append(out, s.exits(called, seen)...)
		}
	}
	return out
}

func parseSource(t *testing.T) cliSource {
	t.Helper()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	s := cliSource{codes: map[string]string{}, funcs: map[string]*function{}}
	var bodies []*ast.FuncDecl
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			switch decl := decl.(type) {
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					v, ok := spec.(*ast.ValueSpec)
					if ok && strings.HasPrefix(v.Names[0].Name, "exit") && len(v.Values) == 1 {
						if value, ok := v.Values[0].(*ast.BasicLit); ok {
							s.codes[v.Names[0].Name] = value.Value
						}
					}
				}
			case *ast.FuncDecl:
				bodies = append(bodies, decl)
			}
		}
	}
	for _, f := range bodies {
		s.funcs[f.Name.Name] = s.read(f)
	}
	// A function that only reads the flags does so for the one that calls it.
	for name, reader := range s.funcs {
		if reader.commands == nil || reader.exits != nil {
			continue
		}
		for _, caller := range s.funcs {
			if slices.Contains(caller.calls, name) {
				caller.commands, caller.flags = reader.commands, reader.flags
			}
		}
		reader.commands = nil
	}
	return s
}

// read collects what the function f says.
func (s cliSource) read(f *ast.FuncDecl) *function {
	out := &function{}
	var compared []string
	named := false // a flag set of a name that is no constant
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Ident:
			if code, ok := s.codes[n.Name]; ok {
				out.exits = append(out.exits, code)
			}
		case *ast.BinaryExpr:
			if text, ok := literal(n.Y); ok && n.Op == token.EQL {
				compared = append(compared, text)
			}
		case *ast.CallExpr:
			if plain, ok := n.Fun.(*ast.Ident); ok {
				out.calls = append(out.calls, plain.Name)
			}
			called, ok := n.Fun.(*ast.SelectorExpr)
			if !ok {
				break
			}
			out.calls = append(out.calls, called.Sel.Name)
			of, _ := called.X.(*ast.Ident)
			switch {
			case of == nil:
			case of.Name == "flag" && called.Sel.Name == "NewFlagSet":
				if name, ok := literal(n.Args[0]); ok {
					out.commands = append(out.commands, name)
				} else {
					named = true
				}
			case of.Name == "flags":
				// The name comes first, or after the variable.
				for _, arg := range n.Args[:min(2, len(n.Args))] {
					if name, ok := literal(arg); ok {
						out.flags = append(out.flags, name)
						break
					}
				}
			}
		}
		return true
	})
	if named {
		out.commands = compared
	}
	return out
}

// literal is the value of a text constant that is not empty.
func literal(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	text, err := strconv.Unquote(lit.Value)
	return text, err == nil && text != ""
}

// differences are the lines that only one of the two has.
func differences(code, doc surface) []string {
	var out []string
	for _, line := range code {
		if !slices.Contains(doc, line) {
			out = append(out, "not documented: "+line)
		}
	}
	for _, line := range doc {
		if !slices.Contains(code, line) {
			out = append(out, "documented, but not in the code: "+line)
		}
	}
	return out
}

// covers: A4
func TestCompatibilityDocumentIsComplete(t *testing.T) {
	t.Parallel()
	code := implemented(t)
	// What the source is known to say, so that it is not read wrongly.
	for _, line := range []string{
		"command check-push", "command check-text: flag --home", "command scan: exit 2",
		"command vault refresh: exit 0", "command fake: flag --keep", "command fake: exit 1",
		"command review: flag --full", "command review: exit 3", "command review dismiss: exit 2",
		"command install: flag --dir", "command doctor: exit 4", "exit code 4", "key repo.approved_image.sha256",
	} {
		if !slices.Contains(code, line) {
			t.Errorf("the source is read without %q", line)
		}
	}
	doc := compatibility(t)
	for _, d := range differences(code, documented(doc)) {
		t.Errorf("docs/compatibility.md: %s", d)
	}

	// Each row counts: without any of them the document is not complete.
	for _, heading := range []string{"## Commands", "## Exit codes", "### Keys"} {
		for _, row := range table(doc, heading) {
			line := "| " + strings.Join(row, " | ") + " |\n"
			if !strings.Contains(doc, line) {
				t.Fatalf("no line %q", line)
			}
			if len(differences(code, documented(strings.Replace(doc, line, "", 1)))) == 0 {
				t.Errorf("%s: nothing is missed without %s", heading, line)
			}
		}
	}

	// The usage text names the same commands and flags.
	for _, line := range code {
		name, isCommand := strings.CutPrefix(line, "command ")
		name, flag, hasFlag := strings.Cut(name, ": flag ")
		if !isCommand || strings.Contains(name, ": exit ") {
			continue
		}
		if !slices.ContainsFunc(strings.Split(usage, "\n"), func(l string) bool {
			return strings.HasPrefix(l, "  privguard "+name+" ") && (!hasFlag || strings.Contains(l, flag+" ") || strings.Contains(l, flag+"]"))
		}) {
			t.Errorf("the usage text does not have %s", line)
		}
	}
}
