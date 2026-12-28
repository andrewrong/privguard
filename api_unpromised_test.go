package privguard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"slices"
	"strings"
	"testing"
)

// What serves only the command of this repository is public but not promised:
// its lines are not in the list, so changing it breaks no test.
func TestPublicAPIListExcludesUnpromised(t *testing.T) {
	// covers: A5
	t.Parallel()
	listed, err := os.ReadFile("docs/api/privguard.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"func AddedTextsWithContext(", "func TreeTexts(", "method (*Scanner) Withheld("} {
		if strings.Contains(string(listed), name) {
			t.Errorf("the list still promises %q", name)
		}
	}
	if !strings.Contains(string(listed), "func ScrubbedGitEnv() []string") {
		t.Error("ScrubbedGitEnv is used by other programs and stays in the list")
	}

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
		return declarations(pkg, "Scanner.Withheld")
	}
	const before = `package p
type Scanner struct{}
func (*Scanner) Withheld(line string) bool { return false }
func (*Scanner) Check(line string) bool { return false }
`
	old := declared(before)
	after := strings.Replace(before, "Withheld(line string) bool { return false }", "Withheld(n int) int { return n }", 1)
	if gone, added := compareAPI(old, declared(after)); len(gone)+len(added) != 0 {
		t.Errorf("a change of what is not promised: gone %q, added %q", gone, added)
	}
	after = strings.Replace(before, "Check(line string) bool { return false }", "Check(n int) bool { return false }", 1)
	if gone, _ := compareAPI(old, declared(after)); !slices.Contains(gone, "method (*Scanner) Check(string) bool") {
		t.Errorf("a change of what is promised is missed: %q", gone)
	}
}
