package coverage

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/andrewrong/privguard/internal/exam"
)

//go:embed data
var data embed.FS

// Files are the embedded case files.
func Files() fs.FS {
	sub, err := fs.Sub(data, "data")
	if err != nil {
		panic(err) // the directory is embedded
	}
	return sub
}

// Want is what is recorded for a case at one way out.
type Want string

// A case is recorded as blocked or masked, or as a miss that is known.
const (
	WantBlocked Want = "blocked"
	WantMasked  Want = "masked"
	KnownMiss   Want = "known_miss"
)

// Case is one question of the evaluation. Its texts are written as fragments
// (see exam.Str), so that the files hold no value a rule matches.
type Case struct {
	ID      string `yaml:"id"`
	Type    string `yaml:"type"`
	Variant string `yaml:"variant"`
	// Text holds the value; for the type "filename" it is the path of a file.
	Text  exam.Str `yaml:"text"`
	Value exam.Str `yaml:"value"`
	// File is the name of the file the text is put in, "case.txt" when there is
	// none: some rules read only files of some names.
	File string `yaml:"file"`
	// Normal: the text holds nothing private and must pass. Such a case has no
	// value and nothing recorded.
	Normal bool     `yaml:"normal"`
	Exits  []string `yaml:"exits"`
	// Want is one result for all, or results by "<exit>/<profile>", "<exit>",
	// "<profile>" or "default", the first of these that is there counting.
	Want wants `yaml:"want"`
}

type wants map[string]Want

// UnmarshalYAML reads one result or a mapping of them.
func (w *wants) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*w = wants{"default": Want(n.Value)}
		return nil
	}
	return n.Decode((*map[string]Want)(w))
}

func (w wants) at(exit, profile string) Want {
	for _, key := range []string{exit + "/" + profile, exit, profile, "default"} {
		if v, ok := w[key]; ok {
			return v
		}
	}
	return ""
}

// lines are the numbers, from 0, of the lines of the text that hold the value:
// where no line holds it alone, those of the first fewest lines in a row that
// hold it together. For a normal case they are all of them.
func (c Case) lines() []int {
	all := strings.Split(string(c.Text), "\n")
	var out []int
	for i, line := range all {
		if c.Normal || holds(line, string(c.Value)) {
			out = append(out, i)
		}
	}
	for n := 2; len(out) == 0 && n <= len(all); n++ {
		for i := 0; len(out) == 0 && i+n <= len(all); i++ {
			if holds(strings.Join(all[i:i+n], "\n"), string(c.Value)) {
				for j := i; j < i+n; j++ {
					out = append(out, j)
				}
			}
		}
	}
	return out
}

// Set is all the cases and the settings privguard is run with.
type Set struct {
	Catalog Catalog
	Cases   []Case
	Samples []Sample
	words   []string
	vault   []string
}

// Load reads settings.yaml and cases/*.yaml of fsys and holds them against
// cat. No error quotes anything of the files but the id of a case.
func Load(fsys fs.FS, cat Catalog) (Set, error) {
	set := Set{Catalog: cat}
	var settings struct {
		Words []exam.Str `yaml:"words"`
		Vault []exam.Str `yaml:"vault"`
	}
	if err := decode(fsys, "settings.yaml", &settings); err != nil {
		return set, err
	}
	for _, w := range settings.Words {
		set.words = append(set.words, string(w))
	}
	for _, v := range settings.Vault {
		set.vault = append(set.vault, string(v))
	}
	names, err := fs.Glob(fsys, "cases/*.yaml")
	if err != nil {
		return set, err
	}
	if set.Samples, err = loadSamples(fsys); err != nil {
		return set, err
	}
	seen := map[string]bool{}
	for _, name := range names {
		var cases []Case
		if err := decode(fsys, name, &cases); err != nil {
			return set, err
		}
		for i, c := range cases {
			if !caseID.MatchString(c.ID) || seen[c.ID] {
				return set, fmt.Errorf("%s: case %d needs an id of its own of a-z, digits and \"-\"", name, i+1)
			}
			seen[c.ID] = true
			if err := cat.check(c); err != nil {
				return set, fmt.Errorf("%s: case %s: %w", name, c.ID, err)
			}
			set.Cases = append(set.Cases, c)
		}
	}
	if len(set.Cases) == 0 {
		return set, errors.New("no cases")
	}
	return set, nil
}

// caseID is short enough in digits to hold no number a rule or a store knows.
var caseID = regexp.MustCompile(`^[a-z]+(-[a-z]+|-?\d{1,3})*$`)

func listed(list []Name, id string) bool {
	return slices.ContainsFunc(list, func(n Name) bool { return n.ID == id })
}

// check says what is wrong with c, without quoting it.
func (cat Catalog) check(c Case) error {
	switch {
	case !listed(cat.Types, c.Type):
		return errors.New("its type is not in the list")
	case !listed(cat.Variants, c.Variant):
		return errors.New("its variant is not in the list")
	case !c.Normal && cat.Untested[c.Type] != "":
		return errors.New("its type is not tested")
	case strings.ContainsAny(c.File, `/\`) || c.File != "" && c.Type == typeFileName:
		return errors.New("its file is no name of a file, or its text already is one")
	case len(c.Exits) == 0:
		return errors.New("it goes through no exit")
	case c.Normal && (c.Value != "" || len(c.Want) > 0):
		return errors.New("a normal case has no value and no result")
	case !c.Normal && (c.Value == "" || len(c.lines()) == 0):
		return errors.New("its value is not on a line of its text")
	case c.Text == "":
		return errors.New("it has no text")
	}
	for i, exit := range c.Exits {
		switch {
		case !listed(cat.Exits, exit) || slices.Contains(c.Exits[:i], exit):
			return errors.New("an exit is not in the list or is there twice")
		case cat.NotApplicable[Cell{c.Type, exit}] != "":
			return errors.New("its type does not apply to an exit")
		case (exit == ExitBranch || c.Type == typeFileName) && strings.Contains(string(c.Text), "\n"):
			return errors.New("a name has one line")
		case exit == ExitBranch && !refName(string(c.Text)):
			return errors.New("its text cannot be part of a branch name")
		}
		for _, profile := range []string{Live, Full} {
			if w := c.Want.at(exit, profile); !c.Normal && w != WantBlocked && w != WantMasked && w != KnownMiss {
				return errors.New("a result is missing or is none of blocked, masked, known_miss")
			}
		}
	}
	for key := range c.Want {
		exit, profile, both := strings.Cut(key, "/")
		known := key == "default" || key == Live || key == Full || listed(cat.Exits, key) ||
			both && listed(cat.Exits, exit) && (profile == Live || profile == Full)
		if !known {
			return errors.New("a result is recorded for an unknown exit or profile")
		}
	}
	return nil
}

// refName reports whether git takes name below refs/heads/.
func refName(name string) bool {
	return !strings.ContainsAny(name, " \t~^:?*[\\\x7f") && !strings.Contains(name, "..") &&
		!strings.Contains(name, "//") && !strings.Contains(name, "@{") &&
		!strings.HasPrefix(name, "/") && !strings.HasSuffix(name, "/") && !strings.HasSuffix(name, ".")
}

var errLine = regexp.MustCompile(`line \d+`)

// decode reads one file strictly: an unknown key is an error, and so is a
// second document, which would be left out. The error of the decoder quotes the
// file, so only its line numbers are passed on.
func decode(fsys fs.FS, name string, into any) error {
	raw, err := fs.ReadFile(fsys, name)
	if err != nil {
		return err
	}
	d := yaml.NewDecoder(bytes.NewReader(raw))
	d.KnownFields(true)
	if err := d.Decode(into); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: cannot be read: unknown key or wrong YAML (%s)", name, strings.Join(errLine.FindAllString(err.Error(), -1), ", "))
	}
	var second yaml.Node
	if err := d.Decode(&second); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: cannot be read: it holds more than one document", name)
	}
	return nil
}
