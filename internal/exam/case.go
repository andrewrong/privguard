// Package exam holds the fixed exam of privguard: cases with their input and
// the complete list of hits expected of it, and the code that runs them through
// the entry points of the root package. It defines no rule of its own.
package exam

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

//go:embed data
var data embed.FS

// Files are the embedded exam files.
func Files() fs.FS {
	sub, err := fs.Sub(data, "data")
	if err != nil {
		panic(err) // the directory is embedded
	}
	return sub
}

// Str is a text of a case. In the files a list of fragments stands for their
// concatenation, so that no value a rule matches is written out.
type Str string

// UnmarshalYAML reads a text or a list of fragments.
func (s *Str) UnmarshalYAML(n *yaml.Node) error {
	var parts []string
	if n.Kind == yaml.ScalarNode {
		parts = []string{""}
		if err := n.Decode(&parts[0]); err != nil {
			return err
		}
	} else if err := n.Decode(&parts); err != nil {
		return err
	}
	*s = Str(strings.Join(parts, ""))
	return nil
}

func texts(in []Str) []string {
	var out []string
	for _, s := range in {
		out = append(out, string(s))
	}
	return out
}

// The entry points a case goes through.
const (
	opText = "text" // the text rules on the lines of the case
	opScan = "scan" // a repository as a first publication
	opPush = "push" // what a push of a repository is about to publish
)

// Case is one question of the exam. A field left out has its zero value: a
// public repository without settings of its own.
type Case struct {
	ID      string `yaml:"id" json:"id"`
	Op      string `yaml:"op" json:"op"`
	Private bool   `yaml:"private" json:"private,omitempty"`

	// The settings the case brings along.
	Words    []Str    `yaml:"words" json:"words,omitempty"`       // the words list
	Patterns []Str    `yaml:"patterns" json:"patterns,omitempty"` // project rules
	Own      []Str    `yaml:"own" json:"own,omitempty"`           // own secrets
	Vault    []Str    `yaml:"vault" json:"vault,omitempty"`       // values of the fingerprint store
	Types    []string `yaml:"types" json:"types,omitempty"`       // allowed file types
	Approved []Str    `yaml:"approved" json:"approved,omitempty"` // paths whose content here is approved
	Reasons  []string `yaml:"reasons" json:"reasons,omitempty"`   // registered marker reasons (text)
	Exempt   []Exempt `yaml:"exempt" json:"exempt,omitempty"`     // exempted matches (text)

	Lines []Str `yaml:"lines" json:"lines,omitempty"` // the input of a text case
	// What the lines of a text case are, if not plain text: a tag object, or
	// the content of the binary asset named here.
	TagObject bool   `yaml:"tag_object" json:"tag_object,omitempty"`
	Asset     string `yaml:"asset" json:"asset,omitempty"`

	// The repository of a scan or push case.
	Base    []Commit `yaml:"base" json:"base,omitempty"`       // what the remote already has
	Commits []Commit `yaml:"commits" json:"commits,omitempty"` // what comes on top
	Ref     Str      `yaml:"ref" json:"ref,omitempty"`         // the remote ref of the push
	// Branches are further branches, each with commits on top of those above.
	Branches []Branch `yaml:"branches" json:"branches,omitempty"`
	Tags     []Tag    `yaml:"tags" json:"tags,omitempty"` // annotated tags pushed along

	// File, when given, is the name of the file the lines of a text case are:
	// they are judged as its content.
	File string `yaml:"file" json:"file,omitempty"`

	// Redacted, when given, is what Redact makes of the lines of a text case.
	Redacted []Str `yaml:"redacted" json:"redacted,omitempty"`

	// Want is every hit expected; none means the input must pass.
	Want []Hit `yaml:"want" json:"want,omitempty"`
}

// Exempt is one match a configuration exempts.
type Exempt struct {
	Kind  string `yaml:"kind" json:"kind"`
	Value Str    `yaml:"value" json:"value"`
}

// Commit is one commit to make; an identity left out is a noreply one.
type Commit struct {
	Files          []File `yaml:"files" json:"files,omitempty"`
	Author         Str    `yaml:"author" json:"author,omitempty"`
	Email          Str    `yaml:"email" json:"email,omitempty"`
	Committer      Str    `yaml:"committer" json:"committer,omitempty"`
	CommitterEmail Str    `yaml:"committer_email" json:"committer_email,omitempty"`
	Message        Str    `yaml:"message" json:"message,omitempty"`
	// Headers are further lines of the header of the commit object, one that
	// continues the line above starting with a space. Only the last of the
	// commits of a case without branches and tags has them.
	Headers []Str `yaml:"headers" json:"headers,omitempty"`
}

// File is one file a commit writes.
type File struct {
	Path   Str   `yaml:"path" json:"path"`
	Lines  []Str `yaml:"lines" json:"lines,omitempty"`
	Binary bool  `yaml:"binary" json:"binary,omitempty"` // a zero byte follows the lines
	Size   int   `yaml:"size" json:"size,omitempty"`     // that many bytes instead of lines
}

// Branch is a branch besides the one of the case. No push names it.
type Branch struct {
	Name    string   `yaml:"name" json:"name"`
	Commits []Commit `yaml:"commits" json:"commits"`
}

// Tag is one annotated tag of the last commit, or of commits of its own.
type Tag struct {
	Name    string `yaml:"name" json:"name"`
	Tagger  Str    `yaml:"tagger" json:"tagger,omitempty"` // left out: a plain one
	Email   Str    `yaml:"email" json:"email,omitempty"`
	Message Str    `yaml:"message" json:"message,omitempty"`
	// Commits are made on top for the tag alone: no branch reaches them.
	Commits []Commit `yaml:"commits" json:"commits,omitempty"`
	// Inner is an annotated tag that this one points to in place of a commit.
	// No ref names it: the program finds it only through this one.
	Inner *Tag `yaml:"inner" json:"inner,omitempty"`
}

// allTags are the tags of the case, the nested ones included.
func (c Case) allTags() []Tag {
	var out []Tag
	for _, t := range c.Tags {
		out = append(out, t)
		for in := t.Inner; in != nil; in = in.Inner {
			out = append(out, *in)
		}
	}
	return out
}

// allCommits are the commits of the case, wherever they are.
func (c Case) allCommits() []Commit {
	out := slices.Concat(c.Base, c.Commits)
	for _, b := range c.Branches {
		out = append(out, b.Commits...)
	}
	for _, t := range c.Tags {
		out = append(out, t.Commits...)
	}
	return out
}

// Hit is one line of the list of hits: where a rule matched and how often.
type Hit struct {
	Rule  string `yaml:"rule" json:"rule"`
	Kind  string `yaml:"kind" json:"kind"`
	File  string `yaml:"file" json:"file"`
	Line  int    `yaml:"line" json:"line,omitempty"`
	Count int    `yaml:"count" json:"count,omitempty"` // left out: 1
	// Warn: the hit is only reported, nothing is refused for it.
	Warn bool `yaml:"warn" json:"warn,omitempty"`
}

// Set is a whole exam.
type Set struct {
	Cases []Case
	Pin   Pin
	Names Names
}

// Load reads the exam files of fsys: gitleaks.yaml, reserved.yaml and
// cases/*.yaml.
func Load(fsys fs.FS) (Set, error) {
	var set Set
	if err := decode(fsys, "gitleaks.yaml", &set.Pin); err != nil {
		return set, err
	}
	if err := decode(fsys, "reserved.yaml", &set.Names); err != nil {
		return set, err
	}
	names, err := fs.Glob(fsys, "cases/*.yaml")
	if err != nil {
		return set, err
	}
	seen := map[string]bool{}
	for _, name := range names {
		var cases []Case
		if err := decode(fsys, name, &cases); err != nil {
			return set, err
		}
		for _, c := range cases {
			if c.ID == "" || seen[c.ID] || c.Op != opText && c.Op != opScan && c.Op != opPush {
				return set, fmt.Errorf("%s: an exam needs an id of its own and an op (%q)", name, c.ID)
			}
			seen[c.ID] = true
			set.Cases = append(set.Cases, c)
		}
	}
	if len(set.Cases) == 0 {
		return set, fmt.Errorf("no exams")
	}
	return set, nil
}

// decode reads one file strictly: an unknown key is an error.
func decode(fsys fs.FS, name string, into any) error {
	raw, err := fs.ReadFile(fsys, name)
	if err != nil {
		return err
	}
	d := yaml.NewDecoder(bytes.NewReader(raw))
	d.KnownFields(true)
	if err := d.Decode(into); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}
