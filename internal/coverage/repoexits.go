package coverage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/review"
)

// documents are the files of the cases, one each.
func documents(cases []Case) []Document {
	out := make([]Document, len(cases))
	for i, c := range cases {
		name, content := c.file(i)
		out[i] = Document{Name: name, Lines: strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")}
	}
	return out
}

// sharedFiles are the files of the cases where git is started for each file:
// the cases of one file name are in one file, an empty line between them, and a
// case whose text is a name has a file of its own.
type sharedFiles struct {
	documents []Document
	file      []int // the number of the file of each case
	start     []int // the line of that file, from 0, where its text starts
}

func share(cases []Case) sharedFiles {
	out := sharedFiles{file: make([]int, len(cases)), start: make([]int, len(cases))}
	byName := map[string]int{}
	for i, c := range cases {
		n, ok := byName[c.fileName()]
		if !ok || c.Type == typeFileName {
			n = len(out.documents)
			name, _ := c.file(n)
			out.documents = append(out.documents, Document{Name: name})
			if c.Type != typeFileName {
				byName[c.fileName()] = n
			}
		}
		d := &out.documents[n]
		out.file[i], out.start[i] = n, len(d.Lines)
		_, content := c.file(n)
		d.Lines = append(d.Lines, strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")...)
		if c.Type != typeFileName {
			d.Lines = append(d.Lines, "")
		}
	}
	return out
}

// runPush pushes one commit with the files of the cases.
func runPush(ctx context.Context, e env, p profile, cases []Case) ([]verdict, error) {
	files := share(cases)
	r, err := makeRepo(ctx, e.root, files.documents)
	if err != nil {
		return nil, err
	}
	found, err := refusal(e.checks.Push(ctx, p.pushCheck(), r.dir,
		[]privguard.PushRef{pushRef(r.head, "refs/heads/main")}))
	if err != nil {
		return nil, err
	}
	return files.verdicts(cases, found)
}

// runGate asks the gate about the commit that adds the files of the cases. The
// gate takes no fingerprint store: it is run as it is with either setting.
func runGate(ctx context.Context, e env, p profile, cases []Case) ([]verdict, error) {
	files := share(cases)
	r, err := makeRepo(ctx, e.root, files.documents)
	if err != nil {
		return nil, err
	}
	terms := r.dir + "-terms.txt"
	if err := os.WriteFile(terms, []byte(strings.Join(p.words, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}
	found, err := refusal(e.checks.Gate(ctx, privguard.PushGate{TermsPath: terms}, r.dir, r.base, r.head))
	if err != nil {
		return nil, err
	}
	return files.verdicts(cases, found)
}

// runBranch pushes one commit under a ref for each case.
func runBranch(ctx context.Context, e env, p profile, cases []Case) ([]verdict, error) {
	r, err := makeRepo(ctx, e.root, nil)
	if err != nil {
		return nil, err
	}
	var refs []privguard.PushRef
	for i, c := range cases {
		refs = append(refs, pushRef(r.head, "refs/heads/"+caseDir(i)+string(c.Text)))
	}
	found, err := refusal(e.checks.Branch(ctx, p.pushCheck(), r.dir, refs))
	if err != nil {
		return nil, err
	}
	out := make([]verdict, len(cases))
	for _, f := range found {
		i, err := caseOf(f.File, "ref refs/heads/", len(cases))
		if err != nil {
			return nil, err
		}
		out[i].refused = true
	}
	for i, c := range cases {
		out[i].sent = string(c.Text)
	}
	return out, nil
}

func (p profile) pushCheck() privguard.PushCheck {
	return privguard.PushCheck{Terms: p.words, NoMarkers: true, Vault: p.vault}
}

// pushRef is a push of the commit head to a new ref.
func pushRef(head, remote string) privguard.PushRef {
	return privguard.PushRef{LocalRef: "refs/heads/main", LocalID: head, RemoteRef: remote,
		RemoteID: strings.Repeat("0", len(head))}
}

// refusal are the findings of a check that refused; any other error means that
// the check did not run.
func refusal(err error) ([]privguard.Finding, error) {
	var refused *privguard.Refusal
	if errors.As(err, &refused) {
		return refused.Findings, nil
	}
	return nil, err
}

// caseOf is the number of the case a finding named prefix+caseDir... is about.
func caseOf(name, prefix string, cases int) (int, error) {
	rest, ok := strings.CutPrefix(name, prefix)
	var i int
	if _, err := fmt.Sscanf(rest, "c%03d/", &i); !ok || err != nil || i < 0 || i >= cases {
		return 0, errors.New("a finding is about no case")
	}
	return i, nil
}

// verdicts gives the findings about files to their cases.
func (s sharedFiles) verdicts(cases []Case, found []privguard.Finding) ([]verdict, error) {
	of := make([][]privguard.Finding, len(s.documents))
	for _, f := range found {
		i, err := caseOf(f.File, "", len(s.documents))
		if err != nil {
			return nil, err
		}
		of[i] = append(of[i], f)
	}
	out := make([]verdict, len(cases))
	for i, c := range cases {
		own := of[s.file[i]]
		if c.Type != typeFileName {
			own = within(own, s.start[i], c)
		}
		out[i] = verdict{refused: c.refusedFile(own), sent: c.sent(strings.Split(string(c.Text), "\n"))}
	}
	return out, nil
}

// runReview reads the files of the cases as the daily review does.
func runReview(ctx context.Context, e env, p profile, cases []Case) ([]verdict, error) {
	committed := documents(cases)
	r, err := makeRepo(ctx, e.root, committed)
	if err != nil {
		return nil, err
	}
	sent, err := e.checks.Review(ctx, review.Request{Dir: r.dir, Full: true, Terms: p.words, Vault: p.vault},
		slices.Clone(committed))
	if err != nil {
		return nil, err
	}
	if len(sent) != len(cases) {
		return nil, errors.New("the review does not hold every file")
	}
	out := make([]verdict, len(cases))
	for i, c := range cases {
		if c.Type == typeFileName {
			out[i].sent = strings.TrimPrefix(sent[i].Name, caseDir(i))
		} else {
			out[i].sent = c.sent(sent[i].Lines)
		}
	}
	return out, nil
}
