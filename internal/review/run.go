package review

import (
	"context"
	"slices"

	"github.com/andrewrong/privguard"
)

// Options say what Run reads and how.
type Options struct {
	Home string // the config directory
	Name string // the repository's name in config.toml; it names the state
	Dir  string // the repository
	// Full starts over with the whole tree at HEAD.
	Full bool
	// ContextLines is Request.ContextLines.
	ContextLines int
	Terms        []string
	Vault        privguard.ValueFinder
	// MaxPromptBytes limits the prompt of one call, MaxCalls the calls of a run.
	MaxPromptBytes, MaxCalls int
	// Ask gives a prompt to the model and returns its answer. No error of it
	// may repeat what the model wrote.
	Ask func(ctx context.Context, prompt string) ([]byte, error)
}

// Result is what a run ends with.
type Result struct {
	// Open are the findings to look at, those of earlier runs included.
	Open []Finding
	// Gone are the findings this run removed: the line is not in the file at
	// HEAD any more, but the history still has it.
	Gone []Finding
	// Failure is why the model gave no usable answer; nil: it did. The batch it
	// failed at was not read.
	Failure error
	// BlocksLeft counts the blocks, of the material the run stopped in, that
	// were not read to their end.
	BlocksLeft int
	// LaterCommits: HEAD has commits after that material, not read either.
	LaterCommits bool
	// TooLarge names the files, and Unread the lines, that no call can hold.
	// They are passed over: the next run does not come back to them.
	TooLarge []string
	Unread   []Place
	// Binary counts the binary files, which are not read.
	Binary int
}

// Finished reports whether the model was given everything that is text.
func (r Result) Finished() bool {
	return r.BlocksLeft == 0 && len(r.TooLarge) == 0 && len(r.Unread) == 0
}

// Run gives the model what is committed and was not read yet, a batch at a
// time, and stores the position and the findings after each batch. With an error
// the Result holds what is stored all the same.
func Run(ctx context.Context, opt Options) (Result, error) {
	limit, err := materialLimit(opt.MaxPromptBytes)
	if err != nil {
		return Result{}, err
	}
	st, err := openStore(opt.Home, opt.Name)
	if err != nil {
		return Result{}, err
	}
	defer st.close()
	sc, err := newScanner(opt.Terms, opt.Vault)
	if err != nil {
		return Result{}, err
	}
	r := &run{opt: opt, store: st, limit: limit, sc: sc}
	r.res.Gone, err = r.dropGone(ctx)
	if err == nil {
		err = r.all(ctx)
	}
	r.res.Open = st.Findings
	return r.res, err
}

// run is one call of Run.
type run struct {
	opt   Options
	store *store
	sc    *privguard.Scanner
	limit int // bytes of material in one call
	calls int
	res   Result
}

// all reads until the position is HEAD or the run has to stop.
func (r *run) all(ctx context.Context) error {
	for full := r.opt.Full; ; full = false {
		m, err := Collect(ctx, Request{Dir: r.opt.Dir, From: r.store.Position, Full: full, ContextLines: r.opt.ContextLines, Terms: r.opt.Terms, Vault: r.opt.Vault})
		if err != nil {
			return err
		}
		if err := r.read(ctx, m); err != nil {
			return err
		}
		// What was committed after the reading began is not in m.
		head, _, err := privguard.CommitID(ctx, r.opt.Dir, "HEAD")
		if err != nil || head == m.End.Done {
			return err
		}
		if r.res.BlocksLeft > 0 {
			r.res.LaterCommits = true
			return nil
		}
	}
}

// read gives the model the batches of m, up to one it fails at or the
// limit of calls, and stores the position and the findings after each.
func (r *run) read(ctx context.Context, m *Material) error {
	batches, err := m.Batches(r.limit)
	if err != nil {
		return err
	}
	r.res.Binary += len(m.Binary)
	for _, name := range m.TooLarge {
		if !slices.Contains(r.res.TooLarge, shown(name)) {
			r.res.TooLarge = append(r.res.TooLarge, shown(name))
		}
	}
	at := m.start
	for _, b := range batches {
		if b.Text != "" && r.calls == r.opt.MaxCalls {
			r.res.BlocksLeft = len(m.Blocks) - at.Block
			return nil
		}
		if err := b.check(r.sc); err != nil {
			return err
		}
		found, err := r.ask(ctx, b)
		if err != nil {
			r.res.Failure, r.res.BlocksLeft = err, len(m.Blocks)-at.Block
			return nil
		}
		r.store.add(found)
		r.res.Unread = append(r.res.Unread, b.Unread...)
		r.store.Position = b.Next
		if err := r.store.save(); err != nil {
			return err
		}
		at = b.Next
	}
	if r.store.Position == m.End {
		return nil
	}
	r.store.Position = m.End // no batch: nothing in m is text
	return r.store.save()
}

// ask is what the model names in b.
func (r *run) ask(ctx context.Context, b Batch) ([]suspicion, error) {
	if b.Text == "" { // nothing but lines that are too long
		return nil, nil
	}
	r.calls++
	answer, err := r.opt.Ask(ctx, b.prompt())
	if err != nil {
		return nil, err
	}
	return b.parseAnswer(answer)
}
