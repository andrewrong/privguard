package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/andrewrong/privguard"
)

// comparison is one side of compare: a config directory and, when it was named,
// the file that stands for the allow entries of a remote.
type comparison struct {
	home    string
	reasons []string
	named   bool // reasons are those of --allow or --old-allow
}

// compare judges repositories under an old and a new config and reports what
// is refused less. It changes nothing.
func (a app) compare(ctx context.Context, args []string) int {
	// compare prints no name of a vault, and says a reminder once however many
	// repositories and sides it is about.
	a.unnamedVaults, a.stderr = true, &onceWriter{to: a.stderr, seen: map[string]bool{}}
	flags := flag.NewFlagSet("compare", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	oldHome := flags.String("old-home", "", "config directory before the change")
	home := flags.String("home", "", "config directory after the change")
	oldAllow := flags.String("old-allow", "", "allow.yaml of the old side")
	newAllow := flags.String("allow", "", "allow.yaml of the new side")
	oldProgram := flags.String("old-program", "", "privguard before the upgrade")
	err := flags.Parse(args)
	given := map[string]bool{} // also with an empty value
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if *home == "" {
		*home = a.getenv(homeEnv)
	}
	allows := given["old-allow"] || given["allow"]
	oneRepo := flags.NArg() == 1 || !allows
	// Either two config directories or two programs.
	configs := *oldHome != "" && *oldProgram == ""
	programs := *oldProgram != "" && *oldHome == "" && !allows
	if err != nil || flags.NArg() == 0 || !oneRepo || !configs && !programs {
		fmt.Fprintln(a.stderr, usage)
		return exitError
	}
	mask, err := masker(a.path(*oldHome), a.path(*home))
	if err != nil {
		fmt.Fprintf(a.stderr, "privguard compare: not checked: %v\n", err)
		return exitError
	}
	if programs {
		if err := a.probeOldProgram(ctx, *oldProgram); err != nil {
			fmt.Fprintf(a.stderr, "privguard compare: not checked: %v\n", err)
			return exitError
		}
		return a.compareEach(flags.Args(), mask, "%d line(s) of scan are new", func(dir string) (judgement, error) {
			got, err := a.comparePrograms(ctx, *oldProgram, *home, dir)
			if err == nil {
				got.unregistered, err = a.unregisteredIn(ctx, *home, dir)
			}
			return got, err
		})
	}
	old, err := a.side(*oldHome, "--old-allow", *oldAllow, given["old-allow"])
	var now comparison
	if err == nil {
		now, err = a.side(*home, "--allow", *newAllow, given["allow"])
	}
	if err != nil {
		fmt.Fprintf(a.stderr, "privguard compare: not checked: %v\n", err)
		return exitError
	}
	return a.compareEach(flags.Args(), mask, "%d hit(s) are refused now that were not before", func(dir string) (judgement, error) {
		return a.judgeBoth(ctx, old, now, dir)
	})
}

// onceWriter drops a write that was made before.
type onceWriter struct {
	to   io.Writer
	seen map[string]bool
}

func (w *onceWriter) Write(p []byte) (int, error) {
	if w.seen[string(p)] {
		return len(p), nil
	}
	w.seen[string(p)] = true
	return w.to.Write(p)
}

// compareEach prints what judge says about each repository, and then, in the
// words of counted, how much is stricter; that changes no exit code.
func (a app) compareEach(dirs []string, mask *privguard.Scanner, counted string, judge func(dir string) (judgement, error)) int {
	code, stricter, unregistered := exitClean, 0, 0
	for i, dir := range dirs {
		dir = a.path(dir)
		got, err := judge(dir)
		stricter += got.stricter
		label := fmt.Sprintf("repo %d (%s)", i+1, mask.Redact(filepath.Base(dir)))
		for _, line := range got.weaker {
			fmt.Fprintf(a.stdout, "%s: %s\n", label, maskPlace(mask, line.place)+line.what)
			code = max(code, exitFinding)
		}
		// Not looser: it changes no exit code.
		for _, place := range got.unregistered {
			fmt.Fprintf(a.stdout, "%s: unregistered marker: %s\n", label, maskPlace(mask, place))
		}
		unregistered += len(got.unregistered)
		if err != nil {
			fmt.Fprintf(a.stderr, "privguard compare: %s: not checked: %s\n", label, mask.Redact(err.Error()))
			code = exitError
		}
	}
	if stricter > 0 {
		fmt.Fprintf(a.stdout, "privguard compare: "+counted+"\n", stricter)
	}
	if unregistered > 0 {
		fmt.Fprintf(a.stdout, "privguard compare: %d hit(s) pass only by an unregistered gitleaks:allow; PushGate refuses them\n", unregistered)
	}
	return code
}

// path is p as named from the directory of the run; "" stays.
func (a app) path(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(a.dir, p)
}

// side is the config directory home with the allow file of flag, if any.
func (a app) side(home, flag, file string, given bool) (comparison, error) {
	out := comparison{home: home, named: given}
	if !out.named {
		return out, nil
	}
	if file == "" {
		return out, fmt.Errorf("%s names no file", flag)
	}
	data, err := os.ReadFile(a.path(file))
	if err != nil {
		return out, fmt.Errorf("the file of %s cannot be read", flag)
	}
	if out.reasons, err = allowFile(data); err != nil {
		return out, fmt.Errorf("the file of %s is not an allow.yaml with entries of id and why only", flag)
	}
	return out, nil
}

// judgement is what the two sides say about one repository.
type judgement struct {
	weaker   []weakening
	stricter int
	// unregistered are the places PushGate refuses for want of a registered
	// reason beside a gitleaks:allow.
	unregistered []string
}

// weakening is a line about what is refused less: the place of a finding, whose
// name is to be masked, and what became of it. A setting has no place.
type weakening struct{ place, what string }

// judgeBoth judges the same commits of dir on both sides. With an error it
// still holds what was found until then.
func (a app) judgeBoth(ctx context.Context, old, now comparison, dir string) (judgement, error) {
	var out judgement
	var before, after tally
	at, err := privguard.PinRefs(ctx, dir)
	if err != nil {
		return out, err
	}
	remote, tracked, err := privguard.RemoteAllowReasons(ctx, dir, at.Head())
	if err != nil {
		return out, err
	}
	var rules [2]ruleSettings
	private, strictNow := false, true
	for i, c := range []comparison{old, now} {
		s, err := a.resolve(ctx, c.home, location{dir: dir})
		if err != nil {
			return out, err
		}
		if rules[i], err = ruleSettingsOf(c.home, s); err != nil {
			return out, err
		}
		private = private || !s.strict() && !c.named
		strictNow = s.strict() // the last one is that of the new side
	}
	for _, line := range loosened(rules[0], rules[1]) {
		out.weaker = append(out.weaker, weakening{what: "loosened: " + line})
	}
	if private && !tracked {
		fmt.Fprintln(a.stderr, "privguard compare: no remote-tracking ref: no allow entry of .privguard/allow.yaml counts")
	}
	sides := []comparison{old, now}
	for i := range sides {
		if !sides[i].named {
			sides[i].reasons = remote
		}
	}
	// An entry that no line uses yet would let one pass later.
	if n := missing(sides[1].reasons, sides[0].reasons); n > 0 && !strictNow {
		out.weaker = append(out.weaker, weakening{what: fmt.Sprintf("loosened: the allow entries have %d new reason(s)", n)})
	}
	tallies := [2]*tally{&before, &after}
	for i, c := range sides {
		if *tallies[i], err = a.judge(ctx, c, rules[i].settings, dir, at); err != nil {
			return out, err
		}
	}
	out.weaker = append(out.weaker, weaker(before, after)...)
	for f, n := range after {
		out.stricter += max(0, n[privguard.Refused]-before[f][privguard.Refused])
	}
	out.unregistered, err = a.unregistered(ctx, sides[1], rules[1].settings, dir, at)
	return out, err
}

// unregisteredIn is unregistered for the config directory home and the allow
// entries a remote of dir has.
func (a app) unregisteredIn(ctx context.Context, home, dir string) ([]string, error) {
	at, err := privguard.PinRefs(ctx, dir)
	if err != nil {
		return nil, err
	}
	reasons, _, err := privguard.RemoteAllowReasons(ctx, dir, at.Head())
	if err != nil {
		return nil, err
	}
	s, err := a.resolve(ctx, home, location{dir: dir})
	if err != nil {
		return nil, err
	}
	return a.unregistered(ctx, comparison{home: home, reasons: reasons}, s, dir, at)
}

// unregistered are the places of dir that PushGate refuses with the rules and
// allow entries of c only for want of a registered reason, whether the
// repository is public or private: PushGate does not know.
func (a app) unregistered(ctx context.Context, c comparison, s settings, dir string, at privguard.PinnedRefs) ([]string, error) {
	known, err := a.loadVault(c.home, true)
	if err != nil {
		return nil, err
	}
	check := privguard.PublicationCheck{Terms: s.words, Approved: s.approved(), Vault: known}
	found, err := check.Unregistered(ctx, dir, at, c.reasons)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range found {
		out = append(out, f.String())
	}
	return out, nil
}

// tally counts the matches of each kind in each place, by verdict.
type tally map[privguard.Finding][3]int

func (a app) judge(ctx context.Context, c comparison, s settings, dir string, at privguard.PinnedRefs) (tally, error) {
	known, err := a.loadVault(c.home, true)
	if err != nil {
		return nil, err
	}
	check := privguard.PublicationCheck{Terms: s.words, Approved: s.approved(), Vault: known}
	found, err := check.Judge(ctx, dir, at, privguard.Leniency{Private: !s.strict(), Reasons: c.reasons})
	if err != nil {
		return nil, err
	}
	out := tally{}
	for _, f := range found {
		n := out[f.Finding]
		n[f.Verdict]++
		out[f.Finding] = n
	}
	return out, nil
}

// weaker is a line for each place that is refused less often than before, and
// for what it is now.
func weaker(before, after tally) []weakening {
	places := slices.SortedFunc(maps.Keys(before), func(x, y privguard.Finding) int {
		return cmp.Or(cmp.Compare(x.File, y.File), cmp.Compare(x.Line, y.Line),
			cmp.Compare(x.Kind, y.Kind), cmp.Compare(x.Rule, y.Rule))
	})
	var out []weakening
	for _, f := range places {
		old, now := before[f], after[f]
		lost := old[privguard.Refused] - now[privguard.Refused]
		say := func(what string, n int) {
			if n = min(n, lost); n > 0 {
				lost -= n
				out = append(out, weakening{f.String(), fmt.Sprintf(": was refused, now %s (%d hit(s))", what, n)})
			}
		}
		say("allowed", now[privguard.Allowed]-old[privguard.Allowed])
		say("only reminded", now[privguard.Reminded]-old[privguard.Reminded])
		say("not found", lost)
	}
	return out
}
