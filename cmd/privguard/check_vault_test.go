package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/vault"
)

// Invented real values, each with another writing of it.
const (
	total       = "8642135.7"
	totalAgain  = "$8,642,135.70"
	accountText = "FAKE" + "-700123"
	accountBare = "fake" + "700123"
)

// The names no output may tell.
const (
	vaultName     = "zqsource"
	vaultCategory = "zqcategory"
)

// vaultHome is a config directory: config.toml holding body and a [[vault]]
// whose command is the test binary, and a words list. The vault holds total
// and accountText, refreshed at refreshedAt.
func vaultHome(t *testing.T, body string, more ...string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	lines := append([]string{`name = "` + vaultName + `"`, "command = ['" + self + "']"}, more...)
	home := newHome(t, body+vaultBlock(lines...), word+"\n")
	fill(t, home, vaultName, refreshedAt, total, accountText)
	return home
}

// fill adds values to the vault called name, as a refresh at the time at.
func fill(t *testing.T, home, name string, at time.Time, values ...string) {
	t.Helper()
	v, err := vault.Open(home, name)
	if err != nil {
		t.Fatal(err)
	}
	var add []vault.Value
	for _, text := range values {
		add = append(add, vault.Value{Category: vaultCategory, Text: text})
	}
	if res, err := v.Add(at, add); err != nil || res.Skipped > 0 {
		t.Fatalf("fill the vault: %+v, %v", res, err)
	}
}

// tellsNothing fails when the output holds a value or where it comes from.
func (r result) tellsNothing(t *testing.T, name string) {
	t.Helper()
	for _, secret := range []string{total, totalAgain, "8,642,135", accountText, accountBare, vaultName, vaultCategory} {
		if strings.Contains(r.out+r.err, secret) {
			t.Errorf("%s: the output holds %q:\n%s%s", name, secret, r.out, r.err)
		}
	}
}

func short(t *testing.T, repo, rev string) string { return git(t, repo, "rev-parse", rev)[:8] }

// covers: A1
func TestCheckPushBlocksVaultValue(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	home := vaultHome(t, "version = 1\n")
	checkPush(t, repo, home).want(t, "clean", 0)
	commit(t, repo, "b.txt", "one\npaid "+totalAgain+" in full\n")
	got := checkPush(t, repo, home)
	got.want(t, "added line", 1, "fix: real-data is ")
	got.tellsNothing(t, "added line")
	if first, _, _ := strings.Cut(got.out, "\n"); first != "b.txt@"+short(t, repo, "main")+":2: real-data [P2]" {
		t.Errorf("the finding is %q", first)
	}
}

// covers: A1
func TestCheckPushBlocksVaultValueOutsideLines(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change func(repo string)
		ref    string
		says   string
	}{
		"file name": {func(repo string) { commit(t, repo, "docs/report_"+accountBare+".txt", "x\n") },
			"refs/heads/main", ": path-real-data [P2]"},
		"message": {func(repo string) { git(t, repo, "commit", "-q", "--allow-empty", "-m", "sum", "-m", totalAgain) },
			"refs/heads/main", " message:3: real-data [P2]"},
		"author name": {func(repo string) {
			git(t, repo, "commit", "-q", "--allow-empty", "-m", "x", "--author", accountBare+" <"+noreply+">")
		}, "refs/heads/main", ": name-real-data [P4]"},
		"ref name": {func(string) {}, "refs/heads/" + accountBare, ": ref-real-data [P2]"},
	} {
		repo := newRepo(t)
		c.change(repo)
		line := "refs/heads/main " + git(t, repo, "rev-parse", "main") + " " + c.ref + " " + strings.Repeat("0", 40) + "\n"
		got := invoke(t, repo, line, nil, "check-push", "--home", vaultHome(t, "version = 1\n"))
		got.want(t, name, 1, c.says, "fix: ")
		got.tellsNothing(t, name)
	}

	repo := newRepo(t)
	git(t, repo, "tag", "-a", "v-"+accountBare, "-m", "sum "+totalAgain)
	line := "refs/tags/v1 " + git(t, repo, "rev-parse", "v-"+accountBare) + " refs/tags/v1 " + strings.Repeat("0", 40) + "\n"
	got := invoke(t, repo, line, nil, "check-push", "--home", vaultHome(t, "version = 1\n"))
	got.want(t, "tag", 1, ": name-real-data [P4]", " message:1: real-data [P2]")
	got.tellsNothing(t, "tag")
}

// The reminder of precise amounts names files, so it masks values in them.
func TestCheckPushMasksVaultValueInReminder(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	commit(t, repo, "testdata/"+accountBare+".txt", amountLine("amount", precise))
	got := checkPush(t, repo, vaultHome(t, "version = 1\n"))
	got.want(t, "reminder", 1, "docs/test-data.md")
	got.tellsNothing(t, "reminder")
}

func scanRepo(t *testing.T, repo, home string) result {
	t.Helper()
	return invoke(t, repo, "", nil, "scan", "--home", home, repo)
}

// covers: A2
func TestScanFindsVaultValue(t *testing.T) {
	t.Parallel()
	home := vaultHome(t, "version = 1\n")
	for name, c := range map[string]struct {
		change func(repo string)
		says   string // at the start of a line of the output
	}{
		"HEAD":           {func(repo string) { commit(t, repo, "b.txt", "one\n"+totalAgain+"\n") }, "b.txt:2: real-data [P2]"},
		"HEAD, by an id": {func(repo string) { commit(t, repo, "b.txt", accountBare+"\n") }, "b.txt:1: real-data [P2]"},
		"history": {func(repo string) {
			commit(t, repo, "b.txt", totalAgain+"\n")
			commit(t, repo, "b.txt", "gone\n")
		}, "b.txt@"},
		"message": {func(repo string) { git(t, repo, "commit", "-q", "--allow-empty", "-m", totalAgain) }, "commit:"},
		"file name": {func(repo string) {
			commit(t, repo, "testdata/"+accountBare+".txt", amountLine("amount", precise))
		}, "testdata/[redacted:real-data].txt@"},
		"tag": {func(repo string) { git(t, repo, "tag", "-a", "v1", "-m", totalAgain) }, "tag:v1 message:1: real-data"},
	} {
		repo := newRepo(t)
		scanRepo(t, repo, home).want(t, name+", before", 0)
		c.change(repo)
		got := scanRepo(t, repo, home)
		got.want(t, name, 1, "real-data [P2]", "fix: ")
		if !strings.Contains("\n"+got.out, "\n"+c.says) {
			t.Errorf("%s: no line starts with %q:\n%s", name, c.says, got.out)
		}
		got.tellsNothing(t, name)
	}
}

// covers: A3
func TestCheckTextFindsVaultValue(t *testing.T) {
	t.Parallel()
	home := vaultHome(t, "version = 1\n")
	check := func(text string) result {
		return invoke(t, t.TempDir(), text, nil, "check-text", "--home", home)
	}
	check("one\n1,234\n").want(t, "clean", 0)
	got := check("one\npaid " + totalAgain + " by " + accountBare + "\n(8_642_135.7)\n")
	got.want(t, "hit", 1, "stdin:2: real-data [P2]\nstdin:3: real-data [P2]\n", "fix: real-data is ")
	got.tellsNothing(t, "hit")
}

// covers: A4
func TestMarkersCannotAllowVaultValue(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	commit(t, repo, ".privguard/allow.yaml", "reasons:\n  - id: sample\n    why: test\n")
	remote := t.TempDir()
	git(t, remote, "init", "-q", "--bare")
	git(t, repo, "remote", "add", "origin", remote)
	git(t, repo, "push", "-q", "origin", "main")
	home := vaultHome(t, registered(repo, "private", ""))
	allow, gitleaks := "privguard"+":allow sample", "gitleaks"+":allow"
	password := "password = \"" + accountBare + "x " + accountBare + "\""
	all := allow + " " + gitleaks + " privguard:computed\n"

	// The markers do count here: they allow the other findings of a line.
	commit(t, repo, "c.txt", email+" "+all)
	checkPush(t, repo, home).want(t, "another finding", 0)

	// The last lines hold a finding that a marker allows around the value.
	write(t, home, "words/demo.txt", "zq "+accountBare+" zq\n")
	commit(t, repo, "b.txt", totalAgain+" "+allow+"\n"+totalAgain+" "+gitleaks+"\n"+
		"amount: "+totalAgain+" privguard:computed\n"+totalAgain+" "+all+
		password+" "+all+"zq "+accountBare+" zq "+all)
	got := checkPush(t, repo, home)
	at := "b.txt@" + short(t, repo, "main")
	got.want(t, "marked", 1, at+":1: real-data", at+":2: real-data", at+":3: real-data",
		at+":4: real-data", at+":5: real-data", at+":6: real-data", "refused, 6 finding(s)")
	got.tellsNothing(t, "marked")
}

// covers: A5
func TestMissingVaultFile(t *testing.T) {
	t.Parallel()
	const refreshFirst = "privguard vault refresh fresh"
	fresh := vaultBlock(`name = "fresh"`, `command = ["source"]`)
	repo := newRepo(t)
	checkText := func(home string) result {
		return invoke(t, repo, "hello\n", nil, "check-text", "--home", home)
	}
	for name, body := range map[string]string{
		"public":       registered(repo, "public", ""),
		"unregistered": "version = 1\n",
	} {
		home := vaultHome(t, body+fresh)
		checkPush(t, repo, home).want(t, name+" push", 2, refreshFirst, "not checked")
		checkText(home).want(t, name+" text", 2, refreshFirst)
		// No vault was ever refreshed.
		checkPush(t, repo, newHome(t, body+fresh, word+"\n")).want(t, name+", first use", 2, refreshFirst)
	}

	home := vaultHome(t, registered(repo, "private", "")+fresh)
	scanRepo(t, repo, home).want(t, "scan of a private repository", 2, refreshFirst)
	for name, got := range map[string]result{"push": checkPush(t, repo, home), "text": checkText(home)} {
		got.want(t, "private "+name, 0)
		if !strings.Contains(got.err, "warning") || !strings.Contains(got.err, refreshFirst) || got.out != "" {
			t.Errorf("private %s: want a warning on stderr only:\nstdout %s\nstderr %s", name, got.out, got.err)
		}
	}
	// The other vault is still used.
	commit(t, repo, "b.txt", totalAgain+"\n")
	checkPush(t, repo, home).want(t, "private, value of the other vault", 1, "real-data", refreshFirst)
}

// A damaged vault is never a warning; without [[vault]] nothing reads it.
func TestDamagedVaultStopsEveryCheck(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	private := registered(repo, "private", "")
	for name, damage := range map[string]func(home string){
		"fingerprints": func(home string) { write(t, home, "vault/"+vaultName+".fp", "privguard-vault 1\nnothing\n") },
		"empty file":   func(home string) { write(t, home, "vault/"+vaultName+".fp", "") },
		"key":          func(home string) { write(t, home, "vault/key", "short") },
		"no key": func(home string) {
			if err := os.Remove(home + "/vault/key"); err != nil {
				t.Fatal(err)
			}
		},
	} {
		home := vaultHome(t, private)
		damage(home)
		checkPush(t, repo, home).want(t, name+", push", 2, "vault")
		scanRepo(t, repo, home).want(t, name+", scan", 2, "vault")
		invoke(t, repo, "hello\n", nil, "check-text", "--home", home).want(t, name+", text", 2, "vault")
		write(t, home, "config.toml", private)
		if got := checkPush(t, repo, home); got != (result{}) {
			t.Errorf("%s, no [[vault]]: %+v", name, got)
		}
	}
}

// covers: A6
func TestStaleVaultOnlyWarns(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	const warning = "privguard: warning: vault \"" + vaultName + "\" was last refreshed "
	repo := newRepo(t)
	for name, c := range map[string]struct {
		more  []string
		age   time.Duration
		stale bool
	}{
		"default, 30 days":     {nil, 30 * day, false},
		"default, over 30":     {nil, 30*day + time.Second, true},
		"configured, 2 days":   {[]string{"max_age_days = 2"}, 2 * day, false},
		"configured, over 2":   {[]string{"max_age_days = 2"}, 2*day + time.Second, true},
		"configured, no limit": {[]string{"max_age_days = 9223372036854775807"}, 9000 * day, false},
	} {
		home := vaultHome(t, "version = 1\n", c.more...)
		fill(t, home, vaultName, refreshedAt.Add(-c.age), "7531864.2")
		for command, got := range map[string]result{
			"push": checkPush(t, repo, home),
			"scan": scanRepo(t, repo, home),
			"text": invoke(t, repo, "hello\n", nil, "check-text", "--home", home),
		} {
			got.want(t, name+", "+command, 0)
			if strings.Contains(got.err, warning) != c.stale || got.out != "" {
				t.Errorf("%s, %s: warned = %v, want %v\nstdout %s\nstderr %s",
					name, command, !c.stale, c.stale, got.out, got.err)
			}
		}
		got := invoke(t, repo, totalAgain+"\n", nil, "check-text", "--home", home)
		if got.want(t, name+", finding", 1, "stdin:1: real-data"); strings.Contains(got.out, vaultName) {
			t.Errorf("%s: the finding names the vault:\n%s", name, got.out)
		}
	}
}

// covers: A7
func TestChecksNeverRunVaultCommand(t *testing.T) {
	source(t, "0", "account\t700123456\n", "")
	repo := newRepo(t)
	commit(t, repo, "b.txt", totalAgain+"\n")
	private := registered(repo, "private", "")
	fresh := vaultHome(t, private)
	stale := vaultHome(t, private)
	fill(t, stale, vaultName, refreshedAt.AddDate(-1, 0, 0), total)
	missing := vaultHome(t, private)
	if err := os.Remove(filepath.Join(missing, "vault", vaultName+".fp")); err != nil {
		t.Fatal(err)
	}
	ran := func(home string) bool {
		_, err := os.Stat(filepath.Join(home, sourceMarker))
		return err == nil
	}
	for name, c := range map[string]struct {
		home             string
		push, scan, text int
	}{
		"fresh":   {fresh, 1, 1, 1},
		"stale":   {stale, 1, 1, 1},
		"missing": {missing, 0, 2, 0},
	} {
		checkPush(t, repo, c.home).want(t, name+", push", c.push)
		scanRepo(t, repo, c.home).want(t, name+", scan", c.scan)
		invoke(t, repo, totalAgain+"\n", nil, "check-text", "--home", c.home).want(t, name+", text", c.text)
		if ran(c.home) {
			t.Errorf("%s: a check ran the command of the vault", name)
		}
		// The mark does appear when the command runs.
		invoke(t, repo, "", nil, "vault", "refresh", "--home", c.home, vaultName).want(t, name+", refresh", 0)
		if !ran(c.home) {
			t.Errorf("%s: the command left no mark", name)
		}
	}
}

// Binary files and files over 1 MiB are refused as such and not read.
func TestVaultIsNotLookedUpInUnreadFiles(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	home := vaultHome(t, "version = 1\n")
	write(t, repo, "big.txt", totalAgain+"\n"+strings.Repeat("x\n", privguard.MaxFileBytes/2))
	commit(t, repo, "binary.txt", "\x00\n"+totalAgain+"\n")
	for name, got := range map[string]result{"push": checkPush(t, repo, home), "scan": scanRepo(t, repo, home)} {
		got.want(t, name, 1, "too-large", "binary")
		if strings.Contains(got.out, "real-data") {
			t.Errorf("%s: an unread file is matched:\n%s", name, got.out)
		}
	}
}
