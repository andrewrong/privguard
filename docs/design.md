# privguard design

privguard stops private data before it leaves the machine. It is a Go library
(the root package) and a command (`cmd/privguard`). The vendored gitleaks rules
and their loader are in `internal/gitleaks`; the `fake` command is in
`internal/fake`; the fingerprints of real values are in `internal/vault`:
`vault refresh` fills it and every check reads it. `internal/review` prepares
committed text for a language model; no command uses it yet.

## Commands

| Command | Judges |
| --- | --- |
| `privguard scan [--home d] <dir>` | A repository as a first publication: every tracked file, every commit of every local branch and tag, and HEAD. |
| `privguard check-text [--home d]` | The text on standard input. |
| `privguard check-push [--home d] [remote url]` | What a `git push` is about to publish, read from the git pre-push protocol on standard input. |
| `privguard fake --seed N [--keep field]... <file\|->` | Nothing: it turns a real JSON document into fake data (see Fake data). |
| `privguard vault refresh [--home d] <name>` | Nothing: it stores the fingerprints of real values (see Refresh). |

`check-push` checks every commit the pushed refs reach and no remote-tracking
ref has: a new branch, a force push and a tag are all covered. For each commit
it reads the lines and files that differ from every parent (so text written
while resolving a merge is read), the names of those files, the author and
committer identity and the message. An annotated tag adds its tagger, name and
message; the remote ref names are checked too. A deletion publishes nothing.

Because commits that any remote-tracking ref has are skipped, a commit already
pushed to one remote is not judged again when it is pushed to another.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Clean. |
| 1 | At least one finding. For `fake`: the result would hold real data; nothing is written. |
| 2 | The check could not be done (usage, config, git error, input that is not JSON). Nothing may be published. For `vault refresh`: nothing is stored. |

A finding names the rule, the commit, the file, the line and the fix. It never
holds the matched text; a match that is part of a file name is masked in the
name.

## Rules

| Rule | Content |
| --- | --- |
| P1 secrets | The embedded gitleaks rule set, private keys, credentials in URLs, password literals. |
| P2 identity | Home and volume paths, email addresses, IPv4 and host:port, chat ids, phone numbers, the words lists, real values of the vault. |
| P3 files | File type allow list, size limits, binary content, forbidden kinds (keys, databases, archives, `.env`). |
| P4 commit | Author, committer and tagger addresses must be noreply addresses. |

Addresses in the domains reserved for examples, and noreply addresses, are not
findings. Neither are image names with a scale suffix (`@2x`).

The gitleaks `generic-api-key` rule (a random-looking value after key, secret,
token or password context) does not block. It only advises a caller of the
library (`Scanner.Advise`): `scan` drops it and `check-text` does not check it,
so a pass is not proof that a text holds no secret.

Phone numbers: mainland China mobile numbers (with or without the country code,
written together or in 3-4-4 groups) and E.164 numbers. A number inside a
longer word or dotted number is not one. Exactly one fake number is allowed:
138 0000 0000.

Words lists: a word matches as a whole word, ignoring case. A numeric word (at
least four digits) also matches however it is written: thousands separators,
spaces, dashes and a `+86` prefix are ignored.

## Precise amounts in test data

An amount, share count or cost with more than 3 significant digits in test data
was likely copied from real data. `check-push` (in the lines the push adds) and
`scan` (in the files at HEAD, not in the history) say so on standard error, for
public and private repositories alike. `check-text` has no path and does not.
What to write instead: [test-data.md](test-data.md).

This is a reminder, not a finding: standard output, the exit code, the findings
and a refusal are the same with and without it. A path never changes what a rule
concludes; here it only selects where to remind.

- Test path: a directory named `test`, `tests`, `testdata`, `fixtures` or
  `__tests__`, or a file named `*_test.*`, `test_*.*`, `*.test.*` or
  `*.spec.*`.
- Field: the name, split at underscores, hyphens and changes of case, has the
  word amount, amt, cost, shares, qty, quantity or balance, or holds 金额, 股数,
  数量, 成本 or 余额.
- Value: on the same line, after `:`, `=` or `:=`, a number literal, possibly
  quoted, with a sign, a currency symbol or thousands separators. Significant
  digits are what is left without separators, the point and the zeros at both
  ends.
- A line holding `privguard:computed` is not reminded. The marker allows no
  finding of any rule.

Each place is `file:line`, never the value; 20 are listed and the rest counted.
Binary files and files over 1 MiB are not read. A format whose field name is on
another line (CSV) is not seen. In `check-push` the line number is that of the
commit that added the line. A library caller of `PushCheck` receives the
reminder through `Warn`.

## Fake data

`fake` writes a copy of one JSON document that can be used in tests and
samples: the same keys in the same order, nesting, array lengths and types, with
other values. The input is a file or `-` for standard input, at most 16 MiB. The
flags may stand before or after it. It reads no config directory. The result,
indented by two spaces, is the only thing written to standard output, and only
with exit code 0.

`null`, `true`, `false` and the empty string stay. Every other value is
replaced. A fake is made from the seed, the kind of the value and the order in
which the values of that kind first appear, never from the value: the sign, the
size and the order of dates are lost on purpose. Within a document equal values
of one kind have equal fakes, and different values have different ones, except
for dates and phone numbers and when the fake numbers run out (3600 integers,
2430 decimals). So a fake number may by chance be equal to a short real one.

| Value | Fake |
| --- | --- |
| Integer, decimal; also written as a string | An integer or a decimal of at most 3 significant digits, in the same type. |
| Date, time | 2000-01-01, 00:00:00, in the same writing; a zone offset becomes +00:00. |
| Email address | `user<n>@example.com` |
| IP address | An address of a documentation range (an IPv6 one when the IPv4 ones run out). |
| URL | `https://example.com/<n>` |
| Phone number | The fake number above, without spaces. |
| String in a field whose name ends in the word id, account, acct, order, no, number or ref | `FAKE-<n>` |
| String in a field named like a password | `FAKE-TEXT-<n> placeholder`; the password rule refuses a value without a space. |
| Other text, a date in an unknown writing included | `FAKE-TEXT-<n>` |

The kind is decided in this order: a field named like a password comes
first, then dates, addresses and phone numbers by their shape, then the field
name, then digits only (a date such as 20310719, a number), then text. The
elements of an array belong to the field that holds the array. A numeric id
stays a number.

`--keep` names a field, exactly and at any depth; its whole subtree, keys
included, stays as it is. It may be repeated. A name the document does not have
is a usage error. The caller answers for what is kept: it is not scanned.

A key that is not kept is refused (exit 1) when it holds four digits in a row or
matches a rule of this document, because keys are written as they are.

Before anything is written, `fake` checks its result (exit 1): each replaced
value must have the form of a fake, and no kept value may hold a value that was
replaced. Strings of 6 or more characters are searched inside the kept texts.
Numbers of 4 or more significant digits are compared without separators and
trailing zeros, also inside texts. Shorter values are not searched, and a value
that is equal to a whole kept value was released with it.

Messages name fields by path (`$.rows[0].note`), or a byte offset, never a
value. A key that looks like data or holds a replaced value is named by its
position: `$.rows[0].<key 2>`.

## Vault

`internal/vault` recognises real values without keeping them. A value is brought
to one writing, fingerprinted with a secret key and stored; the values a line may
hold are treated the same way and compared. It has nothing to do with
`Config.Fingerprints` of the root package, which exempts known findings.

One writing:

- A number loses its currency symbol or code, white space, thousands separators
  (comma, underscore, apostrophe), sign or parentheses, leading zeros and the
  trailing zeros of its fraction. `$1,357,924.60`, `-1357924.6` and
  `(1_357_924.60)` are the same.
- An id with letters is put in upper case and loses its spaces, hyphens and
  underscores. An id of digits only is a number.
- A value needs 6 significant digits: those of a number without the zeros at
  both ends, or all digits of an id. A shorter value, a name for example, is
  neither stored nor looked for; the words lists are for those.

What a line may hold: letters and digits written together are never cut, so the
digits inside a hash are no value, and neither are the parts of a decimal. Up to
12 neighbouring groups with one separator between them are tried in every
sequence, because a comma may separate thousands or values: the whole, each
segment and what is between. `1,234,567` is therefore also compared as
`234,567`. A value of more than 12 groups is not stored.

The fingerprint is the first 8 bytes of the HMAC-SHA256 of that writing. Files,
in the config directory:

    vault/key           # 32 random bytes, for every vault of the directory
    vault/<name>.fp

    privguard-vault 1
    refreshed 2000-01-01T00:00:00Z
    fp account 0123456789abcdef

The directory has mode 0700, the files 0600. A write appends to the old content,
in a temporary file that is then renamed; fingerprints are never removed.
Writers take turns (a lock on the directory). A key with a wider mode, a damaged
file, an unknown version, and fingerprints without their key are errors; a new
key is only made when the directory has no fingerprints. Keep a copy of the key:
without it the fingerprints are useless.

Not recognised: a rounded value, a point as the thousands separator, a number
with an exponent, a value split over two lines. A key replaced by another one is
not noticed: nothing matches any more.

A category is words of lower-case letters and digits joined by `-` or `_`, with
fewer than 6 digits in all: it is written in clear, so it must not be able to
hold a value.

### Checks

`scan`, `check-text` and `check-push` look for the values of every `[[vault]]`,
in every repository, wherever the text rules look: lines, file names, messages,
names of authors and tags, ref names, standard input. Files whose content the
other rules do not read (binary, over 1 MiB) are not read for this either. A hit
is the finding `real-data` (P2; `path-real-data` and so on in a name), once per
line. It tells the place only: not the value, its category or its vault. Where a
name is printed, the value in it is masked.

No marker allows it, in a private repository neither: not `gitleaks:allow`, not
`privguard:allow`, not `privguard:computed`. A number that equals a real one by
chance has to be changed.

The checks read files only; the command of a `[[vault]]` is run by `vault
refresh` and nothing else.

| State of a `[[vault]]` | Public or unregistered, and every `scan` | Private |
| --- | --- | --- |
| Never refreshed (no fingerprint file) | exit 2 | warning, the other vaults are used |
| Damaged file or key, key missing | exit 2 | exit 2 |
| Last refresh over `max_age_days` ago | warning | warning |

Warnings go to standard error, name the vault and change no exit code. Without
`[[vault]]` nothing under `vault/` is read.

A program that uses the library calls `LoadVault` with the config directory and
passes the result as `Vault` in `Config`, `PushCheck` or `PublicationCheck`. It
has to look at `Missing` and `Stale` itself.

Within one check a value is fingerprinted once, also when several vaults hold
it. After 262,144 different values the memory of them is emptied, to bound it.

`go test . -run '^$' -bench BenchmarkVaultScan` scans about 100,000 generated
lines, one in four with numbers, with and without 10,000 fingerprints. On an
Apple M4 Pro: 0.8 s without, 1.3 s with (reading the fingerprints included).
There is no time limit in the tests.

### Refresh

`vault refresh <name>` runs the command of the `[[vault]]` called `name` and
adds what it prints to `vault/<name>.fp`. It needs no repository and no words
list. privguard has no database driver and handles no password: the command
gets its own (a password file, a keychain, its environment). It is started
without a shell, in the config directory (a relative path in it starts there),
with the environment of privguard and no standard input.

Its standard output is one `category<TAB>value` per line, at most 64 MiB. Here a
category has no `_`. Empty lines are ignored. Its standard error is discarded.

Exit 2, with every file of the vault left as it was, when the command cannot be
started, ends with another status than 0, runs longer than `timeout_seconds`, is
still holding its output open a second after it ended, or prints too much; when
a line has another form (only its number is told); and when no value can be
stored. At the time limit only the command itself is killed, not what it
started: a wrapper script should `exec` its program.

Success is one line of counts on standard output: values read, accepted (long
enough to be stored), new fingerprints, and too short (every value that is not
accepted, one that is neither a number nor an id included). Nothing the command
writes is ever repeated.

## Review material

`internal/review` is a library: it collects the committed text that was not read
yet, withholds what the rules match and cuts the rest into batches. It calls no
model and stores nothing; the caller keeps the position.

What is collected (only what is committed counts):

- With the last commit that was read: the message and the added lines of every
  commit that HEAD has and that commit has not. Of a merge, only the lines that
  differ from every parent.
- Without one, when the full tree is asked for, or when that commit is not in the
  repository any more: every tracked file at HEAD, without messages.

The material is a list of numbered blocks, each the new lines of one file in one
commit or one commit message, with their line numbers. Parents come before their
children; within a commit the message comes first, then the files by path.

A line is replaced by `[withheld]` when any rule matches it: the words lists, the
vault, every text rule, and the two that never block (`generic-api-key` and, in
test data, precise amounts). No marker exempts a line, `privguard:computed`
included, and a rule for one type of file applies to all. Also withheld are

- every line of a private key, from its first to its last line. The whole file
  decides, so lines added in the middle of an old key count. A key without an end
  goes on to the end of the file.
- every line of a file of a forbidden kind (`.env`, key files).

A file name that a rule matches is shown as `[withheld name]`. Binary files and
files over 1 MiB are not in the material; their names are listed apart, each
once.

A batch is text of at most the given number of bytes: a header for each block,
`#2 file a.txt (commit 01234567)`, then `<line number>: <line>`. A block may be
cut between two lines; the next batch repeats its header. A line that does not
fit into a batch with its header alone is listed as unread and passed over.

A position is the last commit read completely, the commit being read, and the
block and line to go on from. Until that commit is read completely, later
commits wait, so the blocks keep their order. When a commit of the position is
gone, the reading starts over; a block or line that does not exist is an error.
The words lists and the vault are applied anew each time and move no line.

## Config directory

Given by `--home`, or `PRIVGUARD_HOME`. There is no default.

    config.toml
    words/global.txt
    words/<name>.txt
    vault/                          # see Vault

`config.toml`:

    version = 1                     # required

    [[repo]]
    name = "example"                # names words/example.txt
    path = "/path/to/example"       # the repository (any worktree of it matches)
    visibility = "private"          # "public" or "private"
    types = [".py"]                 # extra file types this repository may add

    [[repo.approved_image]]
    path = "docs/logo.png"
    sha256 = "<hex digest of the file>"

    [[vault]]
    name = "example"                # names vault/example.fp; written like a repo name
    command = ["/path/to/export-values", "--all"]   # program and arguments, no shell
    timeout_seconds = 120           # optional, default 120
    max_age_days = 30               # optional, default 30; older: the checks warn

A missing `config.toml`, a wrong version or an unknown key is exit 2, and so is
a `[[vault]]` without a command, with a number that is not positive, or with the
name of another one (case ignored). A privguard older than `[[vault]]` refuses
the whole file: upgrade first. A
repository no `[[repo]]` names is public.

| Visibility | Empty or missing words lists | Inline allow markers |
| --- | --- | --- |
| public or unregistered | exit 2 | ignored |
| private | warning | honoured |

`scan` needs a words list whatever the visibility, and ignores allow markers.
It does not read the `types` key: besides the allow list, it accepts the file
types already tracked at HEAD.

Where markers are honoured there are two. `gitleaks:allow` on a line exempts it
from the secret rules. `privguard:allow <id>` exempts it, with the id registered
in `.privguard/allow.yaml` as a remote already has it:

    reasons:
      - id: rule-definition
        why: the line defines a rule

Neither exempts a real value of the vault.

## Known limits

- The content of small images (their metadata included), audio files and fonts
  is not read: they are judged by type and size only.
- `scan` does not read the configured `types`.
- `generic-api-key` hits never block (see Rules).
- The review material judges a file as it is in each commit: a private key whose
  first line only a later commit adds is not recognised in the earlier one.
- `fake` does not look for replaced values in the keys, only for keys that look
  like data themselves. A name of a person used as a key passes.
