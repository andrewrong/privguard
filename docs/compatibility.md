# What stays the same in 1.x

A script, a config directory or a Go program that works with privguard 1.0 works
with every later 1.x. What this document lists is only added to: nothing listed
is removed, renamed or given another meaning before 2.0. What may change all the
same is under [Not promised](#not-promised). How things work is in
[design.md](design.md).

The promise is about upgrading. A later 1.x reads every file an earlier one
wrote, but not the other way round: an older program refuses a file of a later
format version, and `config.toml`, a review state or a manifest with a key or
member it does not know, and leaves it as it is. Two readers are not that strict:
`.privguard/allow.yaml` ignores what it does not know, and the library function
`LoadVault` reads only `version` and `[[vault]]` of `config.toml` and passes over
unknown keys inside `[[repo]]`, `[review]` and `[doctor]`. It does refuse an
unknown key elsewhere, and a key written in another case anywhere. Upgrade every
privguard that uses a config directory before using what is new.

Tests check a part of this document against the code: the tables of commands,
exit codes and keys, the defaults and ranges of the numbers, the lists under
[api](api), the fixed parts of the lines of `review`, and samples of the files as
1.0 has them. No test checks the rest of the text.

## Commands

| Command | Arguments | Flags | Exit codes |
| --- | --- | --- | --- |
| `scan` | one directory | `--home` | 0, 1, 2 |
| `check-text` | none; the text on standard input | `--home` | 0, 1, 2 |
| `check-push` | at most two, the remote and its URL, as git gives them to a pre-push hook; its lines on standard input | `--home` | 0, 1, 2 |
| `fake` | one file, or `-` for standard input; with `--check` one or more data files | `--seed`, `--keep`, `--jsonl`, `--out`, `--text`, `--home`, `--check` | 0, 1, 2 |
| `vault` `refresh` | the name of one `[[vault]]` | `--home` | 0, 2 |
| `review` | at most one directory; without it the current one | `--home`, `--full` | 0, 1, 2, 3, 4 |
| `review` `dismiss` | one or more IDs | `--home` | 0, 2 |
| `install` | none | `--dir`, `--home` | 0, 2 |
| `doctor` | none | `--home` | 0, 1, 2, 4 |
| `selftest` | none | `--unsampled` | 0, 1, 2 |
| `compare` | one or more directories | `--old-home`, `--home`, `--old-allow`, `--allow`, `--old-program` | 0, 1, 2 |

- `--home <dir>` is the config directory. Without it the variable
  `PRIVGUARD_HOME` names it. `fake` takes the flag only with `--text` and is the
  one command that works without a config directory.
- `--seed <n>` is an integer, needed whenever `fake` makes data.
- `--keep <field>` leaves the subtree of a field as it is. It may be repeated.
- `--jsonl` reads one JSON value on each line; a file name ending in `.jsonl` does
  the same.
- `--out <name>.fake.json` or `<name>.fake.jsonl` writes the data and its manifest
  to files. Without it the result goes to standard output, and nothing else does.
- `--text` reads a plain text. It does not go with `--keep`, `--jsonl`, `--out` or
  `--check`.
- `--check` compares data files with their manifests. Of the other flags none goes
  with it.
- `--unsampled` also lists, one on each line, the gitleaks rules the exam of
  `selftest` has no sample for.
- `--old-home <dir>` is the config directory before a change, `--home` the one
  after it. `--old-allow <file>` and `--allow <file>` stand for the allow entries
  of one side and go with exactly one directory.
- `--old-program <path>` is an earlier privguard whose `scan` is compared with
  that of this one. It does not go with `--old-home`, `--old-allow` or `--allow`.
- `--full` starts over with the whole tree at HEAD.
- `--dir <dir>` is where `install` writes the hooks; it is required.

The flags of `fake` may stand before or after the file; those of the other
commands stand before the arguments. `check-push` judges the repository `GIT_DIR`
names, if it is set. No other command reads that variable.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Clean, or done. For `doctor`: no problem and nothing unknown; there may be hints. |
| 1 | Something was found. For `fake`: the result would hold real data, and there is no output. For `fake --check`: a file does not match its manifest, or one of the two is missing or cannot be used. For `doctor`: a problem. For `selftest`: a case of the exam, or the gitleaks rules, differ. For `compare`: something is refused less than before, or a setting was loosened. |
| 2 | It could not be done: usage, configuration, git, a file that cannot be read. Nothing was judged clean. |
| 3 | `review`: the model command cannot be started or does not answer well. |
| 4 | `review`: not everything was read, and nothing is suspicious. `doctor`: something could not be found out, and there is no problem. |

A code keeps its meaning. A later version may add a code, so take every code but 0
as "not clean".

A `review` to which more than one result applies ends with the first of 2, 3, 1,
4 and 0.

## What is printed and what leaves the machine

No command prints the matched text of the content it checks, whether a rule, a
words list or a vault matched it: a finding names the rule, the place and the
fix, and a match in a file name is masked. That is about checked content.
`install` prints the directory you give it and the `core.hooksPath` that was set
before.

privguard itself sends something out in three places only: `review` gives
committed content that nothing matches to the model command of `[review]`;
`vault refresh` runs the command of the `[[vault]]`, which may use the network;
and `doctor` asks GitHub about the repositories on github.com that are pushed
to. A private repository is reviewed only when its `[[repo]]` says
`review = true`.

Besides these, in a repository that is a partial clone (made with `--filter`),
git may on its own fetch missing content from the remote of that repository.
`doctor` and `compare` between two config directories prevent such a fetch; the
other commands do not.

## config.toml

The file is TOML. A missing required key, a value outside what the table allows
or an unknown key is exit 2 for every command that reads the file, and the message
names the key and not its value. For a syntax error, a number out of range or a
value of the wrong type the message says which of these it is, with the line and
the key when they are known, and quotes nothing of the file. Keys are case sensitive: `NAME` or `Path` is an
unknown key. Later versions may add keys;
each will be optional, and leaving it out will keep the behaviour of before.

### Keys

`repo` and `vault` are lists of tables (`[[repo]]`, `[[vault]]`), and so is
`repo.approved_image`. A key is required in each entry of its list; the lists and
the tables `[review]` and `[doctor]` may be left out.

| Key | Type | Default | Allowed |
| --- | --- | --- | --- |
| `version` | integer | required | 1 |
| `repo.name` | text | required | letters, digits, dot, underscore and hyphen; the first is no dot and no hyphen |
| `repo.path` | text | required | an absolute path of a directory of the repository or of one of its work trees; see below |
| `repo.visibility` | text | required | `public` or `private` |
| `repo.types` | list of texts | none | file types such as `.csv`, or whole file names, that the repository may add; forbidden kinds stay forbidden; see below |
| `repo.review` | boolean | not set: a private repository is not reviewed, a public one may be | `true` or `false` |
| `repo.require_terms` | boolean | `false` | `true` or `false`: with `true`, the checks of the repository end with 2 unless its own words list has a word; see below |
| `repo.approved_image.path` | text | required | the path of the image in the repository, not empty |
| `repo.approved_image.sha256` | text | required | the SHA-256 of the image, 64 lower-case hexadecimal digits |
| `vault.name` | text | required | as `repo.name`; no two are the same, case ignored |
| `vault.command` | list of texts | required | the program and its arguments, no shell |
| `vault.timeout_seconds` | integer | 120 | 1 to 9223372036 |
| `vault.max_age_days` | integer | 30 | 1 to 9223372036854775807 |
| `review.command` | list of texts | none: only `review` needs it, and ends with 2 | the program and its arguments, no shell |
| `review.timeout_seconds` | integer | 300 | 1 to 9223372036 |
| `review.max_prompt_bytes` | integer | 200000 | 1 to 2147483647 |
| `review.max_calls` | integer | 10 | 1 to 2147483647 |
| `review.context_lines` | integer | 3 | 0 to 20 |
| `doctor.roots` | list of texts | none: only `doctor` needs it, and ends with 2 | absolute paths |
| `doctor.exclude` | list of texts | none | absolute paths |

With `require_terms = true`, `scan`, `check-text`, `check-push`, `review`,
`review dismiss` and `fake --text` end with 2 when `words/<repo name>.txt` is
missing, cannot be read or has no word. They also end with 2 in a repository that
no `[[repo]]` names when such an entry has a `repo.path` that leads to no git
repository of its own and the repository has its name: that of its main
directory, or the last part of the address of a remote, as written or as git
rewrites it with `insteadOf`, without a closing `/.git` or `.git`, case ignored.
`require_terms` on an entry named `global` (case ignored) is refused: its words
list would be the global one. An earlier
privguard refuses the whole file for this key: upgrade every machine before using
it.

A `repo.path` may name a subdirectory of the repository; the entry applies to the
whole repository all the same. Not so with `require_terms = true`: then the path
has to be the main directory of a repository or of a linked work tree, or a bare
repository (symbolic links are resolved first), and another one leads to no
repository.

A `repo.path` that is absolute but leads nowhere is accepted, since a disk may not
be mounted: the entry then applies to no repository, and `doctor` says so as a
hint. One that starts with `~/` is accepted too, but `~` is not expanded, so it
matches no repository; write the whole path.

An entry of `repo.types` is refused when it is empty, `.` or `..`, holds `/`, `\`,
`*`, `?` or a control character, or starts or ends with a space: no file type or
file name is written like that.

A `max_prompt_bytes` that does not hold the fixed instructions of `review` is
refused by that command. The length of the instructions is not promised; the
default will always be enough.

A repository that no `[[repo]]` names is treated as public.

## Files in the config directory

| File | Format | Version |
| --- | --- | --- |
| `config.toml` | see above | `version = 1` |
| `words/global.txt`, `words/<repo name>.txt` | UTF-8 text, one word or phrase on each line, spaces around it ignored; empty lines and lines starting with `#` are ignored, as is white space followed by `#` and the rest of a line behind a word (where a word matches: [design.md](design.md#rules)); at most 1 MiB | none |
| `vault/key` | 32 random bytes, mode 0600 | none |
| `vault/<vault name>.fp` | text, see below | `privguard-vault 1` in the first line |
| `review/key` | 32 random bytes, mode 0600 | none |
| `review/<repo name>.json` | JSON, see below | `"version": 1` |
| `review/<repo name>.lock` | empty, held while a review runs | none |

A later 1.x may raise a version, and still reads version 1. It never needs a
vault to be refreshed again, or a finding to be dismissed again, because of the
upgrade: fingerprints and IDs are made the same way, from the same keys.

### Fingerprints

    privguard-vault 1
    refreshed 2000-01-01T00:00:00Z
    fp account 0123456789abcdef

After the first line come, in any order, lines `refreshed <time>` (RFC 3339, the
last one counts) and `fp <category> <16 lower-case hexadecimal digits>`. Each line
ends with a line feed.

### Review state

    {
      "version": 1,
      "position": {"done": "<commit>", "target": "<commit>", "block": 1, "line": 2},
      "findings": [
        {"id": "01234567", "file": "a.txt", "line": 1, "commit": "<commit>", "code": "person"}
      ],
      "dismissed": ["89abcdef"],
      "split": [{"lines": 1, "level": 2}],
      "unreviewed": [
        {"id": "0a1b2c3d", "file": "a.txt", "line": 2, "end": 3, "commit": "<commit>", "cause": "answer"}
      ]
    }

`dismissed`, `split`, `unreviewed`, the members of `position` and the `file` of a
commit message are left out when there is nothing to say. `cause` is `command`,
`answer` or `entry`; the codes are those of the answer below. The file belongs to
privguard: do not write it, use `review dismiss`. Other programs may read
`position.done`, the last commit that was read completely; it is left out when
there is none.

## Files in a repository

### Manifest of fake data

`<name>.fake.meta.json` stands beside `<name>.fake.json` or `<name>.fake.jsonl`:

    {
      "version": 1,
      "generator": "privguard fake",
      "keep": ["status"],
      "keep_hidden": 1,
      "sha256": "<64 lower-case hexadecimal digits>"
    }

`keep` are the kept field names. `keep_hidden`, from 0 to 999, counts those that
are not named because they look like data; privguard leaves it out when there is
none.
`sha256` is the checksum of the bytes of the data file. An unknown member makes the
manifest unreadable. Member names are case sensitive, so `SHA256` is an unknown
member; a name that is there twice makes the manifest unreadable too.

### Allow markers

`.privguard/allow.yaml` registers the reasons that `privguard:allow <id>` may give:

    reasons:
      - id: rule-definition
        why: the line defines a rule

Each entry needs both members; others are ignored. The file has no version.
`scan` and `check-text` never honour a marker, whatever the repository. For
`check-push` the file counts as a remote already has it, and only in a repository
registered as private;
a file that is missing there or cannot be read registers nothing.
`privguard:allow <id>` exempts identity matches (P2, except a real value of a
vault) and `password-literal`, no other secret. The marker `gitleaks:allow`, for
the secret rules, `password-literal` included, needs no registration and counts
in the same repositories, except in the library's `PushGate`.

`PushGate` is stricter than it was, a change of behaviour: there `gitleaks:allow`
counts only on a line that also has `privguard:allow <id>` with a registered
reason. Before, `gitleaks:allow` alone passed, so whoever wrote a password could
let it through. To register, add an entry with `id` and `why` under `reasons`
in `.privguard/allow.yaml`, get it into the base commit (`PushGate` reads the
file of the base only, so a change cannot register its own reason), and write
both markers on the line:

    <the line>  # gitleaks:allow privguard:allow <id>

`compare` lists the lines that only the old rule passed. `check-push`, `Scan`
and the other library functions count markers as before. `privguard:computed` only keeps a line out of the reminder of
precise amounts.

## Commands you configure

### Output of a vault command

The command of a `[[vault]]` prints one value on each line, a category, a tab and
the value:

    account<TAB>FAKE-123456

A category is words of lower-case letters and digits joined by `-`, with fewer
than 6 digits in all. A line may end with a carriage return and a line feed. Empty
lines are ignored, any other line is exit 2. The output is at most 64 MiB, and the
exit status has to be 0. The command starts in the config directory.

### Answer of a review command

The command of `[review]` gets the prompt on standard input, in an empty
directory, and prints one JSON object:

    {"findings":[{"block":1,"line":12,"code":"account"}]}

Other members are ignored. The codes are `person`, `account`, `amount`, `contact`,
`address`, `internal`, `credential` and `other`. A later version may accept more
codes; it always accepts these.

## Output of review

Other programs read the standard output of `review`. These parts of its lines
stay as they are; `…` stands for text that is not promised.

| Line about | Fixed parts |
| --- | --- |
| a suspicious line | `<place>: <code>: … [<id>]` |
| a finding whose line is gone | `<place>: no longer at HEAD …` |
| blocks that are left | `… not finished: <n> block …` |
| a part never answered well | `… not reviewed: <place>-<end>: … review dismiss <id>` |
| a file that is too large | `… <file> is too large to read …` |
| a line that is too long | `… <place> is too long for one call …` |

A `<place>` is `<file>@<commit>:<line>`, or `commit:<commit>:<line>` for a commit
message, with the first 8 digits of the commit. `<file>` is the path, which may
hold spaces; `[withheld name]` when a rule matches it; and in double quotes, with
escapes, when it holds a character that does not print. `<end>` is the last line
of the part, `<code>` one of the codes of an answer and `<id>` 8 hexadecimal
digits.

## Go packages

The exported declarations of these packages are stable:

- `github.com/andrewrong/privguard`: [api/privguard.txt](api/privguard.txt), all
  but those under [Public but not promised](#public-but-not-promised).
- `github.com/andrewrong/privguard/fake`: [api/fake.txt](api/fake.txt), all but
  `Forms`.

Each list has a line for every constant, variable, function, type, field and
method. In 1.x no line is removed or changed. Added may be functions, types,
methods, constants and fields, and the zero value of a new field keeps the
behaviour of before. So name the fields when you build a struct, do not compare
structs with `==`, and do not embed these types where a new method or field would
clash. The interfaces `Checker` and `ValueFinder` get no more methods. Names of
parameters may change.

A new declaration goes into the list in the same change: the test fails until it
is there.

## Public but not promised

These declarations of the root package are exported only for the command of this
repository. A later 1.x may change or remove them:

- `AddedTextsWithContext`
- `TreeTexts`
- `Scanner.Withheld`
- `TermPattern`
- `Scanner.CheckTagObject`
- `PinnedRefs`
- `PinRefs`
- `PublicationCheck.Judge`, `PublicationCheck.Unregistered`
- `Verdict`, `Refused`, `Allowed`, `Reminded`
- `Judged`
- `Leniency`
- `RemoteAllowReasons`

## Newly refused

Under [What the rules match](#not-promised) a later version may refuse what an
earlier one passed. Since commits and tags are read as objects (see
[design.md](design.md#commits-and-tags)):

- what follows a NUL or a forged separator in a commit message is checked;
- so are the headers of commits and tags that were never read (unknown ones,
  `gpgsig`, `mergetag`, `encoding`), where no allow marker counts;
- so is the text behind a signature marker in a tag, unless it is the base64 of a
  complete signature block;
- a noreply address is refused when its name part holds a secret, a value of the
  vault or a word of the words lists (no word in the account of a GitHub
  address), or its domain a secret or a value of the vault;
- a commit that cannot be read or parsed, is over 1 MiB, has an `encoding`
  header of several lines or names an unknown encoding ends the check with 2 (the library: an error), `CommitsInRange` and
  `CheckRange` included.

With the words lists, where a word of 4 or more letters and digits is now found
inside identifiers, a word with Chinese characters beside `_` and digits, and a
number beside `_` (see [design.md](design.md#rules)): content that passed may be
refused, and `fake` refuses a kept value that holds such a word. A comment
behind a word of a list is no longer part of the word.

## Newly passed

A word of the words lists that is only a part of a whole time zone name is no
longer reported or masked; by itself, and in what only looks like such a name,
it is reported as before (see [design.md](design.md#rules)).

## Not promised

- **The wording of messages**: everything the commands print for people on standard
  output and standard error, its layout and order, the text of errors, of
  `Finding.String`, `Refusal.Report`, hints and reminders, and the constants that
  hold Chinese text. Use the exit code, or the fields in Go. `ParseReport` reads
  the reports of its own version. The exception are the parts listed under
  [Output of review](#output-of-review).
- **The prompt of `review`**: its text, how the material is cut into batches and
  how many calls are made below `max_calls`.
- **What the rules match**: a later version may find what an earlier one passed,
  or pass what it refused, in the same content. That goes for kinds of findings,
  the list of file types, the gitleaks rules and what `doctor` counts as a problem,
  a hint or unknown.
- **The values `fake` makes**: the same version gives the same result for the same
  seed and structure; another version may give others. Files made earlier go on
  matching their manifests. What is written as `fake` writes a value goes on
  counting as fake for `fake.Check` and `fake.CheckText`, but built-in rules
  that are added later may refuse something in it.
- **The lowest Go version** that builds privguard: a minor version may raise it.
- **The exam of `selftest`**: which cases it holds, their number and the gitleaks
  rules with a sample.
- **`fake.Forms`**, which serves the prompt of `review`.
- **Everything under `internal`**, and the Go code of `cmd/privguard`.
- **The scripts `install` writes**: run it again after an upgrade.
