# privguard design

privguard stops private data before it leaves the machine. It is a Go library
(the root package) and a command (`cmd/privguard`). The vendored gitleaks rules
and their loader are in `internal/gitleaks`; the `fake` command is in
`internal/fake`.

## Commands

| Command | Judges |
| --- | --- |
| `privguard scan [--home d] <dir>` | A repository as a first publication: every tracked file, every commit of every local branch and tag, and HEAD. |
| `privguard check-text [--home d]` | The text on standard input. |
| `privguard check-push [--home d] [remote url]` | What a `git push` is about to publish, read from the git pre-push protocol on standard input. |
| `privguard fake --seed N [--keep field]... <file\|->` | Nothing: it turns a real JSON document into fake data (see Fake data). |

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
| 2 | The check could not be done (usage, config, git error, input that is not JSON). Nothing may be published. |

A finding names the rule, the commit, the file, the line and the fix. It never
holds the matched text; a match that is part of a file name is masked in the
name.

## Rules

| Rule | Content |
| --- | --- |
| P1 secrets | The embedded gitleaks rule set, private keys, credentials in URLs, password literals. |
| P2 identity | Home and volume paths, email addresses, IPv4 and host:port, chat ids, phone numbers, the words lists. |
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

## Config directory

Given by `--home`, or `PRIVGUARD_HOME`. There is no default.

    config.toml
    words/global.txt
    words/<name>.txt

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

A missing `config.toml`, a wrong version or an unknown key is exit 2. A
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

## Known limits

- The content of small images (their metadata included), audio files and fonts
  is not read: they are judged by type and size only.
- `scan` does not read the configured `types`.
- `generic-api-key` hits never block (see Rules).
- `fake` does not look for replaced values in the keys, only for keys that look
  like data themselves. A name of a person used as a key passes.
