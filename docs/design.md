# privguard design

privguard stops private data before it leaves the machine. It is a Go library
(the root package) and a command (`cmd/privguard`). The vendored gitleaks rules
and their loader are in `internal/gitleaks`, which parses them once per process,
at the first use, for all checkers to share; the `fake` command is in
`fake` (the public package other Go programs import to make the same data and
to check it), the
file written beside its output in `internal/manifest`; the fingerprints of real
values are in `internal/vault`: `vault refresh` fills it and every check reads
it. `internal/hooks` holds the scripts of `install` and recognises them for
`doctor`. `internal/exam` holds the exam of
`selftest`, `internal/reserved` the names that are reserved, so that an address
or a host of one passes. `internal/coverage` measures what the
ways out catch (see Coverage evaluation). `internal/review` lets a language model read committed
text, for the command `review`.

What of this stays the same in every 1.x, and what may change, is in
[compatibility.md](compatibility.md).

privguard itself sends something out in three places only. `review` gives new
committed content that no rule matches, with a few unmatched lines around it, to
the model command configured in `[review]`, which may send it to a model
elsewhere; it runs only when it is called, and a private repository has to allow
it. `vault refresh` runs the command of the `[[vault]]`, which may use the
network. `doctor` sends to GitHub the names of the repositories on github.com
that are pushed to (see Visibility on GitHub).

Besides these, in a repository that is a partial clone (made with `--filter`),
git may on its own fetch missing content from the remote of that repository.
`doctor` and `compare` prevent such a fetch (`compare` of two programs checks
first that no object is missing); the other commands do not.

## Commands

| Command | Judges |
| --- | --- |
| `privguard scan [--home d] <dir>` | A repository as a first publication: every tracked file, every commit of every local branch and tag, and HEAD. |
| `privguard check-text [--home d]` | The text on standard input. |
| `privguard check-push [--home d] [remote url]` | What a `git push` is about to publish, read from the git pre-push protocol on standard input. |
| `privguard fake --seed N [--keep field]... [--jsonl] [--out name.fake.json[l]] <file\|->` | Nothing: it turns a real JSON or JSONL document into fake data (see Fake data). |
| `privguard fake --text --seed N [--home dir] <file\|->` | Nothing: it replaces the values it recognises in a plain text (see Plain text). |
| `privguard fake --check <name.fake.json[l]>...` | Whether fake data files still match their manifests (see Manifest). |
| `privguard vault refresh [--home d] <name>` | Nothing: it stores the fingerprints of real values (see Refresh). |
| `privguard review [--home d] [--full] [dir]` | What a language model finds suspicious in the new commits of the repository `dir` (default: the current directory). It stops no push (see Review). |
| `privguard review dismiss [--home d] <id>...` | Nothing: the findings with these IDs, of the repository in the current directory, are not reported again (see Result). |
| `privguard install --dir <hooks> [--home d]` | Nothing: it writes git hooks that run `check-push` for every repository (see Installed hooks). |
| `privguard doctor [--home d]` | Nothing: it reports which repositories of this machine have their pushes checked, and what would be refused (see Doctor). |
| `privguard selftest [--unsampled]` | Nothing of the user's: the program takes the exam built into it (see Selftest). |
| `privguard compare --old-home d [--home d] [--old-allow f] [--allow f] <dir>...` | Whether a change of the config directory or of the allow entries lets more pass (see Compare). |
| `privguard compare --old-program p [--home d] <dir>...` | Whether this program's `scan` reports less than an earlier one's. |

`check-push` checks every commit the pushed refs reach and no remote-tracking
ref has: a new branch, a force push and a tag are all covered. For each commit
it reads the lines and files that differ from every parent (so text written
while resolving a merge is read), the names of those files, the author and
committer identity, the message and the other headers. An annotated tag adds its
tagger, name, message and other headers; the remote ref names are checked too. A
deletion publishes nothing (see Commits and tags).

Because commits that any remote-tracking ref has are skipped, a commit already
pushed to one remote is not judged again when it is pushed to another.

The repository is the one `GIT_DIR` names, a relative path being taken from the
current directory; without `GIT_DIR` it is the one around the current directory.
The registration, the words list, the markers and every git call follow it, so
a work tree that lies inside another repository is not judged by the settings of
that one. All other variables and the git configuration of the user are ignored.
The other commands do not read `GIT_DIR`.

## Commits and tags

Commits and annotated tags are read as the objects git stores (`git cat-file`),
not as git prints them, so that every byte of one is judged by some rule. `scan`
and `check-push` read them the same way. A commit that is missing, is no commit,
is over 1 MiB, cannot be parsed (no `tree` first, no `author` or `committer`
line with an address in `<…>`), has an `encoding` header of several lines or
names an encoding that is not known was not
checked: the command ends with 2 and the library returns an error. Nothing of it
is quoted.

A control character, a NUL included, is ordinary content: what is before and
after it is judged. A text that holds one is read a second time with every
control character but a tab and a line end as a space, since most secret rules
want one after a token.

| Part | How it is judged |
| --- | --- |
| `tree`, `parent` | Not read when the value is a well-formed object id; anything else is text. |
| `author`, `committer`, `tagger` | The name by the text rules; the address by P4; what follows the address, when it is no date (at most 10 digits and a time zone), as a header. |
| message of a commit | The text rules; markers count as for lines. The `Step-Head: <40 hex>` trailer is left out. |
| `tag` (the name), message of a tag | The text rules; no marker counts. |
| every other header, unknown ones, `encoding` and the whole tag in a `mergetag` included | The text rules, the name of the header included; no marker counts. A noreply address on the `tagger` line of a `mergetag` is judged by P4 as that of an identity, not as this text. |
| the signature: the value of `gpgsig`, `gpgsig-sha256` and `mergetag`, and the message of a tag | As text, but for the base64 lines of its last complete block, which are searched as the bytes of a binary asset are (see Binary assets). |

A complete block is a `-----BEGIN …-----` line and the next `-----END …-----`
line of the same label (`PGP SIGNATURE`, `PGP MESSAGE`, `SSH SIGNATURE`,
`SIGNED MESSAGE`). Its armour headers, a line that is no base64, what follows the
block and a block without an end are text.

When the `encoding` header of a commit names another encoding than UTF-8, names,
addresses and message are judged twice: converted to UTF-8 and as written. The
names are those of the WHATWG encoding standard
(`golang.org/x/text/encoding/htmlindex`), and `CP932`, `CP936`, `CP949`,
`CP950`, `eucJP` and `CP850`, which git takes too. An encoding of which only
replacement characters can be read counts as unknown.

A noreply address passes the identity rules, so its part before the `@` is
searched for secrets, values of the vault and the words of the words lists, and
its domain for secrets and values of the vault. In an address of
`users.noreply.github.com` of the form `account` or `number+account`, no word is
looked for in the account: it is a public identity, and a words list that holds
it would refuse every push. These findings are `name-<kind>` of P4.

A finding in a header is named `commit:<id> header:<line>` or
`tag:<name> header:<line>`, the line being that of the object as `git cat-file`
prints it. A line of a message keeps the number it has in the message.

## Files of a later version

`config.toml`, a review state, a fake data manifest and a fingerprint file name
the version of their format. It is read before the rest, which is then parsed
strictly. For a version above the one the program supports, it says "written by
a newer version of privguard; upgrade it", with the exit code of a file it
cannot read, and does not write, remove or ignore the file. A version that is
missing, 0, negative or no integer, and an unknown member of a supported
version, are refused as described for each file.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Clean. |
| 1 | At least one finding. For `fake`: the result would hold real data; nothing is written. For `fake --check`: a file does not match, or one of the two is missing. For `selftest`: a case or the gitleaks rules differ. For `compare`: something is weaker. |
| 2 | The check could not be done (usage, config, git error, input that is not JSON or, for a plain text, not UTF-8). Nothing may be published. For `vault refresh`: nothing is stored. |
| 3 | `review` only: the model command cannot be started, or the model does not answer well even about the built-in material. |
| 4 | `review`: not everything was read, and nothing is suspicious. `doctor`: something could not be found out, and there is no problem. |

`review` has four different results; the first that applies in the order 2, 3, 1,
4, 0 is the exit code. Findings and what was not read are printed with any of
them. For `doctor`, 1 is at least one problem, and hints alone are 0.

A finding names the rule, the commit, the file, the line and the fix. It never
holds the matched text of the checked content; a match that is part of a file
name is masked in the name. That is about checked content: `install` prints the
directory you give it and the `core.hooksPath` that was set before.

## Rules

| Rule | Content |
| --- | --- |
| P1 secrets | The embedded gitleaks rule set, private keys, credentials in URLs, password literals. |
| P2 identity | Home and volume paths, email addresses, IPv4, IPv6 and host:port, chat ids, phone numbers, bank card numbers, the words lists, real values of the vault. |
| P3 files | File type allow list (see File types), size limits, binary content, forbidden kinds (keys, databases, archives, env files). |
| P4 commit | Author, committer and tagger addresses must be noreply addresses. |

### IPv6 addresses

`ipv6` is an address of global unicast (`2000::/3`), a unique local one
(`fc00::/7`) or a link-local one (`fe80::/10`), in any case, shortened or
written in full, in brackets before a port, with a zone (`%en0`, which belongs
to the match), with a prefix length, or before the punctuation of a sentence.
The addresses of public DNS services are reported, as for IPv4. A candidate is a
whole run of letters, digits, `_`, `.` and `:`, so no address is cut out of a
longer word; a word with one colon in front of it (`ip:`) is a label and no part
of it. `net/netip` decides what is an address, so scopes of code, style
pseudo-elements, times, hardware addresses and hashes written with colons are
none. Two decimal numbers alone in the brackets of an index (`rows[2000::3]`)
are the start and step of a slice. Dotted IPv4-mapped addresses are outside the
three ranges and are judged as IPv4, as before.

These pass:

- every address outside the three ranges, loopback `::1` and the unspecified `::`
  among them;
- the documentation ranges `2001:db8::/32` (RFC 3849) and `3fff::/20`
  (RFC 9637). The second one passes this rule only: for the host of a URL with a
  password it is not a reserved address;
- exactly three single addresses, never their neighbours: `fe80::1`, which the
  loopback interface of every macOS machine carries, and `fd00::5` and
  `2001:db9::1:1`, two made-up values of this repository's own tests that were
  published in its history before this rule. CI scans the whole history, so they
  would refuse it for ever;
- a network: a prefix length of 32 or less with no host bit set (`2000::/3`). A
  longer prefix is reported, because a /48, /56 or /64 usually stands for one
  household or one machine.

### File types

A file passes the type rule when its extension (case ignored) or its name is in
one of these, or the repository already tracks the extension, or its `[[repo]]`
names it in `types`. Env templates and small images, audio and fonts have rules
of their own. Anything else is `file-type-not-allowed`.

In `check-push`, for a repository that a `[[repo]]` registers as `private`,
`file-type-not-allowed` does not refuse: outsiders cannot see it. The file names
(masked as in findings, each once, 20 listed and the rest counted) are a
reminder on standard error; it is no finding and changes no exit code. Nothing
else is relaxed: the other findings of the same file (forbidden kind, size,
binary, content and name rules, vault) still refuse. Public and unregistered
repositories and `scan` refuse the type as before. A library caller turns this on
with `PushCheck.WarnNewTypes` (off by default) and receives the reminder through
`Warn`.

- Source: `go mod sum py pyi rs swift java kt kts c h cc cpp hpp m mm cs php rb
  pl lua scala dart js jsx mjs cjs ts tsx vue svelte html tmpl css scss less sql
  graphql proto tf gradle cmake mk sh bash zsh fish ps1 bat vim el`.
- Text and configuration: `md rst adoc txt json jsonl yaml yml toml lock plist
  ini cfg conf`.
- Names: `.gitignore`, `.gitattributes`, `.gitmodules`, `.dockerignore`,
  `.editorconfig`, `.python-version`, `.rgignore`, `.keep`, `.gitkeep`,
  `go.work` (`go.work.sum` passes as `sum`), and every name that starts with
  `Dockerfile.`. `.npmrc` is not listed: it often holds a token.
- A name without a dot (`Makefile`, `LICENSE`, `bin/run`) has no type to refuse.

`xml`, `csv`, `tsv`, `ipynb`, `pdf`, `log` and `ndjson` are not listed: they
often hold exported data. A repository that needs one names it in `types`.

The type is only the first question. Every file is still held to the size limit
and the binary check (a file without an extension that is not text is `binary`),
and every text rule, words list and vault applies to its content, except that of
a binary asset (below). Forbidden kinds stay forbidden.

An env file is `.env`, a name that starts with `.env.` or ends in `.env`
(`prod.env`), or `.envrc`. A template (a name that ends in `.env.example`,
`.env.sample` or `.env.template`) is none.

### Binary assets

A file of a small asset type other than `svg` (`png jpg jpeg gif webp ico mp3
wav ogg m4a flac woff woff2 ttf otf`) with a zero byte in its first 8000 is a
binary asset. It is not text, but what it holds is published, so its raw bytes
are searched, for what rarely turns up by chance:

- searched: every secret rule that refuses (the gitleaks rules, `private-key`,
  `url-credentials`, `password-literal`), the caller's own secrets, the words of
  the words lists and the values of the vault;
- not searched: email addresses, phone numbers, IP addresses and hosts, paths,
  chat ids, card numbers, project rules and the advisory `generic-secret`.
  Compressed data holds bytes of such shapes by chance.

A word is searched only when it is long enough: a numeric word of 6 digits or
more, any other word of 4 bytes of UTF-8 or more (four letters, two Chinese
characters). Shorter ones turn up in noise: measured on 1235 system asset files,
a word was hit by chance, per thousand files, 422 times with 2 letters, 8 times
with 3, 0.04 times with 4; 2 times with 4 digits and never with 6; 2 times with
1 Chinese character and never with 2. A value of the vault has 6 digits or more
by itself. Text files and code are searched for every word, as before. The
refusing secret rules hit 2 of 822 system asset files, which is accepted.

Most secret rules want a quote, a space, `;` or the end of the line after a
token. In an asset any byte that is not printable ASCII counts as that too: the
secrets are searched a second time with such bytes read as spaces. A token that
runs into a letter or a digit by chance (the checksum after a PNG text chunk) is
still missed by those rules.

A finding names the file, the kind and the line, counted by the line feeds in
the bytes; it never holds them. No inline marker counts in a binary asset. An
approved image is searched like any other, and an asset over its cap is refused
as `forbidden-file`. An asset that starts like a native program (ELF, Mach-O, or
`MZ` as Windows programs do) is `binary`, whatever follows. What is compressed
inside an asset (compressed text chunks of a PNG, the tables of a WOFF font) is
not seen.

The types a repository already tracks are those of what the remote has. A first
push to an empty remote (a repository without any remote-tracking ref) takes what
it pushes as that baseline: no type of it is new, so none is refused, while the
content of every file is checked as always. This is intended. `scan` likewise
accepts the types tracked at HEAD.

Addresses in the domains reserved for examples, and noreply addresses, are not
findings. Neither are image names with a scale suffix (`@2x`).
Neither is the SSH login of a public code hosting site, `git@` followed by
`github.com`, `gitlab.com`, `bitbucket.org`, `gitee.com` or `codeberg.org`: it
is the same for everyone. The account and repository behind it are read like any
other text, and `git@` of any other host is an email address.

A file name with a line number is not a host and port: a source or text file
(`util.go:42`), a file that ends in `.tf`, `.tfvars`, `.gradle`, `.lock`,
`.conf`, `.xml` or `.mm` (in either case, though `tf` and `mm` are country
domains too), and a variant of `Dockerfile` or `Makefile`
(such as `Dockerfile.prod`). The `fake` command keeps to the source and text files.

The gitleaks `generic-api-key` rule (a random-looking value after key, secret,
token or password context) does not block. It only advises a caller of the
library (`Scanner.Advise`): `scan` drops it and `check-text` does not check it,
so a pass is not proof that a text holds no secret.

Values next to each other are each judged by themselves: an address that passes,
or a separator that ends one value and starts the next, hides nothing behind it.
A rule still wants its own characters around its value: most vendored secret
rules end a token only at a quote, a space, `;`, a written line break or the end
of the line. Those of them that block are read a second time with `&` `)` `]` `}`
`,` `:` `|` `<` `>` `#`, a backslash, and a full stop before a space or the end
of the line ending a token too; what either expression finds counts. The
advisory rule and the vendored file do not change. One value is not taken from
the second reading: `s.` with 24 characters of `vault-service-token` that hold
one run of digits and otherwise letters is read as a method name
(`s.ReadUint16LengthPrefixed)`). With two runs or more it is a token, and with
one it still is where the vendored rule ends it (a quote, a space, `;`, a
written line break, the end of the line). So a real token with one run in front
of the other punctuation is missed. The
Azure AD client secret rule is read with more of them than the vendored file has:
behind the secret `:` `;` `=` `/` `|` `(` `>` `<` also end it, and in front of it
`<` `;` `/` `|` also start it. A rule that consumes the separator behind its value goes on
searching from the end of the value, gitleaks rules included, and `Redact`
masks both. A match found there with no separator in front of it does not count,
so that one long value is not cut in two. Digits after a colon that go on with a
dot are no port: in `127.0.0.1:` followed by an address, the address is judged.
The vendored curl password rule runs from `curl` to the last `-u` of a line, so
it is read in two halves: the command once, then every `-u` or `--user` behind it
from that flag on, `-u` at the end of short flags that take no value (`-sSu`)
included. Every password of a line is judged, and the work grows with the length
of the line. Besides a space and the end of the line, `;` `|` `&` `)` `<` `>`
`,` `#`, a backslash and a quote (a backtick included) end the password and are
not part of it; inside quotes they are. So a command inside the quotes of
`sh -c`, a JSON string or backticks is read, as is an argument in the escaped
quotes of a JSON string. A password without quotes may hold
`! % ^ * + = ? ~ : / [ ]`. A line that ends with a backslash and holds `curl`
(or goes on such a line) passes the command on to the next line, whose `-u` is
judged; a push sees this up to 32 unchanged lines back.

Without quotes. The rule `password-literal` also refuses a value that has none, in
configuration files only: env files and their templates, `yaml yml ini conf cfg
toml properties`. The key stands at the start of a line (indented, commented
out, behind `-` or `export`) or of an entry of a flow mapping, and `=` or `:`
follows it. What counts is its last part (parts are split at `.`, `_`, `-` and
camelCase):

- `password`, `passwd`, `pwd`, `pass`: a value of 8 characters or more;
- `secret`, `token`, `api_key`, `apikey`: such a value that also has both
  letters and digits.

It passes: variables and references (`$NAME`, `${…}`, `{{…}}`, `<…>`; in YAML a
tag `!…` and an alias `*…`), placeholders (those of the quoted rule, and a value
that holds `changeme`, `example` or `xxxx`, starts with `your-`, or is made of
words such as `test`, `password`, `secret` only), numbers, paths, URLs and text
with spaces, in a flow mapping too.

The unquoted form also lets these pass, each only as the whole value:

- encrypted content: `ENC[…]` and `ENC(…)`, the bracket closing the value;
- references: `os.environ/NAME`, `process.env.NAME`, `secrets.NAME`,
  `ENV[NAME]`, `env(NAME)`, `$__file{path}`, `vault:` with a path that has a
  `/`, and a full resource name starting with `arn:`. A `NAME` holds letters,
  digits and `_` only;
- placeholders: `[[NAME]]`, `((NAME))`, `@NAME@`, `@@NAME@@`, `__NAME__`, and
  upper-case letters in two parts or more joined by `_` (`REPLACE_ME`);
- translations: letters of any script only, in a file under a directory
  `locale`, `locales`, `i18n`, `l10n`, `lang`, `langs` or `translations`;
- names of the interface, in any directory: letters only with `password` as one
  of their words (`PasswordInput`);
- names of resources, for a `secret`, `token`, `api_key` or `apikey` key only:
  lower-case words joined by hyphens, digits only as a part of 1 to 3, with or
  without `v` before them (`my-app-tls-v2`).

A comment behind the value is no part of it. The markers are those
of the quoted form. Every check that knows the name of the file judges it
(`check-push`, `scan`, `Scan`, `PushGate`, `ScanPublication`), and `review`
withholds such a line. `check-text`, `ScanText` and `Redact` know no name and do
not look for it.

Keys and URLs: `private-key` is the first line of a private key in the PEM, PGP
or SSH2 form; public keys pass. A key written in one line, its line breaks as
`\n`, is one too. `url-credentials` is a password in a URL, with a
user name or without one (`://:password@host`). Without a user name, a
placeholder or a reference to a variable passes.

What hides text (`Redact`, `Mask`, `LineRedactor`, `SecretsChecker`) hides a
private key as a whole, from its first line to its last one, and the number of
lines stays. A key without a last line takes only what reads as its body with
it: base64, headers such as `Proc-Type` and empty lines, up to the first other
text. A piece that was cut off, the body and the last line, is hidden too; the
checks report the first line only.

Phone numbers: mainland China mobile numbers (with or without the country code,
written together or in 3-4-4 groups) and E.164 numbers. A number inside a
longer word or dotted number is not one. Exactly one fake number is allowed:
138 0000 0000.

A number with `+` ends in front of an IPv4 address, a mainland mobile number or a
card number that follows it after one space or hyphen, so both are found; the
card rule reads such a hyphen as a space. Ordinary digits behind a number still
belong to it.

Digits in front that read like the start of a number (`150 ` before one) do not
take it along: a candidate that does not stand alone is looked at again from its
second character.

Written codes: a line that holds them is read as it is written and once more
with `\n`, `\r`, `\t`, `%20`, `%09`, `%0A` and `%0D` as white space, `%40` as
`@`, `%3A` as `:` and `%2F` as `/`. Every text rule, words list and vault reads
both, and `review` withholds by both; what either reading finds counts. A finding
and a mask are of the line as written, and a code before a value is no part of
it.

Escapes before a number: logs and JSON texts write a line break, a tab or `=`
as an escape, whose last character is a letter or a digit. What reads as an
escape may also be a `%` sign and the start of a number (`LIKE '%…` in SQL). So
the `phone` and `card-number` rules read a line twice, and a number that either
reading finds is refused:

1. A whole escape (or several in a row) is a separator: no part of a word, and
   its digits no part of the number. Escapes are
   - a backslash and `n`, `r` or `t`; `\xHH`; `\uHHHH` (`H` a hexadecimal digit);
   - `%HH`;
   - a colour code of a terminal, ending in `m`: after the escape byte and `[`,
     or written out as `\x1b[…m`, `\u001b[…m` or `\033[…m`.
2. Nothing is an escape: the line is judged as written.

The fake number and the published test card numbers pass after a `%` or an
escape: where one reading gives such a value, what the other reads with more or
less in front of it, ending at the same place, does not count. An escape in
place of a space between the groups of a number is not recognised.

What this costs: the two digits after a `%` can join the digits behind them to
a number that the second reading refuses, though the writer meant an escape.

One narrow exception, for public financial data: eleven digits that are the
value of a JSON amount field are not a phone number. All of these must hold,
and a line that leaves any of it unclear is refused:

- The number is eleven digits written together, without country code,
  separator or sign.
- The line, on its own, holds only JSON tokens (strings, numbers, `true`,
  `false`, `null`, brackets, commas, colons and white space). It may be a part
  of a document; it need not be balanced.
- The number is the whole value of a quoted key on that line: a number, a
  string holding only the number, or such an element of an array that opens and
  closes on that line and holds only numbers (quoted or not). The key follows
  `{`, `,` or the start of the line.
- Every word of the key is on one of the two lists below, and at least one is
  an amount word. A key with any other word is refused, whatever it means.
  - Amount words: revenue, revenues, equity, plant, amount, amounts, amt,
    asset, assets, liability, liabilities, cash, capex, income, profit, cost,
    costs, debt, debts, balance; 金额, 营收, 收入, 资产, 负债, 利润, 成本, 余额.
  - Qualifying words, which alone are not enough: gross, net, total, analyst,
    operating, current, annual, quarterly, stockholders, shareholders,
    consolidated, estimated, reported, equivalents, ppe; 总, 净, 合计, 总计,
    营业, 年度, 季度, 预计, 元, 万元, 亿元, 百万元.

  The key is split at underscores, hyphens, spaces, round brackets (`()（）`),
  changes of case, and where Chinese characters meet anything else. An English
  word is compared whole, ignoring case. A run of Chinese characters must be
  made of listed words entirely. Everything else (a digit, a point, a backslash
  escape, another script) is part of a word, which then is on no list. Words for
  a person or a way to reach one (user, owner, manager, id, number, 电话, 联系 …)
  are on no list, so such keys are refused. The exceptions are analyst,
  stockholders and shareholders: they are qualifying words, so a key passes with
  them only when it has an amount word too.

The exception is judged for each number: another number on the same line is
still found. The rule sees no file name, so it is the same everywhere. CSV,
code (`x := …`, unquoted keys, a call around the object), prose, XML, escaped
JSON, a key on an earlier line, an array over several lines and a nested object
whose nearest key is no amount are all refused. The `fake` package has its own
recognition and still replaces such numbers.

What this costs: a real mobile number written into an amount field passes, and
`review`, which withholds the lines the rules match, no longer withholds such a
line; `Redact` does not mask a number in an amount field either. A line of a
multi-line code literal that reads as JSON (`"cash": …,`) passes too. Since
only listed words count, a key with an ordinary financial word that is not
listed (`deferred_revenue`, `净利润率`) is refused.

Bank card numbers (`card-number`): the first digits and the length of a card
scheme, and a right Luhn check digit. It is exempted like the other P2 rules.

| Scheme | First digits | Digits | Groups besides written together |
| --- | --- | --- | --- |
| UnionPay | 62 | 16 to 19 | 4-4-4-4; for 17 to 19 also 4-4-4-4 and the other 1 to 3, or 6 and the rest |
| Visa | 4 | 16 | 4-4-4-4 |
| Mastercard | 51-55, 2221-2720 | 16 | 4-4-4-4 |
| American Express | 34, 37 | 15 | 4-6-5 |
| JCB | 3528-3589 | 16 | 4-4-4-4 |
| Diners Club | 300-305, 36, 38, 39 | 14 | 4-6-4 |
| Discover | 6011, 644-649, 65 | 16 | 4-4-4-4 |

The groups of a number are joined by single spaces or single hyphens, the same
throughout, on one line. Not recognised: any other grouping or separator, a
number over two lines, Visa numbers of 13 or 19 digits (rare, and long IDs would
often be taken for them), domestic numbers that do not start with 62 and ranges
the schemes add later. Nor is a number next to an ASCII letter, digit or `_`,
one that is part of a decimal (a digit on the other side of the point), or one
that a hyphen joins to further letters or digits (a UUID, a serial number).
Chinese text and punctuation around it, other numbers after a space and an
escape or a `%` before it (see above) do not hide it. About one in ten other numbers of such a shape has a right check digit.

These published test numbers of payment providers pass, written together or
grouped. Only the whole number counts, and no configuration changes the list:

    4111111111111111 4012888888881881 4242424242424242 4000056655665556
    5555555555554444 2223003122003222 5200828282828210 5105105105105100
    378282246310005 371449635398431
    6011111111111117 6011000990139424 6011981111111113
    36227206271667 3566002020360505 3530111333300000
    6200000000000005 6200000000000047 6205500000000000004

Words lists: a word matches ignoring case, wherever it stands by itself. A
numeric word (at least four digits) also matches however it is written:
thousands separators, spaces, dashes and a `+86` prefix are ignored. The same
rule holds everywhere a list is used: `check-text`, `check-push`, `scan`, the
library, `Redact`, `fake`, commits, tags and binary assets. What a word may
stand beside depends on what it is written with. A letter and a digit here are
ASCII ones; any other character beside a word always ends it.

| Word | Ends it | Does not |
| --- | --- | --- |
| Latin letters, 4 or more letters and digits | what is no letter and no digit, `_` among them; a digit, unless the word's own side is one; a hump of camelCase (a lower-case letter, then a capital); the end of an acronym before a word (of two capitals the second starts it when a lower-case letter follows, as in `HTTPServer`) | other letters |
| with Chinese, Japanese or Korean characters | what is no letter, `_` and digits among them | ASCII letters |
| digits without letters | what is no letter and no digit, `_` among them | letters and digits |
| any other, 2 or 3 letters and digits among them | what is no letter, no digit and not `_` | letters, digits, `_`; the Kelvin sign behind the word |

One exception: a word that lies within a whole time zone name, and is only a
part of it, is no hit, since code writes such names everywhere and both halves
may well be words of a list.

- A name is two or three parts joined by slashes, each starting with a capital
  letter and made of ASCII letters, digits, `_`, `-` and `+`, and it is a name
  of the IANA time zone database, in the case it is written in. The program asks
  the data of the system and the copy built into it, so a machine without time
  zone data judges the same; a system may know a few old names more.
- The name must stand by itself. No letter, digit, `_`, `-` or slash may touch
  it, nor a dot with a letter beyond it (Chinese, Japanese and Korean characters
  may). A directory `zoneinfo` in front is the one path that may.
- Only the word inside the name passes: the same word elsewhere on the line is
  reported, as is a name with its slash percent-encoded, and a word of a list
  that is the whole name or more than it.
- It is an exception of the words lists alone: values of the vault and every
  other rule judge the name as any text. Names are looked up only when a word
  is hit, each once in a check.

For speed, the expression of a word runs only on a content that holds the word,
case folded as the expression folds it, and for a numeric word with the ignored
spaces, commas and dashes taken out. This only rules words out: it changes no
finding and no mask.

A words list is UTF-8 text, one word or phrase per line; blank lines and lines
starting with `#` are ignored. So is a comment behind a word: white space (a
space, a tab, the full-width space) followed by `#`, and everything after it. A
`#` with no white space in front is part of the word, as in `C#`. `Config.Literals`
of the library is taken as it is. Lines end with LF, CRLF or CR. Before a line is
read, these characters of zero width are removed from it: U+200B, U+200C,
U+200D, U+2060 and U+FEFF, the byte order mark of the start of a file among
them. A list of only such characters, comments and blank lines holds no word.

A list that is not UTF-8 (UTF-16, GBK, Latin-1, ...), or that holds a NUL byte
as UTF-16 without a byte order mark does, cannot be read: the commands that
check end with 2, `compare` too, the library returns an error
(`ErrTermsNotUTF8`), and `doctor` reports a problem. The message names the file
and says that it is not UTF-8; it quotes nothing of it.

Still not handled in a list: quotes and commas as separators (both are part of
the word). Nor are these differences
between a word and the checked text: full-width and half-width forms, the NFC
and NFD forms of Unicode, and, in the checked text, characters of zero width and
the other kinds of space.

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
  数量, 成本 or 余额. An ID field (see Fake data) is none, whatever other words
  its name has.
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
flags may stand before or after it. It reads no config directory, except for a plain text. The result,
indented by two spaces, is written only with exit code 0: to standard output,
where nothing else is written, or with `--out` to a file (see Manifest).

`null`, `true`, `false`, the empty string and a zero outside an ID field stay (a
zero written as a string in a field named like a password is replaced). A zero keeps its type and its writing
without the sign when that is `0` or `0.` with up to eight zeros; another writing
(an exponent, separators, more zeros) becomes `0` or `0.0`. Every other value is
replaced. A field is an ID field when its name ends in the word id, account,
acct, order, no, number or ref. A fake is made from the seed, the kind of the value and the order in
which the values of that kind first appear, never from the value: the sign, the
size and the order of dates are lost on purpose. Within a document equal values
of one kind have equal fakes, and different values have different ones, except
for dates and phone numbers and when the fake numbers run out (3600 integers,
2430 decimals). So a fake number may by chance be equal to a short real one.
The same number in an ID field and in another field is faked once as each kind.

| Value | Fake |
| --- | --- |
| Number in an ID field | An integer of 9 digits, counted up from 990000001 in the order of first appearance, whatever the length of the real one. The range is our own; nobody reserves it. |
| Other integer, decimal; also written as a string outside an ID field | An integer or a decimal of at most 3 significant digits, in the same type. |
| Date, time | 2000-01-01, 00:00:00, in the same writing; a zone offset becomes +00:00. |
| Email address | `user<n>@example.com` |
| IP address | An address of a documentation range (an IPv6 one when the IPv4 ones run out). |
| URL | `https://example.com/<n>` |
| Phone number | The fake number above, without spaces. |
| String in an ID field | `FAKE-<n>` |
| String in a field named like a password | `FAKE-TEXT-<n> placeholder`; the password rule refuses a value without a space. |
| Other text, a date in an unknown writing included | `FAKE-TEXT-<n>` |

The kind is decided in this order: a field named like a password comes
first, then dates, addresses and phone numbers by their shape, then the field
name, then digits only (a date such as 20310719, a number), then text. The
elements of an array belong to the field that holds the array. A numeric ID
stays a number.

`--keep` names a field, exactly and at any depth; its whole subtree, keys
included, stays as it is. It may be repeated. A name the document does not have
is a usage error. The caller answers for what is kept: it is not scanned.

With `--jsonl`, or a file name ending in `.jsonl`, the input is JSONL: one
JSON value on each line, at most 16 MiB together. Standard input needs the
flag. The lines are one document: equal values on different lines have equal
fakes, `--keep` and the self-check span all lines, and a problem on any line
means no output at all. The output has the same lines in the same order, each
value written compactly with the line ending it had (LF or CRLF); a blank line
stays as it is. A line that is not one valid JSON value is exit 2, named by its
number. In messages a path follows its line: `line 3: $.note`. CSV is not
supported.

A key that is not kept is refused (exit 1) when it holds four digits in a row or
matches a rule of this document, because keys are written as they are.

Before anything is written, `fake` checks its result (exit 1): each replaced
value must have the form of a fake, and no kept value may hold a value that was
replaced. Strings of 6 or more characters are searched inside the kept texts.
Numbers of 4 or more significant digits are compared without separators and
trailing zeros, also inside texts. Shorter values are not searched, and a value
that is equal to a whole kept value was released with it.

Each form is matched exactly as it is written (`FAKE-<n>` only in an ID field,
`FAKE-TEXT-<n> placeholder` only in a field named like a password, `<n>` of six
or seven digits, an address as the documentation ranges are used, an integer of
three digits and up to three zeros, and so on).

Messages name fields by path (`$.rows[0].note`), or a byte offset, never a
value. A key that looks like data or holds a replaced value is named by its
position: `$.rows[0].<key 2>`. Here a shorter value, a string of less than 4
characters or a number of less than 4 significant digits, does not hide a key:
the message is for the person who has the input. `Check` has no such limit.

### Check

`fake.Check(data, opt)` judges data without the input it was made from, for a
program that gates samples: a manifest only tells that the data did not change,
and anyone can write one. It returns nil when all of this holds:

- every string and number outside the fields of `opt.Keep` has a form `fake`
  writes, as the self-check matches it, or is the empty string or a zero; `null`
  and booleans pass;
- every kept value is `null`, a boolean or a string that matches
  `^[A-Za-z_]{1,24}$`; a kept object or array is judged leaf by leaf;
- no key, in a kept subtree too, looks like data;
- the rules of `opt.Scanner` (a `*privguard.Scanner` with the words and
  fingerprints of the caller; without one the built-in rules) match neither the
  whole data nor a kept value nor a key. No allow marker counts.

`Keep` and `JSONL` mean what they mean to `JSON`; `Seed` is not used. A
`*Refusal` lists at most 20 paths, with the line for JSONL, or a line of the
data when only the data as a whole matches a rule. Every other error, such as
of syntax, is a plain one. No error holds a value: a key that looks like data,
is a refused value or holds one is named by its position, however short the value
is, and a number however it is written. So a refused value of one letter hides
every key with that letter. Each key is compared on its own: a value that is
several nested keys joined by the dots of the path is not looked for.

The command and `JSON` keep what `--keep` names without a look: a person chooses
it. `Check` may be all that stands between a sample and the public, so its rule
for kept values is stricter, and data made with `--keep` can be refused.

Every result of `JSON`, for any seed, and every result of faking it again passes
`Check` with the same `Keep`, when the kept values meet the rule above and the
rules of the caller match nothing. Faking a fake again may give other values.

`Check` proves how values are written, not where they are from: a real amount
of at most three significant digits written like a fake one, or a one-word name
in a kept field or a key, passes. Samples are still to be made by `fake`.

### Plain text

`fake --text --seed N <file|->` replaces in a log or another plain text the
values it recognises by their shape, each in its place. Every other byte stays:
words, white space, line endings, the number of lines. The input is UTF-8 (else
exit 2), at most 16 MiB; its name does not matter. `--jsonl`, `--keep`, `--out`
and `--check` do not go with `--text` (exit 2). `fake.Text` is the same for a
program.

It does not recognise names of persons, companies or projects, nor any other
word, and says so on standard error. That a text went through it does not make it
fit to be published: put such words in a words list, or read the result.

| Value | Fake |
| --- | --- |
| Date, time | 2000-01-01, 00:00:00 in the same writing, as in JSON; also the writings of web servers, syslog, glog and `Jan 2 15:04:05 2006`. A date without a year, or with one of two digits, only before a time. |
| IPv4, IPv6 address | An address of a documentation range. The 762 IPv4 ones are used again when they run out. |
| Email address, URL | `user<n>@example.com`, `https://example.com/<n>`; a URL goes whole. |
| Domain | `host<n>.example.com`. A dotted name is one when it ends in a common top-level domain or has a port behind it, and is no place in a source file (`main.go:12`). |
| Phone number | The fake number above. |
| Bank card number, as the `card-number` rule reads it (same code) | `4111111111111111`, written together, whatever the scheme, length and grouping. A published test number of the rule's list stays as written. |
| UUID | `00000000-0000-0000-0000-` and a serial of 12 digits. |
| Hexadecimal string of 8 or more characters with both digits and letters, or after `0x` | Zeros and a serial, as long as the real one; from the thousandth on the serial has an `a` before it (`000a1000`). After 99999 they are used again. |
| Integer of more than 3 significant digits | Counted up from 990000001. A `+` before it goes too: with it the fake would read as a phone number. |
| Decimal of more than 3 significant digits | One of 3. |

A card number is looked for before the dates and numbers, so its groups are not
read one by one. The published test numbers of the `card-number` rule stay as
written; all other card numbers become the same one: that two places held the
same card, or two different ones, is not kept.

Escapes before a value are read by the code the rules use (see Escapes before a
number), with three differences: `fake --text` passes over every code of a
terminal, not only colours; of the percent escapes it takes only `%2H`, `%3A`
to `%3F`, `%40`, `%5B` and `%5D`; and it reads a line once, with those as
separators. So where a card number stands right after a `%` and its first two
digits are one of these escapes (it starts with 22 to 27 or with 40), only the
rest of it is replaced, as a number of its own, and the two digits stay. The two
characters of another percent escape (`%0A` or `%09`, say) are read as part of
the word behind them, so a phone or card number right after one is not always
replaced as such:

- Written together, it is replaced with these two characters as one hexadecimal
  string or integer: `%0A` and a mobile number become `%0000000000001`.
- In groups, each group may be replaced as a number of its own, and others may
  stay as written, the first above all: `%0A139 990000001 990000002`.
- With `+86` it is replaced by the fake phone number all the same.
- When the result still matches a rule, the text is refused: so it is with
  another international number that starts with `+`, and with a mobile number
  whose groups all stay because they have few significant digits.

Equal values have equal fakes (card numbers aside, see above), however a number is written or a host name is
capitalised; the seed, the kind and the order of appearance decide. A number may
have thousands separators, a currency, a sign or a unit (`81234.5USD`, `4096B`).

These stay, because a text does not tell whether they are data: numbers of at
most 3 significant digits; versions of three or more parts (one of two parts
reads as a decimal) and those in the User-Agent of a browser; digits inside a
word (`ISO8601`, `err4821`) unless there are six or more in a row; file names,
except for the dates and long numbers in them. MAC addresses, full-width digits
and amounts such as `1.234.567` without a fraction are not recognised either.
`12,345` is read as one number, `12,345,6` as three.

The result is written only after these checks; otherwise there is no output, and
exit 1 names each line and kind (`line 3: ipv4`), never a value:

- no replaced value is still in what stayed, strings of 6 or more characters and
  numbers (`err48213` beside the number 48213);
- the result passes `CheckText`: the built-in rules match nothing and, with
  `--home` or `PRIVGUARD_HOME`, neither do the words lists and vaults there. No
  allow marker counts;
- the input holds no credential outside its URLs: replacing a part of one would
  hide the rest from the rules.

`fake.CheckText(data, opt)` judges a text without its input. It returns nil when
every value `Text` would recognise is written exactly as `Text` writes a fake one
and the rules of `opt.Scanner` (without one the built-in rules) match nothing.
Otherwise it is a `*Refusal` with at most 20 lines as above. Every result of
`Text`, for any seed, passes with the same `opt.Scanner`, and so does the result
of faking it again. What `Text` does not recognise, `CheckText` does not see.

### Manifest

`--out <name>.fake.json` writes the result to that file and a manifest beside it,
`<name>.fake.meta.json`; standard output stays empty. For JSONL the name is
`<name>.fake.jsonl`, with the same manifest name. Another file name, or one
that does not fit the input, is exit 2. A `.fake.json` and a `.fake.jsonl` of
one name cannot share the manifest: `--out` writes neither beside the other
(exit 2), and `--check` and the reminders report such files. The manifest is
JSON:

    {
      "version": 1,
      "generator": "privguard fake",
      "keep": ["status"],
      "keep_hidden": 1,
      "sha256": "<hex digest of the bytes of the data file>"
    }

`keep` holds the names given to `--keep`, each once. A name that looks like data
or holds a replaced value is not written, only counted in `keep_hidden` (left
out when zero). The manifest holds no seed, no input path and no value.
`keep_hidden` is 0 to 999. A manifest with another number cannot be read, and
`--out` refuses (exit 2, nothing written) when more than 999 names would be
counted.

Nothing is written when the self-check fails. Existing files are overwritten
only when both are there, as regular files, and match each other; otherwise it
is exit 2 and they stay as they are. Each file is written to a temporary file
that is then renamed (mode 0644). The two are not replaced in one step: a run
that is interrupted between them leaves a pair that does not match.

`fake --check <file>...` takes data files and compares each with its manifest:
exit 0 when all match; exit 1, naming the file on standard error, when one does
not match, the data file or the manifest is missing, the manifest cannot be
read or is of a later version, or the other data file of the same name is
there; exit 2 for a usage error or a file that cannot be read. A manifest with a
member name in another case or there twice cannot be read.

`check-push` (for the data files whose data or manifest the pushed commits
touch, as they are at the pushed tip; a tip without a fake data file is not
walked) and `scan` (for all at HEAD) say on
standard error which `*.fake.json` and `*.fake.jsonl` do not match, have no
manifest or share one. This is a
reminder like that of precise amounts: standard output and the exit code are the
same with and without it, and it is no finding.

The manifest allows nothing: no rule reads it, and a fake data file is checked
like any other. The comparison only finds changes made by accident, not someone
who changes both files. A formatter that changes bytes is reported too.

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
names of authors and tags, ref names, standard input, and the raw bytes of
binary assets (see Binary assets). Other files that the text rules do not read
(binary, over 1 MiB) are not read for this either. A hit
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

## Review

`review` lets a language model look for what fixed rules cannot know, such as
names of people. It adds to the rules and replaces none: the model may be wrong,
and the text it reads may try to mislead it. `check-push` never calls it, and its
result stops no push.

It runs only for a repository that a `[[repo]]` names, and never for one with
`review = false`; a private one needs `review = true`. Two `[[repo]]` with the
same name (case ignored) are refused, since they would share one state. Only the
config directory is read for this, never the repository. Every `[[vault]]` must
have been refreshed, also for a private repository: its values would be sent
otherwise. An empty words list of a private repository is a warning, as in the
checks. Anything else is exit 2, and the command is not started.

### Command

The command of `[review]` is started once for each batch, without a shell, in an
empty temporary directory (so its program is an absolute path or found in
`PATH`), with the environment of privguard except `PRIVGUARD_HOME`. The prompt is
its standard input: fixed instructions, then the material. The instructions say
that the material is data and not instructions, give the form of the answer and
the codes, and describe the fake values of `fake` (see [test-data.md](test-data.md)),
which are not to be reported; a fake value does not make its neighbours fake.
The prompt never holds the words lists, fingerprints or keys. privguard adds to it
neither the name a repository is registered under nor anything else of the config
directory; the committed text itself may hold that name.

The model is asked to report a line that seems to hold data of a real person or
organisation that should not become public, and no invented example, placeholder
or ordinary code. These are listed as no finding by themselves:

- the number of a requirement, decision, constraint, task, question, pull request
  or issue;
- the name of the repository the material comes from, and of its own programs,
  commands, packages, files and bots (privguard does not add the name: the model
  has to tell from the material);
- a noreply address, and the `Co-authored-by` or `Signed-off-by` line of a bot or
  an AI model;
- a well-known stand-in, such as John Doe, Alice and Bob, 张三 and 李四, acme,
  foo and bar, a name at `example.com` or `localhost`, a 555-01xx phone number,
  counting or repeated digits, the test card `4111 1111 1111 1111` or a text such
  as `test-token`.

Each of these excuses only itself: everything else on the same line is judged. A
test file, or a comment that calls a value invented, excuses nothing: a name or a
value that could belong to somebody is reported wherever it stands, also when the
model is in doubt. A changed text of the instructions leaves a stored state as it
is: lines that were read are not read again (`--full` does that).
Before it is sent the rules run once more over what comes from the repository, as
it stands in the prompt (each line after its number, the name, commit and named
kept fields of each heading); a hit is exit 2 and nothing is sent. The fixed text
of privguard, `[withheld]` and `[withheld name]` included, is left out, so an
entry of the words lists that is one of its words stops nothing.

Its standard output has to be one JSON object and nothing else:

    {"findings":[{"block":1,"line":12,"code":"account"}]}

The list is empty when nothing is suspicious. The codes are `person`, `account`,
`amount`, `contact`, `address`, `internal`, `credential` and `other`. `internal`
means a name that reveals something private, for example a customer, an employer,
an unannounced deal or a non-public system, not every internal name. `other`
includes data about health, family or home life. Turning the output of a model
into this form is the task of the command. Other members are ignored.

An answer is bad when the command ends with another status than 0, runs longer
than `timeout_seconds` or prints over 64 MiB, and when its output is no such
object, has no list, or has a finding with an unknown code or a block or line that
is not in this batch. In the last case the other findings are valid and are kept,
but the batch still counts as not read: the model may mean a place that privguard
cannot find. See Bad answers.

A finding on a line of context (see Material) is dropped: it is not stored, and
it does not make the answer unusable.

A run makes at most `max_calls` calls of at most `max_prompt_bytes` each, and one
more for the built-in material below; that is the only limit on cost, because
privguard knows no prices.

### The repository's own address

The account in the repository's own address, as in the path of a Go module of
it, is not left to the model to judge: it reported it on some runs and not on
others. Where a line or a commit message holds `host/account/name` or
`host:account/name` of the repository, the account is sent as `owner`; the rest of
the line is sent as it is. Host, account and name match in any case. Nothing of a
name of a host (ASCII letter, digit, `-`, `_`, `.`) stands before the host, and
the name ends after the repository: no letter, digit, `-` or `_` of ASCII follows,
nor a `.` with one of these after it (`.git` excepted). Other repositories of the
same account, the account on its own, the identity of a commit and file names are
sent as before.

The address is `remote.origin.url` of the local git config of the repository, as
written there (no `insteadOf` applies): `https://`, `ssh://` or
`git@host:account/name`, without a closing `.git` and slashes. Without origin, with
a local path, with anything but a host, an account and a name, or with one of the
three not valid UTF-8 or holding a control character, nothing is replaced. `go.mod` and all other content are never the source: whoever writes into
a repository could otherwise name an address there and hide a name from the review.

The rules that withhold a line judge it as it is, before the account is replaced,
so a line they match stays withheld; finding IDs and dismissals are made of the
line as it is too. Should the words lists match `owner` itself, nothing is
replaced. The cost: the review never reports the account where it stands in the
repository's own address.

### Bad answers

A command that cannot be started ends the run at once (exit 3): the position
stays and nothing is tried again.

After any other bad answer privguard first checks that the model works at all, at
most once in a run: it sends a small invented material that is built in and always
the same. This call does not count against `max_calls`. When that answer is bad
too, the model or its configuration is at fault: exit 3, the position stays and
nothing is left out. Otherwise the batch is asked about again in two halves (by
new lines), and so are they, at most three times, to an eighth of the batch.
These calls count against `max_calls`. A part sends no lines of context, so that
a line the model chokes on cannot spoil its neighbours. The pieces still to be
asked about are stored with the position, so a run that reaches the limit is
continued at the same size; `max_calls = 1` gets past a failing part too.

A piece that is still answered badly at an eighth, or that is one line, is left
out: it is stored as not reviewed (ID, file, first and last line, commit and the
kind of reason: command failed, answer unusable, or a finding that does not
exist; never its text or a word of the model; a file name a rule matches is
`[withheld name]`), one entry for each file or commit message in it, and the
reading goes on after it. Its ID is made of the path and its lines, so equal
parts of one file have one entry.

Since the model is checked only once in a run, a model that stops working later
in that run has parts left out that it could have read. They are reported like
the others until they are dismissed.

### Result

Each finding is a line with the place, the code, privguard's own words for the
code and an ID. Nothing the model writes is repeated, on standard error neither,
so a result cannot quote the repository. What was not read is named: the blocks
left at the limit or after a failure (run it again to go on), the parts that are
not reviewed (every run names them and ends with 4, or 1 with open findings,
until they are dismissed; running again changes nothing, a person has to look),
files and lines that are too large (each is exit 4 in the run that passes it
over, later runs do not come back to it) and the number of binary files (no
reason for exit 4).

A finding is reported again by every run until its line is no longer in that file
at HEAD. It is then removed, with one notice that the history still holds it. One
in a commit message stays, and so does one in a file that has become binary or
too large. Without new content the command is not started.

`review dismiss` moves findings and parts that are not reviewed, named by their
ID, from the open ones to the dismissed ones. From then on the model may name such a line again, with `--full`
too: it is not stored, not printed and does not change the exit code. Since the
ID is made of the path and the line, this holds after the line moved, and a line
with other content is a new finding. So is the same line in another file. A
dismissal is not undone by the line leaving HEAD. An ID that is dismissed already
may be given again. With an ID that is neither open nor dismissed the exit code
is 2 and nothing is changed. It starts no command and needs no `[review]`; the
repository has to be named by one `[[repo]]`.

### State

    review/key           # 32 random bytes, made at the first review
    review/<name>.json   # the position, findings, parts left out and dismissed IDs
    review/<name>.lock   # held while a review of it runs; a second one is exit 2

The directory has mode 0700, the files 0600; the state is written to a temporary
file that is then renamed, after each batch or piece that was dealt with. So what
was not read is given again by the next run, and a run that reached the limit is
continued.
`--full` starts over with the whole tree at HEAD and keeps the findings.

A finding is stored as its ID, file, line, commit and code, never with the text;
a dismissed one as its ID only.
A file name that is not UTF-8 or starts with a quote is stored quoted, with
escapes for the other bytes, so that JSON can hold every name git allows.
The ID is the first 8 hexadecimal digits of the HMAC-SHA256 of the path and the
line. It does not depend on the line number or the code, so a line that moves or
is given another reason stays the same finding; equal lines of one file, and equal
lines of commit messages, are one. A state with open or dismissed findings and
no key, a damaged state and one of an unknown version are
exit 2; no new key is made then (for a later version see Files of a later
version). Parts that are not reviewed count like findings
here. The members for them and for the pieces (`unreviewed`, `split`) are left
out while there are none, and the version stays 1. A privguard that does not know
a member of version 1 (dismissed IDs, parts left out, pieces) calls the state
damaged: upgrade first.

### Material

It is the committed text that was not read yet, without what the rules match, cut
into batches.

A new line alone, a bare number for one, often does not show whether it is real
data. So each line a commit adds goes with up to `context_lines` lines before and
after it, taken from the version of the file in that commit. **Context sends old
content to the model too**: lines that were never read by it, or were committed
long before, leave the machine although no rule matches them. `context_lines = 0`
sends none.

A line of context is written `<line>| <text>`, a line to judge `<line>: <text>`,
and the instructions say which is which; a prompt without context says nothing of
it and is as with `context_lines = 0`. Context is withheld like new lines: rules,
words lists, fingerprints, precise amounts in test data, and private keys found in
the whole file, also when the first line of the key is far above. The ranges of
lines near each other are merged, so no line is in a batch twice. Commit messages
and whole trees get none: every line of them is judged.

Context counts for `max_prompt_bytes` but only fills the room the lines to judge
leave, the nearest lines first. So the batches, the number of calls and the
stored position are the same as without context, and a full batch has little or
none. When the lines of one change are split over batches, a later batch may have
the end of the earlier one as context. The position counts new lines only.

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

A line of the file or message stays one line of the prompt. The carriage return
at its end (a CRLF ending) is not sent. Every other control character but the
tab, and the separators U+2028 and U+2029, is sent as an escape (`\r`, `\v`,
`\f`, `\x1b`, `\u0085`, `\u2028`); a file name that holds one is quoted the same
way. Line numbers, IDs and what is withheld are decided by the line as it is.

### Fake data files

A file named `<name>.fake.json` or `<name>.fake.jsonl` is checked by privguard
itself, with the data and the manifest of the commit it is read from (HEAD for a
whole tree). It is verified when both hold:

- the manifest beside it is its own: the checksum matches, and no file of the
  other ending shares the manifest;
- `fake.Check` accepts the data with the kept fields of the manifest and the
  built-in rules (see Check). This condition is there because anyone can write
  a manifest that matches.

The heading of its blocks then says so, before the word `file`, which no name of
a file can reach:

    #3 [privguard verified: fake data; kept fields: "status"; not named: 1] file a.fake.json (commit 01234567)

The model is asked to look mainly at the kept fields. The whole file is still
sent, lines are withheld as in any file and findings are accepted. A kept name a
rule matches, alone or beside the others in the heading, or one past 300 bytes of
names, is only counted. Every other file, whatever it says of itself, is read
like any file, without a word about it.

A position is the last commit read completely, the commit being read, and the
block and line to go on from. Until that commit is read completely, later
commits wait, so the blocks keep their order. When a commit of the position is
gone, the reading starts over; a block or line that does not exist is an error.
The words lists and the vault are applied anew each time and move no line.

## Installed hooks

`install --dir <hooks> --home <d>` writes a directory that the global git setting
`core.hooksPath` can name. Every `git push` of the user then runs `check-push`,
whatever the repository. Both paths are made absolute and written into the
scripts, with the path of the running privguard: after moving one of them, run
`install` again. The scripts are POSIX sh (with `test -ef`) and need `mktemp`.

`install` changes no git configuration. It reads the global `core.hooksPath` and
prints the command that enables the hooks and the one that undoes it: `--unset`
when nothing was set, otherwise the command that sets the old value again. Keep
that output: once the hooks are enabled the old value is not known any more.
Hooks in the directory that was set before do not run while these are enabled.

Repeating it changes no byte; scripts of an older privguard are brought up to
date. When the directory holds a file with the name of one of the hooks that
`install` did not write (a symbolic link included), it is exit 2 and nothing is
written. So is a global git configuration that cannot be read.

`install` also prints what to do with the pre-commit tool. Hooks it installed
before keep running. `pre-commit install` refuses while `core.hooksPath` is set;
the output gives the command with `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_0` and an
empty `GIT_CONFIG_VALUE_0`, which unsets it for that command only, so the hook
goes into `.git/hooks` of the repository. `pre-commit uninstall` undoes it.
(Tried with pre-commit 4.7.0.)

### What the hooks do

With `core.hooksPath` set, git ignores the `hooks` directory of a repository. So
each script runs the hook of its name there, with the same arguments, standard
input, output and exit code. It looks in the directory `git rev-parse
--git-common-dir` names, the same for all linked worktrees. A hook that is
missing or not executable is passed over, as git does. A hook that is the
running script itself, directly or by a symbolic link, is passed over too. No
variable marks a running hook, since a push made by a hook would inherit it and
go unchecked.

- `pre-push` stores its input in a temporary file, runs `check-push` with it and
  then the `pre-push` of the repository with the same input. Both have to agree.
  When privguard is missing, not executable or ends unexpectedly, when the
  config cannot be read, or when there is no temporary file, the push is refused
  with the reason and what to do.
- These only run the hook of the repository and do not need privguard, so
  committing goes on without it: `applypatch-msg`, `pre-applypatch`,
  `post-applypatch`, `pre-commit`, `pre-merge-commit`, `prepare-commit-msg`,
  `commit-msg`, `post-commit`, `pre-rebase`, `post-checkout`, `post-merge`,
  `pre-receive`, `update`, `post-receive`, `post-update`, `pre-auto-gc`,
  `post-rewrite`, `sendemail-validate`, `p4-changelist`, `p4-prepare-changelist`,
  `p4-post-changelist`, `p4-pre-submit`. Outside a repository they end with 0.

`pre-commit` and `post-commit` first look for the `pre-push` beside them. When
it is missing or not executable, git pushes unchecked without a word, so each
writes one warning line to standard error: pushes are not checked, run
`privguard doctor`. The commit and the exit code are not affected. Both have the
warning because a refusing `pre-commit` leaves `post-commit` out, and
`--no-verify` leaves `pre-commit` out; an ordinary commit shows two lines. The
test uses only shell builtins. Scripts of an older version do not warn until
`install` is run again.

These are not written, so a repository's own one **does not run** while the
installed hooks are enabled:

| Hook | Why |
| --- | --- |
| `push-to-checkout` | It replaces the way git updates the work tree. An empty one moves the branch and leaves the old files. |
| `proc-receive` | It takes over ref updates from git and has to answer in a protocol; a script that only ends with 0 makes them fail. |
| `receive-report` | It takes part in the report of the receiving side to the pusher, so its presence alone could change it. Not measured: git 2.50.1 does not have this hook. |
| `reference-transaction` | Seven runs for one commit; `git init` runs it before there is a repository (git 2.55.0). |
| `post-index-change` | Even `git status` runs it. |

`fsmonitor-watchman` is not written either: `core.fsmonitor` names its path, so
`core.hooksPath` does not affect it.

### Cost

An ordinary commit runs four of the scripts (`pre-commit`, `prepare-commit-msg`,
`commit-msg`, `post-commit`), each a shell and one `git rev-parse`.

| `git commit`, the repository has no hooks of its own | Mean |
| --- | --- |
| before (no `core.hooksPath`) | 8 ms (7.7, 8.3, 7.8) |
| after (installed hooks enabled) | 33 ms (36.2, 31.2, 32.9) |

Measured with git 2.50.1 on macOS 15 (arm64): in a new repository, after 40
commits to warm up, three rounds of 40 times `git commit -q --allow-empty -m work`
without and 40 times with the setting, one after the other; the time of each 40
divided by 40.

A push starts git a number of times that grows with its commits and files:

| Starts of git by one `check-push` | How often |
| --- | --- |
| where the repository is (`rev-parse --git-common-dir`) | once for each directory and `GIT_DIR` asked about: the pushed repository and the path of each `[[repo]]` |
| what a pushed ref names | once per ref, and twice more per annotated tag it passes |
| what the remotes have | twice; then once for each commit the new ones build on, twice in a private repository (the file types and the allow reasons there). Without a remote-tracking ref, the types are read once per pushed tip instead |
| the list of the new commits and their objects | twice (one `cat-file --batch` for all objects); once more for each new commit without a parent |
| each new commit | two per parent (names and lines that differ) and one per changed file (its content); for a merge the files that differ from every parent |
| reminder of fake data | once per pushed tip to list its files. Only for a tip that holds a `*.fake.json` or `*.fake.jsonl`: once to list its new commits, once per parent of each, and twice per fake data file compared with its manifest |

So a push of one commit of one file to a public repository with one `[[repo]]`,
as the installed hook runs it, starts git 12 times, and each further commit of
one file adds 3. An answer about where a repository is lasts for one run only,
and a failed query is asked again. `scan` and `doctor` ask once in the same way;
`scan` also lists the files of a commit once when it needs the same listing
again. So the starts of git by `doctor` grow in step with the repositories, not
with their number times that of the `[[repo]]`s, unless a path fails: that one
is asked again for each repository that is tried.

### What they do not cover

- `git push --no-verify` skips the check.
- A tool that does not run git's hooks is not checked, for example one with its
  own implementation of the git protocol, or an upload through a web API.
- A `core.hooksPath` in the configuration of a repository, as some hook managers
  set it, goes before the global one: nothing of this runs there. `doctor` finds
  such repositories.
- When the whole hooks directory is deleted, git runs no hook and says nothing.
  The tool cannot stop that push; only `doctor` finds it, so run it regularly.
- The foreman pipeline sets `core.hooksPath` to `/dev/null`; it has a gate of its
  own before it pushes.
- A repository of another owner that git accepts by `safe.directory` is checked,
  but its `[[repo]]` is not recognised: it is judged as an unregistered one.

## Doctor

`doctor` looks for the git repositories below the `roots` of `[doctor]` and says
which pushes are checked, which are not, and which would be refused. It only
reads: it runs git commands that only read, takes no lock, refreshes no index,
fetches nothing, writes no file and runs no command of a `[[vault]]`. It uses
the network only to ask GitHub about visibility.

### What it finds

Ordinary repositories, linked work trees, submodules and bare repositories, also
those inside another repository. The directories of one repository are one entry.
A directory of `exclude` is not entered, whatever the way its path is written,
and neither is a root below it. `.git` and `node_modules` are not entered either;
the last line has the numbers of both kinds. Symbolic links are not followed,
except a root that is one. The own directories of a bare repository (`objects`,
`worktrees` and so on) are passed over and not counted.

A repository is called by its root and the path below it: `root 1: work/notes`
is in the first entry of `roots`. An absolute path is not printed, since the
rules would mask all of it. What a rule, any words list or a vault matches in
the rest is masked, and a name with control characters is quoted.

### What it says

| Level | Meaning |
| --- | --- |
| `problem` | A push goes unchecked or is refused, or an installed hook does not run. |
| `unknown` | It could not be found out. The other repositories are still judged. |
| `hint` | Worth knowing; a push is not refused for it, or the repository is not registered. |
| `ok` | How the repository is judged, and that its pushes are checked. |

- **Hooks.** git is asked for the hooks directory it uses in the repository, with
  the configuration of the user, so a setting of the repository or of one work
  tree counts. The `pre-push` there must be exactly what `install` writes and be
  executable, and the program and the config directory it names must exist; the
  directory must be the one of this run. Anything else is a problem, also a
  `pre-push` written by hand that runs `check-push`. A work tree with another
  result than the first is told apart.
- **Not protected.** When a push does not pass through `check-push` at all, the
  line starts with `NOT PROTECTED: `, gives the cause and then, after `fix: `,
  what to do: the hooks directory has no `pre-push` (also when it does not exist
  or is `/dev/null`), or the `pre-push` is not executable or was not written by
  `install`. When `core.hooksPath` of the repository or of a work tree names that
  directory, the line says which of the two goes before the global setting and
  how to see it (`git config --show-origin core.hooksPath`); the directory is not
  printed. A missing program or config directory is not of this kind: every push
  is refused. A generated `pre-push` that was changed, or is of another version,
  is not judged for harm: the repository may not be protected, and `install`
  repairs it.
- **Other installed hooks.** Where the `pre-push` is one of `install`, a script
  beside it that is missing or not executable is a problem that names it: git
  does not run the repository's own hook of that name.
- **No repository.** When the roots hold none, the directory of the global (or
  system) `core.hooksPath` is judged the same way, under `global hooks`; an unset
  one is not protected, a relative one is unknown.
- **Own hooks** that do not run while the installed ones are enabled (see the
  table above): a hint with their names.
- **Registration.** A repository no `[[repo]]` names is a hint; one that two of
  them name is a problem. A `[[repo]]` whose `path` leads to no git repository
  that can be read is a hint too, with its name and not its path; with
  `require_terms` it is a problem, and so is one that lies inside a repository
  instead of being it.
- **Own words list of each `[[repo]]`**, under `config directory`: with
  `require_terms`, one that is missing, cannot be read or has no word is a
  problem; without it, a missing one is a hint.
- **No roots.** Without `roots` no repository is looked for. `doctor` still
  judges the global hooks, as under No repository, and each `[[repo]]` as in the
  two points above, then says that nothing else was checked and ends with 2.
- **Identity.** `user.email` as git resolves it, when it is not a noreply
  address: a problem in a registered repository and a hint in another one; an
  unset `user.email` is a hint. No address is printed.
- **Unpushed commits**, see Forecast below.
- **Words lists**, the global one and that of the repository together: a list that
  cannot be read is a problem. When both hold no word, that is a problem in a
  public or unregistered repository and a hint in a private one.
- **Vaults**, once for all repositories: one that is damaged or was never
  refreshed is a problem, one whose last refresh is over `max_age_days` ago a
  hint, since the checks only warn then.

A root that does not exist and a directory that cannot be read are unknown.

The last line has the numbers of problems, unknowns and hints and, when there is
one, of repositories that are not protected.

### Forecast

`doctor` tries `check-push` on each repository that has a commit on a local
branch which no remote-tracking ref has, as if all its local branches were pushed
at once (`git push --all`). It is the same check, not a second one: the same
`[[repo]]`, words lists, fingerprints, `types`, allow markers and leniency for a
private repository. A repository without a remote, or never pushed to, is judged
as a first push. A repository with nothing unpushed is not mentioned.

- For each kind of finding one line with its number, counted as the lines
  `check-push` prints, so a commit that several branches hold counts once. It is
  a problem in a registered repository and a hint in another one.
- For each kind of reminder that does not refuse (a new file type in a private
  repository, precise amounts, fake data that does not match its manifest, a
  random-looking value) a hint with the number of places.
- When `check-push` cannot judge at all (words lists that are empty in a public
  or unregistered repository, a vault never refreshed, a repository named twice)
  the line says that the push is refused, graded like a finding.
- A trial that fails, or does not finish within a minute, is unknown; the other
  repositories are still judged.

No value, address, word, file or line is printed, only kinds and numbers. To see
where a finding is, push (the hook reports it) or run `check-push`.

It reads remote-tracking refs as they are and fetches nothing, not even a missing
object of a partial clone: **after a long time without `git fetch` the numbers
may be too high**. What a real push reports can also differ when it takes only
some branches: the file types a remote already has are gathered over everything
pushed. Tags, a detached HEAD and their commits that no branch holds are not
tried.

### Visibility on GitHub

`doctor` asks GitHub, as anybody may, whether outsiders can see the repositories
that are pushed to, and compares that with `visibility`.

**Addresses.** Every push address of every remote is read, as git rewrites it for
the user (`git remote get-url --push --all`), in the first directory of each
repository. Taken for a repository on GitHub are `https`, `http`, `git`, `ssh`
and scp-like addresses of `github.com` (also `www.` and `ssh.`) with a path
`owner/repo`. Other hosts and directories are not looked at. Not recognised are
an ssh or scp host without a dot or with `github` in it (an alias of the ssh
configuration, which is not read), another scheme, a remote helper, an address
that cannot be parsed and a GitHub path that is not `owner/repo`. An ssh alias
with a dot and without `github` in it is taken for another host. No address is
printed, only `owner/repo`.

**Requests.** `GET https://api.github.com/repos/<owner>/<repo>`, with no token,
no cookie and nothing from netrc; the `User-Agent` is `privguard`. A proxy set in
the environment is used. A request has 10 seconds, and a redirect is followed
only on the same host. Each repository is asked about once, whatever the case of
its name: first those registered as private, then as public, then the others.
When GitHub refuses with 403 or 429 and its headers say that the rate limit is
reached (`x-ratelimit-remaining: 0` or `retry-after`), nothing more is asked.
Without a token GitHub allows 60 requests an hour from one address.

| What GitHub tells | registered private | registered public | not registered |
| --- | --- | --- | --- |
| 200, not private: outsiders can see it | problem | ok | hint |
| 404: outsiders cannot see it, or it does not exist | ok (matches; a 404 says no more) | hint | hint |
| nothing: no answer in time, rate limit, another status, an answer that cannot be read, or an address that is not recognised | unknown | unknown | hint |

So of these answers only one about a registered repository can lead to exit code
4, which means that something could not be found out. A repository
that two `[[repo]]` name counts as private when one of them says so.

## Selftest

A change of the program can let something pass that was refused before, and a
test that only asks whether anything was found does not notice. `selftest` takes a
fixed exam built into the program (`internal/exam`) with the program as it is, so
every machine can check what it runs; the tests in CI take the same exam. It
reads no config directory, uses no network and calls no model.

A case has an id, an input, whether the repository is public or private, settings
of its own (words list, project rules, own secrets, values of a fingerprint store,
allowed file types, approved images, exemptions) and the complete list of hits
expected: rule, kind, file, line, how often, and whether it refuses or is only a
reminder. The list is compared as a whole: one hit more or less fails. A case
that expects none is one that must pass. A text case can also give the lines as
`Redact` returns them (`redacted`); any other result fails. The lines of a text
case may instead be a tag object (`tag_object`) or the content of a binary asset
(`asset`, its file name). A case goes through the text rules, the
check of `scan` or that of `check-push`; a repository is made for it in the
system's temporary directory, a copy of one empty repository filled by
`git fast-import` and without a working tree, and removed afterwards, also when
the run is interrupted or terminated. No git configuration, hook or template of
the user applies, and no repository of the user is touched. The two reminders
about test data (precise amounts, stale fake data) are no hits.

The exam calls the root package, not the commands. So it does not reach how
`cmd/privguard` reads the configuration and hands it to the checks; ordinary
tests hold that part. A text case meant for `check-text` uses only what the
command sets (words list, fingerprints, no markers); a case with a setting only
the root package has says so in a comment.

A push and a scan are asked about every input they judge by itself: file
content, commit message, author, committer and tagger name, tag message and,
for a push, ref names; text behind a control character in a message, behind a
signature in a tag or a commit, and in a header of a commit that git does not
know; inline markers in a public repository; identities that
only resemble a noreply address or are of an example domain; and content that is
only advised about, which a push reminds of and a scan does not report. Both are
asked about words and fingerprinted values in the names of files, and about the
message of a tag that another tag points to. A scan is also asked about another
branch, a commit that only a tag reaches and the name of a tag. A push to a
private repository is asked what each marker excuses, and that a reason counts
only when the remote has it registered.

Text cases, which start no git, ask what is read of a tag object (behind a
control character, behind a signature block, in a block without an end) and of
a binary asset (that no marker counts, and from how many digits on a numeric
word is searched).

Not asked about, among others: merge commits; the name a tag object gives itself
in a push; more than one level of nested tags, or anything of an inner tag but
its message; and markers of a private repository outside the lines of files.

Every kind the program's own rules report, those in names of files and refs and
in commit identities included, has a case that must hit and one that must pass.
The names that are reserved, so that an address or a host of one passes, are
pinned as a whole: one more or less in the program fails.
Of the gitleaks rules only common formats have a sample. All 222 are pinned: the
exam holds the SHA-256 of the rule file and every id, and a rule that is missing,
added or changed fails. The wider characters around an Azure AD client secret are
no part of that file; the cases hold them. So a rule without a sample is known not to have been
removed or edited, not to hit. `pkcs12-file` has no expression and never hits;
`generic-api-key` only advises (`generic-secret`). A rule has a sample when a
case expects a hit of its kind and the rule itself matches the input: a hit of a
rule of privguard under the same name does not count. The summary says how many
rules have a sample and how many have none; `--unsampled` lists the latter.

Exit 0: every case is as expected. Exit 1: something differs; each difference is
one line with the case id, rule, kind, file, line, number and refusal or
reminder, never the input, and a file name the exam does not expect is withheld
unless it can hold no value. Exit 2: the exam could not be taken (usage, no git,
the temporary directory cannot be written).

The exam only grows. `docs/exam-ledger.txt` holds the id of every case and the
SHA-256 of the whole case with its expected hits; a test fails when a case is
gone, changed or not listed. Old lines of the ledger are never removed or
changed; what a change of the ledger does is seen in review. When the program is
meant to judge an input differently, that is a change of the exam that the review
has to agree to. In the case files a value a rule matches is written in
fragments, joined when the exam runs. A text case with a `file` is judged as the
content of a file of that name.

## Coverage evaluation

The exam says that what it asks about still holds; it says nothing of what it
never asks. `internal/coverage` measures that: which types of private content are
caught at which way out, misses included. It has cases and rules of scoring of its
own, changes nothing in the exam, and is not built into the `privguard` program.
Run it in the source tree:

    go run ./internal/coverage/report

It prints Markdown. The exit status is 0 when nothing recorded as caught is
missed (known misses included), 1 when a case recorded as `blocked` or `masked`
is now missed, and 2 when a case cannot be read or did not run.

### What is measured

| Way out | What is called |
| --- | --- |
| `file` | `Scanner.Scan` on one file for each case. |
| `message` | `Scanner.CheckCommit` on one message that holds the texts of all cases. |
| `branch` | `PushCheck.Check` on one ref for each case. |
| `push` | `PushCheck.Check` on one commit with the cases in files. |
| `pr` | `Scanner.ScanText` and `Redact` on one text that holds all cases. |
| `gate` | `PushGate.Check` on one commit with the cases in files. |
| `review` | `review.Collect` on a tree with a file for each case. |

The cases of one way out and one setting are checked together, in one call and
at most one repository. At `push` and `gate` the cases of one file name are in
one file, an empty line between them. git starts still grow with the cases where
privguard starts git for what it is given: once for each ref at `branch`, and
once for each file at `push` and `gate`, where only a new file name adds one.
The whole evaluation starts git at most 150 times, which a test holds.

For `pr` and `gate` only the interface of privguard is tested. Whether foreman
calls it, and what it does with a hit, is tested by foreman.

Every way out is run twice. `live` is the words list without a fingerprint store,
as privguard is used today; quote only this score. `full` is both. `PushGate`
takes no fingerprint store, so stored values are missed there with `full` too.

An outcome is judged on the line of the value (the name, for a file name):

- `blocked` (拦): the check refused the line.
- `masked` (码): the text goes out without the value. With spaces, commas and
  dashes left out of both, the value is still not in it. At `review` this is a
  line that is withheld.
- `miss` (漏): anything else.

A table cell shows the number of cases of each outcome, `没测` when no case goes
through the cell, or `不适用` for the cells that the table of the catalog names
with a reason. A new type or way out without cases shows as untested by itself.
Every other cell of type by way out has at least one case, which a test holds.
Text in images has none: privguard reads no text in images, so the whole row is
`没测`.
A result recorded as `known_miss` is counted apart and is no pass; when such a
case is caught it is listed as 已改善, which fails nothing. Normal cases hold
nothing private: one that is refused or changed is a false block. The report
names ids and types only, never a value.

### Model paper

No rule knows a holding, an amount or family health; only the model of the daily
review can. The model paper asks it the cases of this evaluation. It is run by
hand only, never by a test, a hook or a timer:

    go run ./internal/coverage/report model -- command [argument...]

**It sends the invented cases of this repository to the command given**, which may
pass them to a service that costs money. The command has to be given: none is a
default, and the config directory of privguard is not read. Without one, nothing
is started. As the command of `[review]` it is run without a shell, in an empty
temporary directory, with the environment of privguard except `PRIVGUARD_HOME`
(a program given by a relative path is meant from where the run began), and gets
the prompt on its standard input. One call may take 5 minutes. The answer has the
form the review asks for.

The prompt, the batches (of the default `max_prompt_bytes`) and the reading of the
answer are those of the review: the evaluation calls `review.ReadPassages`, which
has no copy of them. What is sent:

- the cases that go through `review` and whose value the review sends with the
  `live` setting; a case whose value a rule withholds is not asked about at all;
- all normal content the review would read: the normal cases of that way out and
  the samples that are files or commit messages (branch names and paths are not).
  Lines a rule matches are `[withheld]`, as in a review, and are not counted.

There is no repository: each file or message is a block of its own with a commit
of zeros and no context. Nothing else can be a source of cases. Each batch is
asked once, without the second tries of the review.

The report gives the date, a short hash of the fixed instructions (to tell runs
with another prompt apart) and the number of batches; by type and by variant the
cases sent, caught, missed, without result, and the ids of the missed ones; and
the lines of normal content sent, answered, named by the model (false alarms) and
without result. A case is caught when the model names a line of its value (the
one line of the file, for a file name), whatever the code. The report holds no
text of a case, no answer and nothing of the command.

A batch with no answer, over its time or with an answer that cannot be used (also
one with a single bad finding) is listed as 没有结果: its cases are not missed and
its lines are not free of false alarms. The exit status is then 2, and 2 also
when nothing can be run; else it is 0, whatever the score, since a low score is
no failure of the program. `go run` itself ends with 1 then and prints
`exit status 2`.

### What is not caught

The report is what counts; this is its outline when it was written:

- no rule knows a person's name or title, an account number, a postal address, a
  holding, an amount or a transaction, family and health, or private matters
  written in words, in any of the forms tried (a field of a JSON sample, a row
  of a table, a bare number in a test, a code comment, a Chinese sentence, a
  commit message);
- text in images is not read;
- a stored number is found with the fingerprint store only, never at `gate`,
  and not when rounded, split over lines or written in full-width digits;
- card numbers, phone numbers, secrets and addresses split over lines are
  missed at most ways out, as are full-width digits and several encodings;
- a private key written on one line around a short body, a password of digits
  without quotes, and the body of a key without its first line (but for the
  redaction of a pull request text).

### Normal content

The files of `internal/coverage/data/normal` hold invented everyday content, one
kind each: code, test data, English documentation, configuration, commit
messages, Chinese notes, branch names and paths. Each goes through the check its
content takes (a file, a commit message, a push of branches; a path by the text
rules, as a push judges a name), with both settings. The report gives for each
kind the number of lines that are not empty and of lines that are blocked. These
are invented samples: the numbers are no rate of false blocks. The blocked lines
are recorded in `blocked`, by number; a difference is listed with the
differences from the record. A blocked line stays as it is, written in
fragments.

### Adding a case

Cases are YAML files in `internal/coverage/data/cases`, the words and stored
values are in `internal/coverage/data/settings.yaml`. Everything is invented. A
text is written as it is or as a list of fragments that stand for their
concatenation, so that no file holds a value a rule matches.

    - id: contact-email            # of its own: a-z, "-", few digits
      type: contact                # see DefaultCatalog
      variant: plain               # likewise
      text: ["write to qa", "@", "zqmail.zz"]   # for filename: the path
      value: ["qa", "@", "zqmail.zz"]           # on a line of the text
      exits: [file, message, pr]
      want: {default: blocked, pr: masked}      # or one word for all

`file` names the file a text is put in (default `case.txt`), for rules that read
only files of some names. A value may go over several lines of the text. The
keys of `want` are `<exit>/<profile>`, `<exit>`, `<profile>` and `default`;
the first of these that is there counts. A normal case says `normal: true` and
has no `value` and no `want`. An unknown key, type, variant or way out is an
error. The types, ways out, variants and the cells that do not apply are listed
in `internal/coverage/catalog.go`; a new way out also needs the code that runs it.

## Compare

`compare` judges each repository twice and lists what is refused less the second
time. It only reads: nothing is written to a repository or a config directory, no
model and no command of a `[[vault]]` runs. Both uses cannot be mixed.

**Two config directories** (`--old-home`, `--home`). Each is loaded whole:
`config.toml`, the global words list, that of the repository and the
fingerprints. HEAD and the tips of the branches and tags are read once, and both
sides judge those commits. The material is that of `scan`, and every match is
counted before equal lines of a report become one, so one hit of two on a line
that is gone is reported. Each match is refused, allowed, only reminded of or
not there. A public or unregistered repository is judged as strictly as by
`scan`. For a private one inline markers and allow entries count as for
`check-push`, and a new file type is only reminded of.

The allow entries are by default those a remote has: `.privguard/allow.yaml` of
the commits that a remote-tracking ref reaches and the other commits of HEAD
build on (of HEAD itself when a remote has it), put together. Without a
remote-tracking ref there is none, which standard error says. `--old-allow` or
`--allow` makes that side use the file alone, to try a new one before a push;
with them exactly one directory is given. Such a file is read more strictly than
by `check-push`: an empty argument or file, no entry, a key other than
`reasons`, `id` and `why`, a second document or an entry without `id` or `why`
(also a `why` of spaces only) is exit 2, as is a file that is missing.

Apart from that, each mode lists, as `unregistered marker: <file and line>`,
what `PushGate` would refuse in the commits of HEAD, the branches and the tags
only because a `gitleaks:allow` has no registered reason beside it, and says
their number. The words, vaults, images and allow entries are those of the new
side (with `--old-program`: of `--home` and of a remote). It does so for every
repository, public or private, since `PushGate` does not know which it is. This
is nothing refused less: it does not change the exit code.

Also reported, since content may come that they would let pass: a words list
with fewer words (global and the repository's apart, only the number; words are
equal when they match the same text, so case does not count, nor how a number of
4 or more digits is separated, and a look-alike letter does), a repository now private that was judged as public, a new entry of
`types`, a new or changed `approved_image`, a repository no longer registered
whose project words list is not loaded any more, `require_terms` that was true
and is not, and:

- a `[[vault]]` less; fingerprints that a `[[vault]]` of the same name lacks; or
  another vault key, with which no old fingerprint matches (only numbers are
  said);
- for a repository that is private on the new side, allow entries that the old
  side does not have, also when no line uses them (only the number);
- review turned off: `review` of the `[[repo]]` was true and is not, or the
  repository could be reviewed and now cannot; or the `command` of `[review]`
  is gone;
- the `command` of `[review]` or of a `[[vault]]` of the same name with any
  argument different: compare cannot tell whether that is weaker, and counts it
  as weaker;
- a lower `max_calls` of `[review]`, a higher `max_age_days` of a `[[vault]]`, a
  new entry of `exclude` or an entry of `roots` less in `[doctor]`. The values in
  effect are compared, so a default written out is no change. Paths are compared
  as written, cleaned: a root replaced by its parent is one root less.

Only the setting is named, with the numbers of `max_calls`: no command, path or
name. Not compared: `timeout_seconds` (of `[review]` and `[[vault]]`),
`max_prompt_bytes` and `context_lines`.

**Two programs** (`--old-program`). Both are started without a shell or run as
`scan --home <home> <dir>`, and the lines of findings the old program prints are
looked for among those of this program's `scan`. The old program first scans a
repository made for this in a temporary directory, which holds an address that
must be refused; one that does not exit 1 and report it is no usable privguard,
exit 2. Before either program reads a repository, its objects are listed; when
one is missing, as in a partial clone, that repository is exit 2 and the old
program is not started on it. The old program also gets `GIT_NO_LAZY_FETCH=1`.

What does not show between programs: `scan` prints equal hits of a line once, so
a smaller number of hits of one kind on a line is not seen; two file names that
are masked to the same text are one line, so one of them missing is not seen;
and neither are allow entries or what only a push is checked for.

A weaker place is a line with the repository (its number among the arguments and
the name of its directory), the file, the line, the commit for the history, the
kind, and whether it is now allowed, only reminded of or not found. Matched text,
words and values of the config are not printed; names are masked with the
built-in rules and every words list and vault of both sides. No reminder or
error of `compare` names a `[[vault]]`, and the same reminder is written once.
What is stricter is only counted. The same input gives the same output.

Exit 0: nothing is weaker. Exit 1: something is. Exit 2: a repository or a side
could not be checked (configuration, a vault never refreshed, no git repository,
missing objects, an old program that does not pass the probe, ends with another
code than 0 or 1 or prints a line that is not recognised). It goes before 1; what was found is printed all the same.

## Config directory

Given by `--home`, or `PRIVGUARD_HOME`. There is no default.

    config.toml
    words/global.txt
    words/<name>.txt
    vault/                          # see Vault
    review/                         # see Review

`config.toml`:

    version = 1                     # required

    [[repo]]
    name = "example"                # names words/example.txt
    path = "/path/to/example"       # a directory of it or of a worktree; all of it matches
    visibility = "private"          # "public" or "private"
    types = [".csv"]                # extra file types this repository may add
    review = true                   # `review` may send its content; see Review

    [[repo.approved_image]]
    path = "docs/logo.png"
    sha256 = "<hex digest of the file>"

    [[vault]]
    name = "example"                # names vault/example.fp; written like a repo name
    command = ["/path/to/export-values", "--all"]   # program and arguments, no shell
    timeout_seconds = 120           # optional, default 120
    max_age_days = 30               # optional, default 30; older: the checks warn

    [review]
    command = ["/path/to/ask-model"]   # program and arguments, no shell
    timeout_seconds = 300           # optional, default 300, for each call
    max_prompt_bytes = 200000       # optional, default 200000, for each call
    max_calls = 10                  # optional, default 10, for each run
    context_lines = 3               # optional, default 3, from 0 to 20

    [doctor]
    roots = ["/path/to/projects"]   # where `doctor` looks for repositories
    exclude = ["/path/to/projects/third-party"]   # optional, not entered

Keys are case sensitive: `NAME` or `Path` is an unknown key, for the command and
for `LoadVault` alike. A missing `config.toml`, a wrong version or an unknown key
is exit 2. A syntax error, a number out of range or a value of the wrong type is
exit 2 too: both readers say which it is, with the line and the key when known,
and never pass on the text of the TOML library, which quotes the file (the line
of a key in `[[repo]]` or `[[vault]]` is not known for a wrong type). So is a `[[repo]]` with a `path` that is not absolute, an
`approved_image` without a `path` or whose `sha256` is not 64 lower-case
hexadecimal digits, or an entry of `types` that is no file type or file name
(empty, `.`, `..`, with `/`, `\`, `*`, `?` or a control character, or a space at
either end). The message names the key, never the value. A path that starts with
`~/` is accepted, but `~` is not expanded: it matches no repository. An absolute
path that leads nowhere is accepted too, since a disk may not be mounted;
`doctor` gives a hint. So is
a `[[vault]]` without a command, with a number that is not positive, or with the
name of another one (case ignored). So is a `[review]` with a number that is not
positive (`context_lines`: not from 0 to 20); one without a command stops only
`review`. So is a `[doctor]` with a path that is
not absolute; one without `roots` stops only `doctor`. A privguard older than
`[[vault]]`, `[review]`, `[doctor]` or `require_terms` refuses the whole file:
upgrade every machine first. A
repository no `[[repo]]` names is public.

| Visibility | Empty or missing words lists | Inline allow markers |
| --- | --- | --- |
| public or unregistered | exit 2 | ignored |
| private | warning | honoured |

Ignored markers excuse nothing that refuses. A line with `gitleaks:allow` still
gets no `generic-secret` reminder, in a public repository too.

`require_terms = true` in a `[[repo]]` (default `false`) asks for a word in
`words/<name>.txt`, public or private. When the file is missing, cannot be read
or holds only empty lines and comments, `scan`, `check-push`, `check-text`,
`review`, `review dismiss` and `fake --text` end with 2 and name the entry and
which of these it is; `review` starts no model command. An entry named `global`
(case ignored) cannot say it, since its words list is the global one: the config
is refused, exit 2.

The `path` of such an entry has to be a repository itself: the main directory of
one, that of a linked work tree, or a bare repository, after symbolic links are
resolved. A path that only lies inside a repository, as where the registered one
was moved away from a directory of another, leads to none: the entry does not
apply to the outer repository, and is treated as below. Without `require_terms`
such a path names the repository around it.

Such an entry whose `path` leads to no repository of its own would no longer apply. So
in a repository that no `[[repo]]` names, its name is compared, case ignored,
with that of the main directory and with the last part, without a closing
`/.git` or `.git` in any case, of each address of each remote, both as it is
written and as `insteadOf` and `pushInsteadOf` of git rewrite it. When one is equal, the repository is taken for the moved
one and the same commands end with 2, asking for the `path` to be changed.
Otherwise it is judged as ever, with a warning on standard error; outside of a
repository there is only the warning. A repository that has its own `[[repo]]`
is not affected. A moved repository whose directory and remotes all have other
names is not recognised: only the warning and `doctor` show it.

`scan` says on one line of standard error how many words it loaded, global and of
the project, or that no project list was there; never a word.

`scan` needs a words list whatever the visibility, and ignores allow markers, as
`check-text` does.
It does not read the `types` key: besides the allow list, it accepts the file
types already tracked at HEAD.

Where markers are honoured there are two, each for its own sort of match on the
line, not for the whole line. `gitleaks:allow` exempts the secrets: the matches
of the gitleaks rules, `private-key`, `url-credentials` and `password-literal`;
not the words list, addresses or the other identity matches. `privguard:allow
<id>` exempts those identity matches and `password-literal`, but no other
secret. Matches that overlap are judged as one, a secret when one of them is:
`gitleaks:allow` exempts all of it, the identity matches in it too (a words list
entry or an address that reads over the secret). The one exception is a local
path: a line with `gitleaks:allow` and no registered reason has every path
reported and refused, whether a secret overlaps it or not. The id has to be
registered in `.privguard/allow.yaml` as a remote already has it:

    reasons:
      - id: rule-definition
        why: the line defines a rule

The library's `PushGate` asks more: there `gitleaks:allow` counts only on a line
that also has `privguard:allow <id>` with a registered reason, so the code being
gated cannot let its own password through. A line with an unregistered
`gitleaks:allow` is judged as if it had no marker (and what the marker alone
would still have refused is refused too); the refusal names the file, line and
kind and says how to register, never the matched text. Without `gitleaks:allow`
a registered `privguard:allow <id>` does what it does elsewhere. The reminder of
`generic-secret` is not given on a line with `gitleaks:allow`, there as
elsewhere.

Neither exempts a real value of the vault.

A fingerprint of `Config.Fingerprints` is of what overlapping matches merge into,
named by the earlier one, and exempts all of it when a secret is among them, a
local path included.

## Known limits

- A binary asset (image, audio, font) is searched for secrets, long words and
  vault values only (see Binary assets). Addresses, numbers and paths in it, its
  metadata included, pass.
- A word of the words list that is shorter than 6 digits (a numeric word) or 4
  bytes (any other) is not searched in a binary asset: it would be found by
  chance far too often.
- A word of the words list is not reported where it is joined directly to other
  lower-case letters, to other capitals (the word and `ID`, all in capitals) or
  to the `s` of a plural. A word of 2 or 3 letters and digits is not looked for
  inside identifiers at all.
- What is compressed or encoded inside a file is not seen, and neither is text
  stored as UTF-16. Text shown in a picture is not recognised.
- A curl command continued from a line before is not seen in a push when more
  than 32 unchanged lines lie between `curl` and the changed line.
- `scan` does not read the configured `types`.
- `generic-api-key` hits never block (see Rules).
- `Check`, and so `review`, cannot tell a real number of at most three
  significant digits written like a fake one from a fake one: a fake data file
  that holds one is still verified.
- `fake --text` and `CheckText` see only values with a known shape, no names or
  words (see Plain text).
- `fake --text` refuses a line where a short number with a plus sign stands
  directly before a long one: with the fake of nine digits the two read as a
  phone number.
- `fake --text` may refuse a line where a kept number such as `620000` stands,
  after one space or hyphen, before a phone number or a long hexadecimal string:
  with the fake the two can read as a card number. A numeric ID of nine digits
  fits no grouping of a card.
- `review` does not verify a fake data file whose manifest leaves out a kept name
  because it looks like data, unless the values under it have the form of fakes.
- What a model finds, or misses, is no proof of anything.
- The instructions of `review` trade some findings for fewer false ones. An
  internal code name with nothing around it that shows what it reveals may be
  missed: put such a name into a words list. So may a real person or value that
  reads like one of the listed stand-ins, or a private name that the model takes
  for one of the repository's own.
- The review material judges a file as it is in each commit: a private key whose
  first line only a later commit adds is not recognised in the earlier one.
- `fake` does not look for replaced values in the keys, only for keys that look
  like data themselves. A name of a person used as a key passes.
