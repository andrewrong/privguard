# privguard design

privguard stops private data before it leaves the machine. It is a Go library
(the root package) and a command (`cmd/privguard`). The vendored gitleaks rules
and their loader are in `internal/gitleaks`.

## Commands

| Command | Judges |
| --- | --- |
| `privguard scan [--home d] <dir>` | A repository as a first publication: every tracked file, every commit of every local branch and tag, and HEAD. |
| `privguard check-text [--home d]` | The text on standard input. |
| `privguard check-push [--home d] [remote url]` | What a `git push` is about to publish, read from the git pre-push protocol on standard input. |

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
| 1 | At least one finding. |
| 2 | The check could not be done (usage, config, git error). Nothing may be published. |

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
