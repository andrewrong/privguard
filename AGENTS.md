# privguard rules for coding sessions

What it does: docs/design.md. Keep that document true when behaviour changes.

## Public repository

- No home or volume absolute paths, email addresses, user names, host names,
  IP addresses, tokens, phone numbers or real data in files, tests, commit
  messages or pull request text. The one fake phone number is in docs/design.md.
- A test value that must pass uses a reserved one (example.com and the other
  reserved names, documentation address ranges, the fake phone). A value that
  must be refused is obviously made up and assembled at run time: a domain under
  `.zz` (a code that is never assigned; `.invalid` and `.test` are allowed by the
  rules), a phone number of zeros, or a number from a range set aside for fiction.
- Tests build offending values at run time (see `j` in the tests), so the
  repository passes its own scan. There are no exemptions: no allow markers.
- Commit with a noreply identity.

## Code

- Code, comments, commit messages and tests in English; README in Chinese.
- Tests first: write the failing test, see it fail, then write the code. A test
  asserts what the caller receives.
- No `time.Sleep` and no real clock in tests. Tests write only under temporary
  directories and use no network.
- One file is at most 600 lines. No dead code.
- A mainstream library before hand-written code.
- The root package's exported API is used by other programs: add, do not break.

## Before reporting done

    gofmt -l .        # prints nothing
    go vet ./...
    go build ./...
    go test ./...
