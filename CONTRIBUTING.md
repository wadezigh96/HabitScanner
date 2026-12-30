# Contributing to HabitScanner

Thanks for helping. HabitScanner is a small, dependency-free Python
project; contributions that keep it that way are the easiest to merge.

## Ground rules

- **Honesty first.** The scanner's core promise is that it never
  claims more than it checked. A check that cannot verify something
  must report `coverage-unverified` or return no score — never guess
  "safe", "locked", or "immutable". PRs that weaken this will be
  asked to change, however good the detection is.
- **Standard library only.** No new dependencies, no API keys. Chain
  data must come from keyless public endpoints.
- **Never handle secrets.** Do not add features that accept private
  keys, seed phrases, or viewing/spending keys; input validation
  rejects key material on purpose.
- **English** for code, docs, issues, and commit messages.

## Development setup

```bash
git clone https://github.com/wadezigh96/HabitScanner.git
cd HabitScanner
python3 app.py                              # http://127.0.0.1:8788
python3 -m unittest discover -s tests -v    # 478 tests, no network
```

Python 3.11+. There is nothing to install.

## Making a change

1. Open an issue first for anything larger than a small fix —
   especially new networks or new checks — so scope is agreed before
   you write code.
2. Add tests with your change. Upstreams are mocked in tests; a new
   check needs at least: one positive case, one negative case, and
   one failure case (upstream down / not found → honest result).
3. False-positive reports are first-class contributions: include the
   contract address or a minimal source snippet, the finding you got,
   and why it is wrong.
4. Keep the full suite green and fast (under a minute). Note the new
   test count in the PR if it changes.
5. Update `README.md` / `docs/` and add a `CHANGELOG.md` entry under
   **Unreleased** when behavior or coverage changes.

## Reporting bugs

Use the issue templates. For a wrong score, include the network,
address (or pasted-source snippet), the score/grade/coverage you
saw, and what you expected. Please do not paste private keys or seed
phrases into issues — ever.

## Security issues

See [SECURITY.md](SECURITY.md) — please report privately by email
instead of opening a public issue.
