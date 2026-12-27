## What this changes

<!-- Short summary. Link the issue it addresses, if any. -->

## Checklist

- [ ] Full test suite passes: `python3 -m unittest discover -s tests`
- [ ] New behavior has tests (positive, negative, and upstream-failure cases)
- [ ] Honesty rules kept: unverifiable checks report
      `coverage-unverified` / no score, never a guessed "safe"
- [ ] Standard library only; no new dependencies or API keys
- [ ] README / docs updated if coverage or behavior changed
- [ ] CHANGELOG.md entry added under **Unreleased**
- [ ] No secrets, private keys, or seed phrases anywhere in the diff
