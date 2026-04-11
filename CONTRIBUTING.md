# Contributing to HARVESTR

Thanks for your interest in improving HARVESTR.

## Good First Contributions

- parser edge-case fixes
- better auth/session detection
- new scoring heuristics
- test coverage for HAR variants
- output/reporting improvements
- documentation and example captures

## Development Workflow

1. Fork the repository.
2. Create a feature branch.
3. Make focused changes.
4. Run the tool against `smoke_test.har`.
5. If you add logic, add or update tests when the test suite exists.
6. Open a pull request with a clear summary.

## Pull Request Guidelines

- Keep changes scoped and reviewable.
- Preserve the analyst-first output style.
- Avoid leaking raw secrets in output samples or docs.
- Document any heuristic tradeoffs or false-positive risks.

## Reporting Bugs

Include:

- the HAR characteristics that triggered the issue
- expected behavior
- actual behavior
- sample console output
- sanitized snippets when possible

## Security Notes

If your report could expose a sensitive security weakness in a real target, please follow the process in [SECURITY.md](SECURITY.md) instead of opening a public issue.
