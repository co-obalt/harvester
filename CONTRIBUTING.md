# Contributing to HARVESTR

Thanks for helping improve HARVESTR.

The project is intentionally operator-focused, so contributions should improve real-world usefulness, not just internal complexity.

## Good Contribution Areas

- parser edge-case fixes
- better auth/session modeling
- stronger endpoint ranking heuristics
- route and discovery noise reduction
- important-layer improvements
- CORS and error classification improvements
- docs and regression coverage

## Development Workflow

1. Create a focused branch.
2. Make a small, reviewable change.
3. Run local validation.
4. Update docs when behavior changes.
5. Open a pull request with a clear summary and tradeoffs.

## Minimum Validation

Run:

```bash
python self_check.py
python main.py --har _smoke_test.har --json --imp
```

If your change targets real-world extraction quality, also validate on a larger local HAR before submitting.

## Contribution Rules

- keep heuristics readable and explainable
- prefer compact helper functions over opaque logic
- preserve analyst-facing clarity
- avoid leaking live secrets in examples, screenshots, or documentation
- if you change report structure, update the Markdown docs too

## Pull Request Notes

Please include:

- what problem you found
- what files/functions changed
- how behavior changed in output
- any tradeoffs or false-positive risks

## Sensitive Data

Do not commit:

- real HARs from active targets
- generated output folders from sensitive captures
- live session tokens or API keys

If a contribution depends on a real-world example, sanitize it first.
