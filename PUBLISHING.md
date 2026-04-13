# Publishing HARVESTR

This repository is already structured like a professional open-source CLI. Use this checklist when publishing or updating it on GitHub.

## What Is Included

- `README.md`
- `LICENSE`
- `CONTRIBUTING.md`
- `SECURITY.md`
- `.gitignore`
- `_smoke_test.har`
- operator-facing report writers
- important-only output mode
- raw JSON export mode

## Before You Push

Run:

```bash
python self_check.py
python main.py --har _smoke_test.har --json --imp
```

If you are validating a real capture locally, make sure you do not commit sensitive output folders.

## Initial Publish

```bash
git init -b main
git remote add origin https://github.com/<your-user>/<your-repo>.git
git add .
git commit -m "Initial open-source release of HARVESTR"
git push -u origin main
```

## Ongoing Updates

```bash
git add .
git commit -m "Describe the change"
git push
```

## Suggested GitHub Settings

- add a short repo description
- add topics such as `har`, `recon`, `security`, `pentest`, `appsec`, `traffic-analysis`
- enable Issues
- enable Security reporting
- create releases when the CLI behavior changes materially

## Suggested Repository Description

HARVESTR turns browser HAR captures into pentest-focused recon intelligence, including first-party APIs, auth/session artifacts, config/bootstrap clues, host roles, and important-only operator summaries.

## Suggested First Stable Release Notes

Tag:

- `v0.2.0`

Highlights:

- analyst-friendly text reports by default
- HAR-name-based output folders
- compact and full CORS reports
- important-only summary mode with `--imp`
- single-file important dump mode with `--imp-d`
- richer host, cookie, token, and response-data modeling

## What Not To Publish

Do not commit:

- real customer HAR files
- live session cookies
- bearer tokens
- sensitive output folders generated from real targets

Use sanitized samples or `_smoke_test.har` for public demos.
