# Publishing HARVESTR to GitHub

This project is already structured like a professional open-source tool. Use the checklist below whenever you want to publish or update it.

## What Is Already Included

- `README.md`
- `LICENSE`
- `CONTRIBUTING.md`
- `SECURITY.md`
- `.gitignore`
- `smoke_test.har`

## First Publish

1. Create the GitHub repository.
2. Copy the repository URL.
3. Initialize git locally if needed:

```bash
git init -b main
git remote add origin https://github.com/<your-user>/<your-repo>.git
```

4. Commit the project:

```bash
git add .
git commit -m "Initial open-source release of HARVESTR"
```

5. Push it:

```bash
git push -u origin main
```

## Updating the Repository Later

```bash
git add .
git commit -m "Describe the change"
git push
```

## Recommended GitHub Settings

- Add a short repo description
- Add topics such as `har`, `recon`, `security`, `graphql`, `pentest`
- Enable Issues
- Enable Discussions later if the project grows
- Add a release tag when the tool stabilizes

## Suggested First Release

- Tag: `v0.1.0`
- Notes:
  - initial public release
  - HAR parsing and endpoint extraction
  - GraphQL and auth artifact discovery
  - tiered scoring and JSON reports

## Suggested Repo Description

HARVESTR turns raw HAR captures into prioritized security recon intelligence, including auth artifacts, GraphQL operations, endpoint tiers, and discovery hints.
