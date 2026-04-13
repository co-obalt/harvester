# HARVESTR

HARVESTR is a Python CLI that turns browser HAR captures into recon-focused intelligence for pentesting, appsec review, and operator-led traffic analysis.

It is designed for the moment after you export a real `.har` file and need answers quickly:

- what first-party APIs exist
- what auth/session material was seen
- what config/bootstrap responses matter
- what routes/pages were exposed
- what third-party services are in play
- what deserves immediate follow-up

## Who It Is For

- pentesters
- bug bounty hunters
- red teamers
- application security engineers
- developers investigating complex web traffic

## Core Design

HARVESTR is built around a practical pipeline:

`HAR -> normalized entries -> extracted intelligence -> scored tiers -> analyst-facing reports`

The tool favors readable heuristics and operator-friendly output over opaque scoring jargon.

## What HARVESTR Extracts

- first-party API endpoints
- frontend route and page hints
- auth/session cookies and token material
- OAuth and bootstrap identifiers
- config/bootstrap response clues
- account, tenant, project, persona, and customer field exposure
- CORS observations
- host and third-party service roles
- script and chunk provenance hints
- telemetry and vendor infrastructure context

## Quick Start

Requirements:

- Python 3.11 or newer
- no external dependencies

Run a HAR file:

```bash
python main.py --har path/to/capture.har
```

Run the included demo:

```bash
python main.py --har _smoke_test.har
```

## CLI Flags

```bash
python main.py --har capture.har
python main.py --har capture.har --json
python main.py --har capture.har --imp
python main.py --har capture.har --imp-d
python main.py --har capture.har --imp --imp-include-telemetry
python main.py --har capture.har --imp --imp-include-captcha
```

Flags:

- `--json`
  - also writes raw JSON exports
- `--imp`
  - writes a curated important-only summary layer under `important/`
- `--imp-d`
  - writes a single important-only dump file
- `--imp-include-telemetry`
  - includes telemetry-related items in the important layer
- `--imp-include-captcha`
  - includes captcha/security bootstrap items in the important layer

## Output Layout

HARVESTR writes a folder named after the HAR file:

- `capture.har` -> `capture_output/`

Default output:

```text
capture_output/
├── subdomains.txt
├── endpoints.txt
├── tokens.txt
├── cookies.txt
├── cors.txt
├── cors_full.txt
├── errors.txt
├── third_party.txt
├── discovery.txt
└── important/          (only with --imp or --imp-d)
```

With `--json`, HARVESTR also writes:

```text
capture_output/
└── raw/
    ├── core_attack_surface.json
    ├── context_signals.json
    └── evidence_index.json
```

## Report Types

### Full-detail reports

- `subdomains.txt`
  - first-party subdomains plus observed external hosts
- `endpoints.txt`
  - first-party API inventory plus frontend route shortlist
- `tokens.txt`
  - grouped auth tokens, JWTs, OAuth identifiers, and key material
- `cookies.txt`
  - cookie taxonomy with source and metadata
- `cors.txt`
  - compact CORS summary
- `cors_full.txt`
  - full raw CORS detail
- `errors.txt`
  - error responses plus bootstrap/session probe notes
- `third_party.txt`
  - third-party roles, telemetry, payments, docs/reference, and vendor context
- `discovery.txt`
  - routes, API-like paths, parameters, URLs, bundles, and provenance hints

### Important-only reports

Written when `--imp` is used:

- `00_important_findings.txt`
- `01_high_value_tokens.txt`
- `02_emails_and_accounts.txt`
- `03_high_value_endpoints.txt`
- `04_auth_and_session_clues.txt`
- `05_high_value_response_data.txt`
- `06_follow_up_pointers.txt`

Written when `--imp-d` is used:

- `important_dump.txt`

The important layer is meant to be operator-first:

- deduped
- stricter than the full reports
- focused on pentest-relevant material
- linked back to the full report where more detail exists

## Included Demo Fixture

`_smoke_test.har` is a valid sample HAR included for local verification.

It is useful for:

- confirming the tool runs cleanly
- understanding the output structure
- checking parser/extractor changes before using a real capture

## Repository Layout

- `main.py`
  - CLI entrypoint and flag handling
- `parser.py`
  - HAR parsing and normalization
- `extractor.py`
  - intelligence extraction and heuristics
- `scorer.py`
  - tiering and prioritization
- `output.py`
  - text, JSON, and important-layer report writing
- `self_check.py`
  - lightweight regression/self-check flow

## Recommended Workflow

1. Export a HAR with the traffic state you care about.
2. Run HARVESTR with `--imp` first.
3. Review `important/` for the shortlist.
4. Pivot into `tokens.txt`, `endpoints.txt`, `discovery.txt`, and `cookies.txt` for deeper follow-up.
5. Use `cors_full.txt` and `raw/*.json` when you need the uncompressed view.

## Current Strengths

- strong first-party API extraction on real `/api_v2/...` traffic
- better separation of core app surface vs telemetry noise
- clearer host-role and vendor classification
- improved token and cookie taxonomy
- important-only summary layer for real operator workflows

## Known Limits

- behavior correlation across authenticated and unauthenticated instances is still heuristic
- some discovery and third-party classification remains heuristic rather than definitive
- very noisy captures can still produce long full-detail reports

## Documentation

- [TOOL_BREAKPOINTS.md](TOOL_BREAKPOINTS.md)
- [REVIEW.md](REVIEW.md)
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [SECURITY.md](SECURITY.md)
- [PUBLISHING.md](PUBLISHING.md)

## License

HARVESTR is released under the [MIT License](LICENSE).
