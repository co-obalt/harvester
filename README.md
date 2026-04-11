# HARVESTR

HARVESTR is a Python CLI for turning raw browser traffic into prioritized recon intelligence.

Instead of manually digging through a noisy `.har` file, HARVESTR extracts the parts that usually matter first during security review: high-value endpoints, auth and session artifacts, GraphQL operations, CORS and redirect signals, third-party hosts, and analyst-friendly evidence buckets.

It was shaped around real pentesting-style workflows, but it is also useful for bug bounty research, appsec triage, security engineering, and developer-led API visibility.

## Why Use HARVESTR

- Converts large HAR captures into a structured recon summary
- Highlights high-priority routes instead of forcing manual traffic review
- Surfaces auth/session clues that often matter early in testing
- Pulls out GraphQL operations and schema hints
- Preserves medium- and low-priority evidence for later follow-up
- Produces compact JSON reports that are easy to script against

## Who It Is For

- pentesters
- bug bounty hunters
- red teamers
- application security engineers
- backend and platform engineers investigating application traffic

## Core Capabilities

- HAR parsing and normalization
- endpoint aggregation by method, host, and path
- auth artifact extraction
- GraphQL operation discovery
- redirect, CORS, error, config, and discovery-hint mining
- Tier 1 / Tier 2 / Tier 3 prioritization
- compact JSON output for analyst workflows

## Quick Start

Requirements:

- Python 3.11 or newer
- no external dependencies

Run HARVESTR against your own capture:

```bash
python main.py --har path/to/capture.har
```

Run the included demo fixture:

```bash
python main.py --har smoke_test.har
```

The bundled `smoke_test.har` is a valid sample capture with:

- authenticated API traffic
- GraphQL traffic
- redirects
- config/bootstrap-style responses
- session and CSRF signals

It is included so people can run the tool immediately and understand the output shape before using real captures.

## What HARVESTR Produces

HARVESTR writes three JSON files into a generated `output/` directory:

### `core_attack_surface.json`

Primary findings for high-value analysis:

- auth-oriented endpoints
- GraphQL endpoints
- API endpoints
- authenticated page routes
- high-value auth/session artifacts
- discovery hints

### `context_signals.json`

Secondary context for follow-up analysis:

- Tier 2 endpoints
- redirects
- CORS findings
- error responses
- config-like routes
- discovered paths, hosts, and interesting URLs

### `evidence_index.json`

Support data for low-priority evidence review:

- Tier 3 endpoints
- HAR entry indexes for correlation

## How It Works

1. `main.py` validates the input HAR path.
2. `parser.py` normalizes HAR entries into a stable internal format.
3. `extractor.py` pulls out artifacts, endpoints, GraphQL operations, and broader context.
4. `scorer.py` prioritizes endpoints into Tier 1, Tier 2, and Tier 3.
5. `output.py` writes compact analyst-facing JSON reports.

## Repository Layout

- `main.py`: CLI entrypoint
- `parser.py`: HAR parsing, header/body handling, cookie extraction
- `extractor.py`: endpoint, auth, GraphQL, and discovery extraction
- `scorer.py`: prioritization logic
- `output.py`: report compaction and file writing
- `smoke_test.har`: included demo capture for safe local testing
- `REVIEW.md`: professional code review and risks
- `TOOL_BREAKPOINTS.md`: architecture and debugging guide
- `CONTRIBUTING.md`: contribution guide
- `SECURITY.md`: security reporting guidance
- `PUBLISHING.md`: GitHub publishing checklist

## Professional Open-Source Files

This repository includes the baseline files people expect in a serious open-source tool:

- `LICENSE`
- `README.md`
- `.gitignore`
- `CONTRIBUTING.md`
- `SECURITY.md`

## Current Strengths

- clear pipeline design
- useful recon-focused heuristics
- clean module boundaries
- compact analyst-oriented outputs
- practical GraphQL and auth extraction

## Current Known Gaps

- some cookie and session naming edge cases still need hardening
- multi-cookie parsing can be improved further for tricky header formats
- a formal automated test suite should be added in a future pass

## Roadmap Ideas

- stronger parser regression coverage
- markdown or HTML reporting mode
- batch processing for multiple HAR files
- optional confidence scoring or filtering

## License

HARVESTR is released under the [MIT License](LICENSE).

## Learn More

- [REVIEW.md](REVIEW.md)
- [TOOL_BREAKPOINTS.md](TOOL_BREAKPOINTS.md)
- [PUBLISHING.md](PUBLISHING.md)
