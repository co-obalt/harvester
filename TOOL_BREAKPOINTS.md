# HARVESTR Breakpoints

This document maps the main execution stages inside HARVESTR and the best places to inspect when debugging extraction quality on a real HAR.

## End-to-End Flow

1. CLI validates the HAR path and flags
2. HAR entries are normalized
3. auth/session artifacts are extracted
4. endpoints are aggregated and enriched
5. GraphQL operations are extracted
6. context signals are mined
7. scoring assigns Tier 1 / Tier 2 / Tier 3
8. text reports, important reports, and optional JSON files are written

## Breakpoint 1: CLI and Output Pathing

- File: `main.py`
- Functions:
  - `build_argument_parser()`
  - `validate_har_path()`
  - `main()`

What to inspect:

- `--json`
- `--imp`
- `--imp-d`
- `--imp-include-telemetry`
- `--imp-include-captcha`
- HAR-based output folder naming

Current output convention:

- `capture.har` -> `capture_output/`

## Breakpoint 2: HAR Parsing

- File: `parser.py`
- Function: `parse_har_file()`

Useful helpers:

- `_extract_header_map()`
- `_extract_request_body_details()`
- `_extract_response_body_text()`
- `_extract_cookie_names()`
- `_extract_set_cookie_names()`
- `_extract_cookie_details()`
- `_extract_request_provenance()`

Inspect here when:

- query params are missing
- cookies are incomplete
- body text is absent
- initiator/chunk provenance is lost

## Breakpoint 3: Auth and Parameter Extraction

- File: `extractor.py`
- Function: `extract_auth_artifacts()`

Key behaviors:

- token/JWT extraction
- cookie inventory and cookie metadata collection
- query/body parameter extraction
- token taxonomy assignment
- source attribution (`header`, `cookie`, `query`, `body`)

Inspect here when:

- tokens are masked or missing
- source attribution is incomplete
- low-value params are being promoted
- session artifacts are under-reported

## Breakpoint 4: Endpoint Aggregation

- File: `extractor.py`
- Function: `extract_endpoints()`

What gets merged here:

- method
- host
- path
- statuses seen
- auth observation state
- cookie usage
- categories and flags
- response indicators
- provenance hints

Inspect here when:

- repeated requests are not merging well
- status history looks flattened
- `/api_v2/...` routes are missing
- auth/session behavior looks wrong

## Breakpoint 5: Context Mining

- File: `extractor.py`
- Function: `extract_context_signals()`

This stage builds:

- CORS observations
- errors
- auth bootstrap probes
- telemetry endpoints
- host roles
- third-party and reference hosts
- frontend routes
- hash routes
- API-like paths
- provenance hints

Inspect here when:

- routes and APIs are mixed
- telemetry is polluting first-party intelligence
- host roles are flat or wrong
- bootstrap/session probes are lost

## Breakpoint 6: Scoring

- File: `scorer.py`
- Function: `score_and_tier()`

This stage determines:

- Tier 1
- Tier 2
- Tier 3

Inspect here when:

- high-value config endpoints are under-ranked
- auth-related endpoints fall too low
- generic list/count/update traffic is over-promoted

## Breakpoint 7: Full Report Writing

- File: `output.py`
- Functions:
  - `_write_text_outputs()`
  - `_render_endpoints_txt()`
  - `_render_tokens_txt()`
  - `_render_cookies_txt()`
  - `_render_cors_txt()`
  - `_render_cors_full_txt()`
  - `_render_errors_txt()`
  - `_render_third_party_txt()`
  - `_render_discovery_txt()`

Outputs:

- `subdomains.txt`
- `endpoints.txt`
- `tokens.txt`
- `cookies.txt`
- `cors.txt`
- `cors_full.txt`
- `errors.txt`
- `third_party.txt`
- `discovery.txt`

Inspect here when:

- wording is misleading
- categories are mixed
- compact reports feel noisy
- full and compact outputs disagree

## Breakpoint 8: Important Layer Writing

- File: `output.py`
- Functions:
  - `_write_important_outputs()`
  - `_render_important_findings()`
  - `_render_important_tokens()`
  - `_render_important_emails()`
  - `_render_important_endpoints()`
  - `_render_important_auth_clues()`
  - `_render_important_response_data()`
  - `_render_follow_up_pointers()`

Outputs with `--imp`:

- `00_important_findings.txt`
- `01_high_value_tokens.txt`
- `02_emails_and_accounts.txt`
- `03_high_value_endpoints.txt`
- `04_auth_and_session_clues.txt`
- `05_high_value_response_data.txt`
- `06_follow_up_pointers.txt`

Output with `--imp-d`:

- `important_dump.txt`

Inspect here when:

- important summaries are too noisy
- duplicates leak into the shortlist
- low-value telemetry/captcha items appear without opt-in flags
- the important layer stops being a true operator shortlist

## Breakpoint 9: JSON Export

- File: `output.py`
- Function: `_write_json_outputs()`

Outputs with `--json`:

- `raw/core_attack_surface.json`
- `raw/context_signals.json`
- `raw/evidence_index.json`

Inspect here when:

- raw and text outputs diverge
- a field exists in extraction but disappears in JSON

## Best Debugging Order On A Real HAR

When tuning against a real capture like `capture.har`, the most productive sequence is:

1. `parser.py:parse_har_file()`
2. `extractor.py:extract_auth_artifacts()`
3. `extractor.py:extract_endpoints()`
4. `extractor.py:extract_context_signals()`
5. `scorer.py:score_and_tier()`
6. `output.py:_render_endpoints_txt()`
7. `output.py:_render_important_*()`

## Validation

Recommended validation loop:

```bash
python main.py --har capture.har --json --imp
python main.py --har capture.har --imp-d
python self_check.py
```

The main quality target is not just “parses successfully”.

The real target is:

- useful first-party API visibility
- meaningful auth/session modeling
- less telemetry noise
- strong config/bootstrap surfacing
- readable operator-focused output
