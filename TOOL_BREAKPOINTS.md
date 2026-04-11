# HARVESTR Breakpoints

## Purpose

This document explains the main processing stages inside HARVESTR, what each stage is responsible for, and where to pause when debugging or extending the tool.

## End-to-End Flow

1. CLI receives a `.har` file
2. input path is validated
3. HAR entries are normalized
4. auth and recon artifacts are extracted
5. endpoints are aggregated and enriched
6. GraphQL operations are isolated
7. context signals are mined
8. endpoints are scored into tiers
9. compact JSON reports are written

## Breakpoint 1: CLI Entry

- File: `main.py`
- Functions:
  - `build_argument_parser()`
  - `validate_har_path()`
  - `main()`

Use this breakpoint when:

- the tool does not start
- argument parsing is wrong
- the HAR path is not being accepted

## Breakpoint 2: HAR Parsing

- File: `parser.py`
- Function: `parse_har_file()`

This stage:

- loads the HAR JSON
- iterates over `log.entries`
- extracts headers, query parameters, request bodies, response bodies, cookies, redirects, and content types

Useful sub-breakpoints:

- `_extract_header_map()`
- `_extract_request_body_details()`
- `_extract_response_body_text()`
- `_extract_cookie_names()`
- `_extract_set_cookie_names()`

Use this breakpoint when:

- bodies are missing
- cookies are incomplete
- query params are not showing up
- malformed HAR structures behave unexpectedly

## Breakpoint 3: Auth Artifact Extraction

- File: `extractor.py`
- Function: `extract_auth_artifacts()`

This stage gathers:

- auth headers
- bearer tokens
- JWTs
- cookies
- CSRF-related values
- session identifiers
- generic secret-like values

Use this breakpoint when:

- tokens are not detected
- auth looks under-reported
- masking logic needs review

## Breakpoint 4: Endpoint Aggregation

- File: `extractor.py`
- Function: `extract_endpoints()`

This stage groups repeated traffic into stable endpoint records keyed by:

- HTTP method
- host
- path

It also enriches each endpoint with:

- statuses
- content types
- params
- cookies
- flags
- categories
- response indicators
- auth behavior

Use this breakpoint when:

- endpoints are duplicated
- endpoints are merged incorrectly
- authentication state is misclassified
- category labels look wrong

## Breakpoint 5: GraphQL Extraction

- File: `extractor.py`
- Function: `extract_graphql()`

This stage extracts:

- GraphQL operation names
- operation types
- field hints
- introspection indicators

Use this breakpoint when:

- GraphQL traffic is missed
- operation naming is wrong
- field hints are incomplete

## Breakpoint 6: Context Mining

- File: `extractor.py`
- Function: `extract_context_signals()`

This stage mines:

- redirects
- CORS findings
- errors
- storage links
- third-party hosts
- config-like routes
- route hints
- discovered API-like paths
- discovered subdomains

Use this breakpoint when:

- discovery hints are too noisy
- useful URLs are missing
- third-party host detection looks wrong

## Breakpoint 7: Scoring

- File: `scorer.py`
- Function: `score_and_tier()`

This stage sorts endpoints into:

- Tier 1: highest priority
- Tier 2: useful follow-up
- Tier 3: low-priority evidence

Useful scoring sub-breakpoints:

- `_matches_tier1()`
- `_matches_tier2()`

Use this breakpoint when:

- important routes are not promoted
- low-value routes are over-promoted
- auth-sensitive endpoints land in the wrong tier

## Breakpoint 8: Output Writing

- File: `output.py`
- Function: `write_output()`

This stage compacts internal structures into three analyst-facing reports:

1. `core_attack_surface.json`
2. `context_signals.json`
3. `evidence_index.json`

Use this breakpoint when:

- fields disappear in final output
- auth buckets look incomplete
- summary counts do not match expectations

## Best Debugging Entry Points

- `main.py:main()`
- `parser.py:parse_har_file()`
- `extractor.py:extract_auth_artifacts()`
- `extractor.py:extract_endpoints()`
- `extractor.py:extract_graphql()`
- `extractor.py:extract_context_signals()`
- `scorer.py:score_and_tier()`
- `output.py:write_output()`

## Bottom Line

If you are debugging HARVESTR in a real-world capture, the highest-value checkpoints are usually:

- cookie parsing
- auth detection
- endpoint aggregation
- score-to-report consistency
