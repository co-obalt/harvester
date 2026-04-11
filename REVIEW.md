# HARVESTR Professional Review

## Executive Summary

HARVESTR is a strong, analyst-friendly Python recon utility with a clear pipeline:

`HAR -> parsed entries -> extracted intelligence -> scored tiers -> compact reports`

The overall design is good. The modules are separated cleanly, the extractor is useful in real recon workflows, and the output format is clearly built for practical triage rather than raw data dumping.

The biggest opportunity is reliability hardening, not redesign. A few parsing and classification edge cases should be tightened, and the next major quality step is adding regression tests.

## Overall Assessment

- architecture: strong
- practicality: strong
- readability: strong
- edge-case resilience: medium
- test visibility: low
- open-source readiness: strong after the current documentation pass

## Major Strengths

- Clear separation between parsing, extraction, scoring, and output.
- Good analyst-facing compact output strategy.
- Useful treatment of GraphQL, route hints, and context signals.
- Secret masking is handled with care in report output.
- The tool already feels purposeful for pentesting and appsec workflows.

## Key Findings

### High Severity

1. Session cookie detection misses common real-world names
   - Reference: `extractor.py:14-17`, `extractor.py:688-697`
   - The current session matcher does not cover names such as `sessionid`, which can cause cookie-based authenticated traffic to be under-classified.

2. `Set-Cookie` fallback parsing is fragile around comma-bearing `Expires=` values
   - Reference: `parser.py:234-266`
   - Combined cookie headers can lose later cookies because commas are used both as separators and inside expiry timestamps.

### Medium Severity

3. Auth endpoint export is narrower than the detection logic
   - Reference: `output.py:188-197`, `output.py:340-380`
   - The main attack-surface output builds the auth bucket only from Tier 1 data, which can under-report valid auth-related routes.

4. Heuristic-heavy logic needs regression protection
   - Reference: repository-wide
   - The extraction layer is valuable, but without tests, heuristic improvements can unintentionally introduce regressions.

### Low Severity

5. `extractor.py` is growing into a multi-domain module
   - The file is still understandable, but splitting it later by concern would improve long-term maintainability.

## Recommended Next Steps

1. Expand session cookie matching.
2. Harden `Set-Cookie` parsing.
3. Broaden auth endpoint reporting logic.
4. Add parser and scorer regression tests.
5. Consider future extractor modularization.

## Final Verdict

HARVESTR already has a solid core and a clear audience. It is credible as an open-source recon utility now, and it will become much more robust once parser edge cases and automated tests are added.
