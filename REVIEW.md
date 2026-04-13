# HARVESTR Review

## Current Assessment

HARVESTR is now a credible operator-focused HAR recon utility with a practical separation between:

- full-detail reports
- compact summaries
- important-only pentest/recon outputs
- optional raw JSON exports

The project has moved beyond simple parsing and now models:

- first-party vs external traffic
- auth/session material
- config/bootstrap response clues
- route and provenance hints
- vendor roles and telemetry separation

## Major Strengths

- strong first-party endpoint extraction on real `/api_v2/...` traffic
- improved token and cookie taxonomy
- better host-role and vendor classification
- compact plus full CORS output modes
- important-only operator summaries with `--imp` and `--imp-d`
- HAR-name-based output folders for cleaner repeated use

## Main Remaining Risks

### Medium

1. Status-behavior correlation is still heuristic
   - `Statuses Seen: 200, 401` style modeling only appears when the capture contains enough matching evidence.
   - Real-world auth/bootstrap flow correlation can still be improved.

2. Discovery and third-party classification remain heuristic-heavy
   - The current model is useful, but some edge cases will always depend on capture quality and app-specific patterns.

3. Important-layer curation still depends on rule quality
   - The shortlist is much stricter now, but future changes should keep validating against noisy real HARs to avoid drift.

### Low

4. `extractor.py` and `output.py` remain large modules
   - They are still readable, but long-term maintainability would benefit from splitting by concern.

## Recommended Next Steps

1. Improve success/failure behavior correlation for the same endpoint family.
2. Add more regression fixtures for noisy real-world HAR patterns.
3. Expand host-role coverage for long-tail vendors.
4. Keep refining important-layer grouping so it stays compact under larger captures.

## Bottom Line

HARVESTR is now good enough to be genuinely useful on large real captures, especially when used with:

- full reports for deep review
- `--imp` for shortlist triage
- `--imp-d` for single-file operator handoff

The next quality jump is not a redesign. It is continued real-HAR validation plus tighter regression protection.
