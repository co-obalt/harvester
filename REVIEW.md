# HARVESTR Validation and Roadmap

## Public browser validation

A fresh Chrome HAR recorded the MDN home page and Set-Cookie documentation. The raw capture stays local. All 149 request entries were accounted for, and each normalized entry matched its source method, status, HTTP origin, and path after the tool's display normalization. HARVESTR classified 2 documents, 57 scripts, 83 assets, 2 API or data requests, and 5 other requests. It showed 145 requests to MDN and 4 to Mozilla's telemetry intake origin, which is now recognized by the local catalog. [Mozilla HTTP edge specification](https://mozilla.github.io/data-docs/concepts/pipeline/http_edge_spec.html)

The capture contained 147 referrer-based references and 2 HAR page group references. The map can explain those links as recorded context. The capture contained zero major findings and zero review findings, with no usable Set-Cookie header evidence. That result applies to the recorded public browsing flow. [MDN home](https://developer.mozilla.org/en-US/) · [Set-Cookie documentation](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)

The same public capture is also useful for verifying an empty evidence export with capture coverage intact. Use controlled captures with repeated observations to verify grouping, severity, stable request references, and redacted output.

## Flow Diff validation

- Two Chrome captures from a controlled browser workflow recorded distinct operations at the same `POST /graphql` URL. Their HTTP statuses all stayed at 200. The map showed the added and before-only operations separately. The inspector showed the changed profile fields, GraphQL document, and session cookie flags, and the original JSON matched both source entries.
- Fresh Chrome captures of the MDN `Accept` and `Content-Type` documentation contained 84 and 81 requests respectively. Flow Diff showed the second document as added, and its evidence opened the exact original entry. [Accept](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Accept) · [Content-Type](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Type)
- The Python and JavaScript checks cover operation selection, GraphQL batches, missing evidence, changes to response fields, and graph-to-entry references.

## What will save the most review time

| Priority | Improvement | Manual work it replaces |
| --- | --- | --- |
| Shipped | Group repeated findings and keep each original HAR entry | Reading many copies of the same finding across browser retries, redirects, or captures |
| Shipped | Export aliased evidence with rule, source entry, confidence, and remediation | Rewriting the same evidence and explaining why a finding was flagged |
| Shipped | Compare two flows by route and GraphQL operation, with status, JSON field, and cookie flag changes backed by both captures | Manually lining up HARs after a release, session change, or role switch |
| 2 | Group reflected origins and credentialed CORS observations by route, with sample headers and clear uncertainty | Comparing large pages of raw CORS headers and figuring out which responses deserve review |
| 3 | Correlate security headers and browser cookies with exact response context, including static assets, redirects, sign-in responses, and API responses | Hunting through unrelated requests for headers that actually belong to the affected flow |
| 4 | Classify sensitive response fields with context and show deduplicated counts, field names, and source entries | Searching large responses for sensitive fields while screening out public configuration and sample data |
| 5 | Add coverage diagnostics for stripped headers, unavailable bodies, missing initiators, failed loads, and role coverage | Spending time reviewing empty results without knowing what the capture contained |
| 6 | Add a request timeline and repeatable import profiles for login, bootstrap, refresh, logout, and integration traffic | Reconstructing the sequence of requests behind a single operation |

The next priority is grouping credentialed CORS observations by route and keeping the exact response headers and capture coverage beside each group.

## Acceptance criteria

- Every finding links to the original capture and zero-based request entry.
- Name-based signals and observed configuration are distinguished in the output.
- Missing capture data appears as unavailable coverage.
- Reports meant for sharing omit credential values and raw request bodies.
- Real browser captures and controlled positive and negative fixtures test every new rule.
