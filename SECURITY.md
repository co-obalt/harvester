# Security Policy

HARVESTR is a defensive CLI and local browser workspace for analyzing recorded HAR traffic. The GUI sends captures to the loopback process. Treat source HARs as sensitive, especially captures that include sign-in activity.

Because HAR files can contain live secrets, security handling matters at both the parser level and the documentation level.

## In Scope

Please report issues such as:

- unsafe handling of live secrets in generated output
- path traversal or unsafe file-writing behavior
- denial-of-service behavior from malformed HAR input
- parser flaws that could leak unintended data
- report-generation bugs that expose more than the user asked for

## Not For Public Issues

Do not post these publicly:

- real bearer tokens
- real session cookies
- real customer HAR files
- generated output from active targets
- sensitive pentest details from ongoing engagements

## Reporting

Please use GitHub security reporting or another private contact path controlled by the maintainer.

Include:

- impact summary
- affected commit or version
- reproduction steps
- sanitized sample
- expected vs actual behavior

## Operator Reminder

If you use HARVESTR on a real HAR captured with sensitive data included, generated outputs may also contain sensitive material by design.

Use the explicit redacted evidence export for sharing. Its allowlist keeps rule text, anonymous capture, origin and route aliases, standard request methods, status codes, confidence, and HAR entry numbers. Local security reports and inspector copies can contain private hostnames, cookie or parameter names, displayed routes, and capture filenames.

Treat these as sensitive artifacts:

- `tokens.txt`
- `cookies.txt`
- `discovery.txt`
- `important/*`
- `raw/*.json`

Do not upload them publicly unless sanitized.
