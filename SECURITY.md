# Security Policy

HARVESTR is a defensive and research-oriented CLI for analyzing HAR traffic.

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

Treat these as sensitive artifacts:

- `tokens.txt`
- `cookies.txt`
- `discovery.txt`
- `important/*`
- `raw/*.json`

Do not upload them publicly unless sanitized.
