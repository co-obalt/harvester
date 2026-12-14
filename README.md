# HARVESTR

HARVESTR turns browser HTTP Archive (HAR) files into an interactive traffic map and terminal reports. Use it to understand the routes, origins, and dependencies captured during a workflow, then open the original HAR entry behind a finding.

## Install and start

Run commands from the project directory with Python 3.11 or newer. HARVESTR uses the Python standard library and requires no package installation.

```powershell
python --version
python main.py --gui
```

On Windows, double-click [Launch HARVESTR.cmd](<Launch HARVESTR.cmd>). The launcher prints the current address and opens the browser. Keep the launcher or terminal open while you use the app. Each launch normally uses a new address on `127.0.0.1`.

To check the CLI with the included sample:

```powershell
python main.py --har _smoke_test.har --json --imp
```

## Record a HAR

1. Open DevTools → **Network** before starting the workflow. Clear older traffic and enable **Preserve log** if you expect navigations or redirects.
2. Record the workflow you want to review. Make separate captures for guest, signed-in, or other roles when their requests need to be compared.
3. Export the network log as a HAR. Start with a sanitized export for traffic mapping. For session-cookie or authorization checks, use a capture that retains the relevant headers and keep the file local. Chrome's sanitized export omits fields such as `Cookie`, `Set-Cookie`, and `Authorization`. [Chrome HAR export guide](https://developer.chrome.com/docs/devtools/network/reference#save-all-network-requests-to-a-har-file)
4. Keep the HAR and generated artifacts with your local project or assessment files. Review exports before sharing. [Security policy](SECURITY.md)

## GUI workflow

1. Start the workspace and use **Open HAR** to import one or more files, up to 64 MiB each. The first real import replaces the bundled demo. Captures and labels live in the browser tab for that session.
2. Start with **Reports → Major findings**. Findings with the same rule, priority, origin, method, displayed route, subject, and variant share a group. Open a group and select any **HAR entry** to inspect that occurrence. Use **Finding details** for its confidence and proposed fix. **Review findings** includes cookie flags and other context-dependent observations. **Repeated findings only** filters groups with more than one occurrence in the selected capture scope.
3. Use **Grouped overview** for a busy capture or **Request detail** to see individual methods and routes. Drag to pan, scroll to zoom, click **Fit** to recenter, or use the minimap to jump.
4. Click a node or connection. The right inspector explains why it appears, displays its traffic references, and links to the zero-based entry in the original HAR. Pin it to keep it open. The single copy icon beside the heading copies the explanation and displayed fields.
5. Use **Capture scope** to switch between recordings or view them together. Rename recordings under **Reports → Capture coverage** to make the comparison easier to read.
6. Use **Map lens** to focus on cross-origin traffic, requests without a recorded initiator or referrer, extension activity, major findings, or routes seen in just one capture. Resource type and search can narrow any lens. Enable **Report links** for other report categories on the map.
7. Open **Reports → Export redacted evidence** for the current capture scope, or choose **Export this group** inside a finding. Review counts and the local capture alias mapping, then download the JSON. The alias mapping with original names stays in the inspector.

The map shows documents, scripts, APIs, GraphQL, assets, redirects, hosts, browser extensions, and server IPs when those fields are available. Solid and dashed lines distinguish recorded activity from references. A referrer gives context about the referring page. A HAR page group gives navigation context. An IP recorded in the HAR can belong to a proxy or CDN.

The [local service catalog](gui/service-catalog.json) explains recognized services and known URL patterns. Unrecognized origins are explained using their observed requests. The GUI processes imports through the local HARVESTR server and uses no external AI API.

### Compare captures with Flow Diff

1. Record and import two HARs from the same application. Repeat the same workflow for a release comparison, or capture the relevant steps in two roles to compare their observed traffic.
2. Open **Flow Diff**, choose **Before** and **After**, then select **Compare captures**. Use **Map view** to switch between the combined map and either capture. Choose **All traffic** under **Show** to include unchanged routes. Use search to find a host, route, or GraphQL operation by name.
3. Select any labeled node or comparison row. The inspector shows before and after HTTP statuses, JSON field paths, GraphQL document fingerprints, or cookie flags when those observations changed. Select a request from either side, then **View original HAR entry** to read its original JSON in the browser. The original entry may include credentials. Use **Reports → Export redacted evidence** to share grouped findings.

Flow Diff matches the recorded origin, method, and displayed path. It separates GraphQL operations by name, an anonymous document fingerprint, or an observed persisted query identifier. An HTTP batch can appear as multiple operation nodes with the same original entry number. Operation name matching is case-sensitive. A changed anonymous document has a different fingerprint and can appear as separate before-only and added operations.

**Added** and **Only before** describe what each capture contains. A changed status or newly observed field can guide a release or role review. Access rules and exploitability require separate evidence. **Evidence limits** explains missing bodies, uncertain operation identity, and absent `Set-Cookie` records. Cookie flag comparison uses recorded `Set-Cookie` headers for the same name, domain, and path.

## CLI workflow

```powershell
python main.py --har "C:\captures\guest.har"
python main.py --har "C:\captures\guest.har" --json --imp
python main.py --har "C:\captures\guest.har" --export-evidence
python main.py --har "C:\captures\signed-in.har" --imp-d --session-cookie app_session
python main.py --gui --session-cookie app_session
```

| Option | Behavior |
| --- | --- |
| `--har FILE` | Analyze one HAR and write reports next to it |
| `--gui` | Start the browser workspace |
| `--json` | Add JSON reports under `raw/` |
| `--export-evidence` | Write a shareable `evidence_packet.json` for one HAR. Works independently of `--json` |
| `--imp` | Write curated review reports under `important/` |
| `--imp-d` | Write one combined report under `important/`. Takes precedence when combined with `--imp` |
| `--imp-include-telemetry` | Include telemetry in the curated reports |
| `--imp-include-captcha` | Include captcha and security bootstrap observations in the curated reports |
| `--session-cookie NAME` | Check this exact name alongside likely session cookies. Repeat for multiple names |
| `--help` | Show usage and supported flags |

A capture named `guest.har` writes to `guest_output/`. Running the tool again updates reports in that folder. Optional exports from previous runs can be removed when their flags are omitted, so keep other files outside the generated directories.

| Report | Use it for |
| --- | --- |
| `security_findings.txt` | Grouped major and review findings, each occurrence's HAR entry, confidence, and fixes |
| `evidence_packet.json` | Explicit redacted export with capture, origin, and route aliases and per-occurrence references |
| `cookie_audit.txt` | Session cookie issuance, flag findings, and capture coverage |
| `endpoints.txt`, `subdomains.txt`, `third_party.txt` | Observed API routes, hosts, and external service context |
| `cors.txt`, `cors_full.txt`, `errors.txt` | Cross-origin response headers, errors, and startup observations |
| `discovery.txt` | Navigation, JavaScript, API path clues, and source hints |
| `tokens.txt`, `cookies.txt` | Local review of authentication artifacts and cookie inventory |
| `important/` | Prioritized operator summaries when requested |
| `raw/` | Machine-readable surface and context, evidence index, cookie audit, and security findings when requested |

## How to read findings

| Classification | Examples and evidence |
| --- | --- |
| **Major** | A credential-like value in a specifically credential-named URL parameter, Basic or Bearer authorization observed over cleartext, a configured session cookie observed over cleartext, or a structurally recognized private-key block in a response |
| **Review** | A likely session cookie issued without `Secure` or `HttpOnly`, `SameSite=None` without `Secure`, or a session-like cookie observed over cleartext based on a name heuristic |
| **Traffic observations** | CORS headers, response status, endpoint review tiers, script references, and response field names. Use those clues to decide where to inspect next |

Major is an evidence-priority label. The confidence describes how directly the capture supports the observation. For example, an explicitly credential-named query value earns attention while its validity and TTL still need review. A cookie flag finding shows the captured configuration and its likely consequence. Cookie classification can be inferred from a name or supplied explicitly with `--session-cookie`. [OWASP session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

Use `evidence_packet.json` for sharing. It retains the rule, priority, confidence, standard HTTP method, HTTP status, and original zero-based HAR index. Capture names, hosts, and paths are replaced with aliases. Other details, including cookie and parameter names, raw headers, query strings, bodies, timestamps, and credentials, are omitted. Local security reports keep display routes, subjects, and origins for investigation. Legacy authentication, discovery, important, and raw recon exports can contain sensitive values.

HARVESTR analyzes captured evidence offline. It does not replay requests or verify whether a credential is valid. Route comparison uses the recorded method, origin, and displayed path, which may group dynamic IDs together. An endpoint missing from a recording may be outside the recorded workflow. Server internals, unseen routes, and authorization rules require other evidence.

## Development and roadmap

```powershell
python self_check.py
node flow_diff_check.mjs
```

The JavaScript check was run with Node.js 24. The GUI runs in the browser with no Node.js dependency.

- [Validation and improvement roadmap](REVIEW.md)
- [Contributing](CONTRIBUTING.md)
- [Pipeline and debugging reference](TOOL_BREAKPOINTS.md)
- [Security policy](SECURITY.md)

HARVESTR is released under the [MIT License](LICENSE).
