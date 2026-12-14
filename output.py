
"""Write HARVESTR results to text files by default and optional JSON files."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

from evidence import packet_for_review


def _as_list(value: object) -> list[object]:
    if isinstance(value, list):
        return value
    return []


def _as_dict(value: object) -> dict[str, object]:
    if isinstance(value, dict):
        return value
    return {}


def _as_str_list(value: object) -> list[str]:
    return [str(item) for item in _as_list(value) if str(item)]


def _dedupe_preserve_order(values: list[str]) -> list[str]:
    seen: set[str] = set()
    deduped: list[str] = []
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        deduped.append(value)
    return deduped


def _count_unique_auth_artifacts(auth_artifacts: object) -> int:
    artifact_map = _as_dict(auth_artifacts)
    combined: set[str] = set()
    token_findings = [
        _as_dict(item)
        for item in _as_list(artifact_map.get("token_findings", []))
        if isinstance(item, dict) and str(_as_dict(item).get("value", "")).strip()
    ]
    if token_findings:
        for finding in token_findings:
            combined.add(
                f"{str(finding.get('artifact_label', 'artifact'))}:{str(finding.get('value', ''))}"
            )
        for value in _as_str_list(artifact_map.get("csrf_tokens", [])):
            combined.add(f"csrf:{value}")
        for value in _as_str_list(artifact_map.get("session_identifiers", [])):
            combined.add(f"session-id:{value}")
        return len(combined)
    for key in (
        "bearer_tokens",
        "jwts",
        "csrf_tokens",
        "api_key_like_values",
        "session_identifiers",
        "session_token_like_values",
        "csrf_like_values",
        "generic_secret_like_values",
    ):
        for value in _as_list(artifact_map.get(key, [])):
            combined.add(str(value))
    return len(combined)


def _flatten_unique_entry_indexes(endpoints: object) -> list[int]:
    seen: set[int] = set()
    flattened: list[int] = []
    for endpoint in _as_list(endpoints):
        if not isinstance(endpoint, dict):
            continue
        for entry_index in _as_list(endpoint.get("entry_indexes", [])):
            if isinstance(entry_index, int) and entry_index not in seen:
                seen.add(entry_index)
                flattened.append(entry_index)
    return flattened


def _build_summary(scored_data: dict[str, object]) -> dict[str, int]:
    tier1 = _as_list(scored_data.get("tier1", []))
    tier2 = _as_list(scored_data.get("tier2", []))
    tier3 = _as_list(scored_data.get("tier3", []))
    auth_artifacts = _as_dict(scored_data.get("auth_artifacts", {}))
    graphql_ops = _as_list(scored_data.get("graphql_ops", []))
    context_signals = _as_dict(scored_data.get("context_signals", {}))
    scorer_summary = _as_dict(scored_data.get("summary", {}))
    summary = {
        "total_tier1": len(tier1),
        "total_tier2": len(tier2),
        "total_tier3": len(tier3),
        "total_endpoints": len(tier1) + len(tier2) + len(tier3),
        "total_auth_artifacts": _count_unique_auth_artifacts(auth_artifacts),
        "total_graphql_ops": len(graphql_ops),
        "total_redirects": len(_as_list(context_signals.get("redirects", []))),
        "total_cors_findings": len(_as_list(context_signals.get("cors", []))),
        "total_errors": len(_as_list(context_signals.get("errors", []))),
        "total_third_party_hosts": len(_as_list(context_signals.get("third_party_hosts", []))),
    }
    if isinstance(scorer_summary.get("total_endpoints"), int):
        summary["total_endpoints"] = int(scorer_summary["total_endpoints"])
    return summary


def _write_text_file(file_path: Path, content: str) -> None:
    file_path.write_text(content.rstrip() + "\n", encoding="utf-8")


def _write_json_file(file_path: Path, data: object) -> None:
    file_path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _render_security_review(report: dict[str, object]) -> str:
    lines = ["HARVESTR Security Findings", "",
             f"HAR entries checked: {report['entries_checked']}",
             f"Major findings: {report['major_count']}",
             f"Review findings: {report['review_count']}",
             f"Finding groups: {len(_as_list(report['groups']))}",
             f"Cookie coverage: {str(report['cookie_status']).replace('_', ' ')}", "",
             "Priority reflects recorded evidence and review urgency. Impact depends on context."]
    findings = _as_list(report["findings"])
    groups = [_as_dict(group) for group in _as_list(report["groups"])]
    for priority in ("major", "review"):
        lines.extend(["", priority.upper(), ""])
        prioritized = [group for group in groups if group["priority"] == priority]
        if not prioritized:
            lines.append("No matching evidence observed.")
        for group in prioritized:
            indexes = _as_list(group["occurrence_indexes"])
            lines.extend([
                str(group["title"]),
                f"  Route: {group['method']} {group['path']} · {group['origin']}",
                f"  Subject: {group['subject']} · Occurrences: {len(indexes)}",
            ])
            for index in indexes:
                item = _as_dict(findings[index])
                lines.append(f"  Evidence: HAR entry #{item['entry_index']} (zero-based) · Confidence: {item['confidence']}")
            first = _as_dict(findings[indexes[0]])
            lines.extend([f"  Observation: {first['observation']}", f"  Recommended action: {first['remediation']}", ""])
    return "\n".join(lines)


def _render_cookie_audit(audit: dict[str, object]) -> str:
    findings = _as_list(audit["findings"])
    counts = Counter(_as_dict(item).get("rule_id") for item in findings)
    lines = [
        "Session Cookie Audit",
        "",
        f"Set-Cookie records inspected: {audit['set_cookie_headers_inspected']}",
        f"Set-Cookie records skipped (malformed or combined): {audit['set_cookie_headers_skipped']}",
        f"Session cookies checked: {audit['session_cookies_checked']}",
        f"Missing Secure findings: {counts['session-cookie-missing-secure']}",
        f"Missing HttpOnly findings: {counts['session-cookie-missing-httponly']}",
    ]
    if audit["status"] == "no_set_cookie_evidence":
        lines.extend(["", "No usable response Set-Cookie headers were captured. The checks could not be evaluated."])
    elif audit["status"] == "no_session_cookies_observed":
        lines.extend(["", "No session-cookie issuance matched the rule. Use --session-cookie for custom names."])
    elif not findings:
        lines.extend(["", "All checked session-cookie issuances included Secure and HttpOnly."])

    for item in findings:
        finding = _as_dict(item)
        evidence = _as_dict(finding["evidence"])
        identification = "configured name" if finding["session_identification"] == "configured_name" else "inferred from name"
        lines.extend(
            [
                "",
                str(finding["title"]),
                f"  Cookie: {finding['cookie_name']} ({identification})",
                f"  Origin: {evidence['origin']}",
                f"  Evidence: response Set-Cookie in HAR entry {evidence['entry_index']} (zero-based)",
                f"  Observation: {evidence.get('observation', finding['title'])}",
                f"  Fix: {finding['remediation']}",
            ]
        )
    return "\n".join(lines)


def _render_simple_section(title: str, values: list[str]) -> str:
    lines = [title, ""]
    if not values:
        lines.append("None found.")
    else:
        lines.extend(values)
    return "\n".join(lines)


def _full_value(value: str) -> str:
    if not value:
        return "[not available]"
    return value


def _looks_like_host(value: str) -> bool:
    cleaned = value.strip().strip("\\/")
    if not cleaned or "." not in cleaned or "/" in cleaned:
        return False
    labels = [label for label in cleaned.split(".") if label]
    if len(labels) < 2:
        return False
    if any(label.startswith("-") or label.endswith("-") for label in labels):
        return False
    if not labels[0][0].isalnum():
        return False
    noisy_labels = {
        "object",
        "promise",
        "window",
        "math",
        "captcha",
        "login",
        "success",
        "init",
        "call",
        "done",
        "value",
        "throw",
        "apply",
        "next",
        "pow",
        "referer",
        "version",
        "ico",
        "html",
    }
    if any(label in noisy_labels for label in labels):
        return False
    if labels[-1] in {"json", "js", "css", "png", "jpg", "jpeg", "gif", "svg", "map", "woff", "woff2"}:
        return False
    if len(labels[-1]) > 8:
        return False
    return labels[-1].isalpha() and len(labels[-1]) >= 2


def _all_endpoints(scored_data: dict[str, object]) -> list[dict[str, object]]:
    endpoints: list[dict[str, object]] = []
    for key in ("tier1", "tier2", "tier3"):
        endpoints.extend([item for item in _as_list(scored_data.get(key, [])) if isinstance(item, dict)])
    return endpoints


def _endpoint_sort_key(endpoint: dict[str, object]) -> tuple[str, str, str]:
    return (
        str(endpoint.get("host", "")),
        str(endpoint.get("path", "")),
        str(endpoint.get("method", "")),
    )


def _is_static_asset_path(path: str) -> bool:
    lowered = path.lower().split("?", 1)[0]
    return lowered.endswith((".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".map", ".wav", ".mp3", ".json"))


def _is_telemetry_path(path: str) -> bool:
    lowered = path.lower()
    return any(token in lowered for token in ("/record/", "/track/", "/engage/", "/pageview", "/v2/events", "/g/collect", "/rmkt/collect/", "/ccm/collect", "/pagead/"))


def _meaningful_route(route: str) -> bool:
    lowered = route.lower()
    if not lowered or _is_telemetry_path(lowered) or _is_static_asset_path(lowered) or lowered.endswith(".html"):
        return False
    if lowered.startswith(("/gsi/", "/link/get-cookie", "/checksiteconfig", "/json/", "/ccm/", "/pagead/", "/v3/")):
        return False
    stopwords = {"html", "body", "head", "div", "script", "style", "text", "url", "title", "root"}
    parts = [part for part in lowered.strip("#/").split("/") if part]
    if not parts:
        return False
    if len(parts) == 1 and parts[0] in stopwords:
        return False
    if all(part in stopwords for part in parts):
        return False
    if any("`" in part or "return" in part or ".test" in part for part in parts):
        return False
    if lowered.endswith("/g") or lowered.endswith("/i"):
        return False
    valid_singletons = {"auth", "docs", "help", "vdesk", "outbound", "inbox", "automation", "reports", "accounts", "members", "detail", "template", "account"}
    if len(parts) == 1:
        return parts[0] in valid_singletons
    return True


def _meaningful_hash_route(route: str) -> bool:
    lowered = route.lower()
    if not lowered.startswith("#/"):
        return False
    if any(token in lowered for token in ("warnings/", "polishing_svg", "runtime", "generatable", "app_entry", "message-", "ffffff", "bfbfbf")):
        return False
    return _meaningful_route(lowered[1:])


def _useful_interesting_url(url: str) -> bool:
    lowered = url.lower()
    if any(host in lowered for host in ("developer.mozilla.org", "github.com", "reactjs.org", "npms.io", "momentjs.com", "prosemirror.net", "www.w3.org", "ns.adobe.com", "fb.me", "j.mp")):
        return False
    if any(token in lowered for token in ("`", ")}return", ");return", "\\", "/blob/master/")):
        return False
    return True


def _is_api_export_candidate(path: str) -> bool:
    """Keep API export broad enough for real apps but avoid obvious frontend pages."""
    lowered = path.lower()
    if any(marker in lowered for marker in ("/api/", "/api_v1/", "/api_v2/", "/api_v3/", "/graphql", "/trpc/", "/rpc/")):
        return True
    if any(marker in lowered for marker in ("/v1/", "/v2/", "/v3/")):
        return True
    segments = [segment for segment in lowered.split("/") if segment]
    if not segments:
        return False
    first_segment = segments[0]
    if first_segment.startswith("api_v"):
        return True
    if first_segment in {"n", "m"} and len(segments) >= 2 and segments[1] in {"internal", "rpc", "auth"}:
        return True
    backendish_terms = {"internal", "oauth2", "oauth", "rpc", "trpc"}
    return any(segment in backendish_terms for segment in segments)


def _is_frontend_page_endpoint(endpoint: dict[str, object]) -> bool:
    path = str(endpoint.get("path", "")).strip()
    if not path:
        return False
    if _is_api_export_candidate(path) or _is_static_asset_path(path) or _is_telemetry_path(path):
        return False
    return True


def _token_importance_reason(finding: dict[str, object]) -> str:
    label = str(finding.get("artifact_label", ""))
    source_name = str(finding.get("source_name", ""))
    endpoint = str(finding.get("endpoint", ""))
    if label == "JWT-Bearing Session Cookie":
        return "first-party session/auth token observed in active app traffic"
    if label == "Third-Party Identity JWT":
        return "third-party identity assertion token observed in OAuth exchange flow"
    if label == "Publishable API Key":
        return "usable payment/API bootstrap material observed in live traffic"
    if label == "OAuth/Bootstrap Identifier":
        return "useful for mapping OAuth/bootstrap flow parameters"
    if label == "OAuth/Bootstrap Auxiliary Value":
        return "auxiliary bootstrap/OAuth state linked to a sign-in or widget flow"
    if label == "Telemetry/Replay Basic Auth":
        return "credentials used by telemetry/replay traffic; lower exploit value but useful for traffic modeling"
    if label == "Widget / Captcha Site Key":
        return "captcha/bootstrap identifier exposed to the client"
    if "google/oauth2" in endpoint:
        return "third-party identity assertion token observed in OAuth exchange flow"
    if source_name in {"accessToken", "signature"}:
        return "high-value bootstrap/config secret-like value"
    return "token or secret-like value worth operator review"


def _source_file_for_finding(name: str) -> str:
    if "." in name or "[" in name:
        return "discovery.txt -> HIGH-VALUE PARAMETERS"
    return "discovery.txt"


def _endpoint_importance_reason(endpoint: dict[str, object]) -> str:
    path = str(endpoint.get("path", "")).lower()
    indicators = _as_dict(endpoint.get("response_indicators", {}))
    if "high_value_config" in _as_str_list(endpoint.get("flags", [])):
        hints = _as_str_list(indicators.get("high_value_config_hints", []))[:5]
        return f"returns config/bootstrap metadata: {', '.join(hints)}" if hints else "returns high-value config/bootstrap metadata"
    if any(token in path for token in ("plg-user-info", "current_user", "getcurrent")):
        return "current-user or account bootstrap surface"
    if any(token in path for token in ("oauth2", "clientid", "isflogin", "logout")):
        return "auth/session flow discovery point"
    if any(token in path for token in ("projects", "persona", "shopify", "subscription", "ticket", "customer")):
        return "business/application surface with likely tenant, project, billing, or customer context"
    return "first-party application endpoint observed in live traffic"


def _important_token_findings(
    auth_artifacts: dict[str, object],
    *,
    include_telemetry: bool = False,
    include_captcha: bool = False,
) -> list[dict[str, object]]:
    findings = [_as_dict(item) for item in _as_list(auth_artifacts.get("token_findings", [])) if isinstance(item, dict)]
    important: list[dict[str, object]] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        artifact_label = str(finding.get("artifact_label", "")).strip()
        value = str(finding.get("value", "")).strip()
        source_name = str(finding.get("source_name", "")).strip().lower()
        if not value:
            continue
        include = artifact_label in {
            "JWT-Bearing Session Cookie",
            "Third-Party Identity JWT",
            "Publishable API Key",
            "OAuth/Bootstrap Identifier",
        }
        if artifact_label == "OAuth/Bootstrap Identifier" and source_name not in {"client_id", "clientid", "cas"}:
            include = False
        if artifact_label == "Secret/Token" and source_name in {"accesstoken", "signature"}:
            include = True
        if artifact_label == "Telemetry/Replay Basic Auth" and include_telemetry:
            include = True
        if artifact_label == "Widget / Captcha Site Key" and include_captcha:
            include = True
        if artifact_label == "OAuth/Bootstrap Auxiliary Value":
            include = False
        if not include:
            continue
        if source_name in {"countrycode", "country", "size", "page", "pagenum", "pid", "bs"}:
            continue
        key = (artifact_label, value)
        if key in seen:
            continue
        seen.add(key)
        important.append(finding)
    return important


def _important_email_account_findings(auth_artifacts: dict[str, object]) -> list[dict[str, object]]:
    findings = [_as_dict(item) for item in _as_list(auth_artifacts.get("parameter_findings", [])) if isinstance(item, dict)]
    important: list[dict[str, object]] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        name = str(finding.get("name", "")).lower()
        if not any(token in name for token in ("email", "account", "subscription", "customer", "support", "businesswebsite")):
            continue
        key = (name, str(finding.get("endpoint", "")))
        if key in seen:
            continue
        seen.add(key)
        important.append(finding)
    return important


def _important_email_groups(auth_artifacts: dict[str, object]) -> list[dict[str, object]]:
    grouped: dict[str, dict[str, object]] = {}
    for finding in _important_email_account_findings(auth_artifacts):
        endpoint = str(finding.get("endpoint", "")).strip() or "[unknown]"
        group = grouped.setdefault(endpoint, {"endpoint": endpoint, "fields": [], "values": {}})
        field_name = str(finding.get("name", "")).strip()
        if field_name and field_name not in _as_str_list(group.get("fields", [])):
            group["fields"] = _as_str_list(group.get("fields", [])) + [field_name]
        value = str(finding.get("value", "")).strip()
        if value and field_name:
            values = _as_dict(group.get("values", {}))
            values[field_name] = value
            group["values"] = values
    return list(grouped.values())


def _important_token_groups(
    auth_artifacts: dict[str, object],
    *,
    include_telemetry: bool = False,
    include_captcha: bool = False,
) -> list[dict[str, object]]:
    findings = _important_token_findings(
        auth_artifacts,
        include_telemetry=include_telemetry,
        include_captcha=include_captcha,
    )
    grouped: dict[str, dict[str, object]] = {}
    for finding in findings:
        label = str(finding.get("artifact_label", "")).strip()
        if label == "JWT-Bearing Session Cookie":
            group_key = "first_party_session_jwt"
        elif label == "Third-Party Identity JWT":
            group_key = "third_party_identity_jwt"
        elif label == "OAuth/Bootstrap Identifier":
            group_key = f"oauth_identifier:{str(finding.get('source_name', '')).strip().lower() or 'generic'}"
        elif label == "Publishable API Key":
            group_key = "publishable_api_key"
        else:
            group_key = f"{label}:{str(finding.get('source_name', '')).strip().lower()}"
        group = grouped.setdefault(
            group_key,
            {
                "label": label,
                "values": [],
                "source_names": [],
                "sources": [],
                "endpoints": [],
                "sample_finding": finding,
            },
        )
        value = str(finding.get("value", "")).strip()
        if value and value not in _as_str_list(group.get("values", [])):
            group["values"] = _as_str_list(group.get("values", [])) + [value]
        source_name = str(finding.get("source_name", "")).strip()
        if source_name and source_name not in _as_str_list(group.get("source_names", [])):
            group["source_names"] = _as_str_list(group.get("source_names", [])) + [source_name]
        original_source = str(finding.get("found_in", "")).strip()
        if original_source and original_source not in _as_str_list(group.get("sources", [])):
            group["sources"] = _as_str_list(group.get("sources", [])) + [original_source]
        endpoint = str(finding.get("endpoint", "")).strip()
        if endpoint and endpoint not in _as_str_list(group.get("endpoints", [])):
            group["endpoints"] = _as_str_list(group.get("endpoints", [])) + [endpoint]
    return list(grouped.values())


def _important_endpoints(endpoints: list[dict[str, object]]) -> list[dict[str, object]]:
    important: list[dict[str, object]] = []
    for endpoint in sorted(endpoints, key=_endpoint_sort_key):
        path = str(endpoint.get("path", "")).lower()
        if "high_value_config" in _as_str_list(endpoint.get("flags", [])):
            important.append(endpoint)
            continue
        if any(token in path for token in ("plg-user-info", "current_user", "getcurrent", "livechat/extern/conf", "builder/conversation/list", "plg/projects", "subscription/addpaymentmethod", "subscription/getcurrent", "google/oauth2", "google/clientid", "isflogin", "voice/outbound/twilio/token", "channel/shopify/list", "ticket/d/")):
            important.append(endpoint)
    return _dedupe_endpoint_list(important)


def _dedupe_endpoint_list(endpoints: list[dict[str, object]]) -> list[dict[str, object]]:
    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict[str, object]] = []
    for endpoint in endpoints:
        key = (str(endpoint.get("method", "")), str(endpoint.get("host", "")), str(endpoint.get("path", "")))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(endpoint)
    return deduped


def _important_response_findings(endpoints: list[dict[str, object]], auth_artifacts: dict[str, object]) -> list[dict[str, object]]:
    grouped: dict[str, dict[str, object]] = {}
    for endpoint in endpoints:
        indicators = _as_dict(endpoint.get("response_indicators", {}))
        fields = _as_str_list(indicators.get("high_value_config_hints", []))[:6]
        if not fields:
            continue
        path = str(endpoint.get("path", ""))
        group = grouped.setdefault(path, {"endpoint": path, "fields": [], "sources": [], "why": _endpoint_importance_reason(endpoint)})
        group["fields"] = _dedupe_preserve_order(_as_str_list(group.get("fields", [])) + fields)
        group["sources"] = _dedupe_preserve_order(_as_str_list(group.get("sources", [])) + ["endpoints.txt"])
    for finding in _important_email_account_findings(auth_artifacts):
        path = str(finding.get("endpoint", ""))
        group = grouped.setdefault(path, {"endpoint": path, "fields": [], "sources": [], "why": "endpoint exposes account/customer/user identifiers"})
        group["fields"] = _dedupe_preserve_order(_as_str_list(group.get("fields", [])) + [str(finding.get("name", ""))])
        group["sources"] = _dedupe_preserve_order(_as_str_list(group.get("sources", [])) + ["discovery.txt"])
    return list(grouped.values())[:20]


def _render_important_findings(
    scored_data: dict[str, object],
    *,
    include_telemetry: bool = False,
    include_captcha: bool = False,
) -> str:
    endpoints = _all_endpoints(scored_data)
    auth_artifacts = _as_dict(scored_data.get("auth_artifacts", {}))
    important_endpoints = _important_endpoints(endpoints)[:5]
    important_token_groups = _important_token_groups(
        auth_artifacts,
        include_telemetry=include_telemetry,
        include_captcha=include_captcha,
    )[:5]
    response_findings = _important_response_findings(endpoints, auth_artifacts)[:5]
    lines = ["=== IMPORTANT FINDINGS ===", ""]
    lines.append("[Top Business-Critical Endpoints]")
    lines.extend([f"{str(item.get('method', '')).upper()} {str(item.get('path', ''))} -> {_endpoint_importance_reason(item)}" for item in important_endpoints] or ["None found."])
    lines.extend(["", "[Top Auth / Session Findings]"])
    if important_token_groups:
        for group in important_token_groups:
            label = str(group.get("label", "Token"))
            values = _as_str_list(group.get("values", []))
            endpoints_seen = _as_str_list(group.get("endpoints", []))
            sample_finding = _as_dict(group.get("sample_finding", {}))
            if label == "JWT-Bearing Session Cookie":
                lines.append(f"{label}: {len(values)} distinct values observed -> {_token_importance_reason(sample_finding)}")
            elif label == "OAuth/Bootstrap Identifier":
                source_names = ", ".join(_as_str_list(group.get("source_names", []))) or "oauth identifiers"
                lines.append(f"{label}: {source_names} -> {_token_importance_reason(sample_finding)}")
            else:
                lines.append(f"{label}: {endpoints_seen[0] if endpoints_seen else '[unknown]'} -> {_token_importance_reason(sample_finding)}")
    else:
        lines.append("None found.")
    lines.extend(["", "[Top Exposed Identifiers / Response Clues]"])
    lines.extend([f"{str(item.get('endpoint', ''))}: {', '.join(_as_str_list(item.get('fields', []))[:4])}" for item in response_findings] or ["None found."])
    return "\n".join(lines)


def _render_important_tokens(
    scored_data: dict[str, object],
    *,
    include_telemetry: bool = False,
    include_captcha: bool = False,
) -> str:
    auth_artifacts = _as_dict(scored_data.get("auth_artifacts", {}))
    lines = ["=== HIGH-VALUE TOKENS ===", ""]
    groups = _important_token_groups(
        auth_artifacts,
        include_telemetry=include_telemetry,
        include_captcha=include_captcha,
    )
    if not groups:
        lines.append("None found.")
        return "\n".join(lines)
    for group in groups:
        label = str(group.get("label", "Important Token"))
        values = _as_str_list(group.get("values", []))
        sources = _as_str_list(group.get("sources", []))
        source_names = _as_str_list(group.get("source_names", []))
        endpoints = _as_str_list(group.get("endpoints", []))
        sample_finding = _as_dict(group.get("sample_finding", {}))
        if label == "JWT-Bearing Session Cookie":
            value_line = f"{len(values)} distinct values observed"
        elif len(values) == 1:
            value_line = _full_value(values[0])
        else:
            value_line = f"{len(values)} distinct values observed"
        lines.extend(
            [
                f"[{label}]",
                f"Value: {value_line}",
                "Picked From: tokens.txt",
                f"Original Source: {', '.join(sources) if sources else 'Unknown'}",
                f"Source Name: {', '.join(source_names) if source_names else '[not captured]'}",
                f"Seen In: {', '.join(endpoints[:4]) if endpoints else '[unknown]'}",
                f"Why Important: {_token_importance_reason(sample_finding)}",
                "---",
            ]
        )
    return "\n".join(lines)


def _render_important_emails(scored_data: dict[str, object]) -> str:
    auth_artifacts = _as_dict(scored_data.get("auth_artifacts", {}))
    lines = ["=== EMAILS AND ACCOUNTS ===", ""]
    findings = _important_email_groups(auth_artifacts)
    if not findings:
        lines.append("None found.")
        return "\n".join(lines)
    for finding in findings:
        field_names = _as_str_list(finding.get("fields", []))
        values = _as_dict(finding.get("values", {}))
        rendered_values = []
        for field_name in field_names[:6]:
            exact_value = str(values.get(field_name, "")).strip()
            rendered_values.append(
                f"{field_name} -> {exact_value}" if exact_value else f"{field_name} -> see discovery.txt -> HIGH-VALUE PARAMETERS"
            )
        lines.extend(
            [
                "[Email / Account Clue]",
                f"Endpoint: {str(finding.get('endpoint', '')) or '[unknown]'}",
                "Picked From: discovery.txt -> HIGH-VALUE PARAMETERS",
                "Fields:",
                *rendered_values,
                "Why Important: account, customer, subscription, or user-linked identifier exposure",
                "---",
            ]
        )
    return "\n".join(lines)


def _render_important_endpoints(scored_data: dict[str, object]) -> str:
    lines = ["=== HIGH-VALUE ENDPOINTS ===", ""]
    findings = _important_endpoints(_all_endpoints(scored_data))
    if not findings:
        lines.append("None found.")
        return "\n".join(lines)
    for endpoint in findings[:25]:
        lines.extend(
            [
                "[High-Value Endpoint]",
                f"Endpoint: {str(endpoint.get('method', '')).upper()} {str(endpoint.get('path', ''))}",
                "Picked From: endpoints.txt",
                f"Host: {str(endpoint.get('host', ''))}",
                f"Why Important: {_endpoint_importance_reason(endpoint)}",
                "---",
            ]
        )
    return "\n".join(lines)


def _render_important_auth_clues(scored_data: dict[str, object]) -> str:
    auth_artifacts = _as_dict(scored_data.get("auth_artifacts", {}))
    endpoints = _important_endpoints(_all_endpoints(scored_data))
    cookie_findings = [_as_dict(item) for item in _as_list(auth_artifacts.get("cookie_findings", [])) if isinstance(item, dict)]
    lines = ["=== AUTH AND SESSION CLUES ===", ""]
    cookie_groups: dict[str, set[str]] = {}
    for cookie in cookie_findings:
        name = str(cookie.get("name", "")).strip()
        if name.lower() not in {"_token", "tenant_id", "g_state"}:
            continue
        cookie_groups.setdefault(name, set()).add(str(cookie.get("source", "unknown")))
    for name in sorted(cookie_groups):
        lines.extend(
            [
                "[Session / Auth Cookie]",
                f"Name: {name}",
                f"Seen As: {', '.join(sorted(cookie_groups[name]))}",
                "Picked From: cookies.txt",
                "Why Important: auth/session or sign-in state clue",
                "---",
            ]
        )
    for endpoint in endpoints:
        path = str(endpoint.get("path", "")).lower()
        if not any(token in path for token in ("oauth", "auth", "isflogin", "clientid", "userinfo", "logout", "current_user", "getcurrent")):
            continue
        lines.extend(
            [
                "[Auth / Session Endpoint]",
                f"Endpoint: {str(endpoint.get('method', '')).upper()} {str(endpoint.get('path', ''))}",
                "Picked From: endpoints.txt",
                f"Why Important: {_endpoint_importance_reason(endpoint)}",
                "---",
            ]
        )
    if len(lines) == 2:
        lines.append("None found.")
    return "\n".join(lines)


def _render_important_response_data(scored_data: dict[str, object]) -> str:
    lines = ["=== HIGH-VALUE RESPONSE DATA ===", ""]
    findings = _important_response_findings(_all_endpoints(scored_data), _as_dict(scored_data.get("auth_artifacts", {})))
    if not findings:
        lines.append("None found.")
        return "\n".join(lines)
    for finding in findings:
        lines.extend(
            [
                "[Response Exposure]",
                f"Field(s): {', '.join(_as_str_list(finding.get('fields', [])))}",
                f"Picked From: {', '.join(_as_str_list(finding.get('sources', [])))}",
                f"Endpoint: {finding['endpoint'] or '[unknown]'}",
                f"Why Important: {finding['why']}",
                "---",
            ]
        )
    return "\n".join(lines)


def _render_follow_up_pointers() -> str:
    return "\n".join(
        [
            "=== FOLLOW-UP POINTERS ===",
            "",
            "If you want all raw tokens or secrets:",
            "- See: tokens.txt",
            "- Suggested focus: JWT-Bearing Session Cookie, Third-Party Identity JWT, Publishable API Key",
            "",
            "If you want cookie/session state detail:",
            "- See: cookies.txt",
            "- Suggested focus: _token, tenant_id, g_state",
            "",
            "If you want the first-party API inventory:",
            "- See: endpoints.txt",
            "- Suggested section: [FIRST-PARTY API ENDPOINTS]",
            "- Suggested endpoints: /api_v1/api/current_user, /api_v2/ticket/agent/plg-user-info, /api_v2/plg/commerce/subscription/getCurrent",
            "",
            "If you want route hints, parameters, and provenance:",
            "- See: discovery.txt",
            "- Suggested sections: [HIGH-VALUE PARAMETERS], [REQUEST PROVENANCE]",
            "",
            "If you want external vendor and telemetry mapping:",
            "- See: third_party.txt",
            "",
            "If you want compact CORS triage:",
            "- See: cors.txt",
            "- See: cors_full.txt for raw detailed CORS entries",
            "",
            "If you want raw structured exports:",
            "- See: output/raw/*.json",
        ]
    )


def _endpoint_status_summary(endpoint: dict[str, object]) -> str:
    statuses = _dedupe_preserve_order(_as_str_list(endpoint.get("statuses_seen", [])))
    if not statuses:
        status = str(endpoint.get("status", "")).strip()
        return status or "Unknown"
    return ", ".join(statuses)


def _endpoint_behavior_note(endpoint: dict[str, object], context_signals: dict[str, object]) -> str:
    host = str(endpoint.get("host", ""))
    path = str(endpoint.get("path", ""))
    method = str(endpoint.get("method", "")).upper()
    bootstrap_entries = [
        _as_dict(item)
        for item in _as_list(context_signals.get("auth_bootstrap_probes", []))
        if isinstance(item, dict)
        and str(_as_dict(item).get("host", "")) == host
        and str(_as_dict(item).get("path", "")) == path
        and str(_as_dict(item).get("method", "")).upper() == method
    ]
    if bootstrap_entries:
        statuses = _dedupe_preserve_order(
            _as_str_list(endpoint.get("statuses_seen", [])) + [str(item.get("status", "")) for item in bootstrap_entries]
        )
        endpoint["statuses_seen"] = statuses
        return "unauthenticated bootstrap/session probe also observed in capture; compare success and failure flows"
    lowered_path = path.lower()
    if "/livechat/extern/" in lowered_path:
        return "externally embeddable widget/config endpoint; auth may depend on widget/bootstrap context instead of a full user session"
    return ""


def _auth_observation_summary(endpoint: dict[str, object]) -> tuple[str, str]:
    observed = "Yes" if endpoint.get("seen_with_auth") or endpoint.get("seen_with_session_cookie") else "No"
    statuses = set(_as_str_list(endpoint.get("statuses_seen", [])))
    if observed == "Yes" and statuses.intersection({"401", "403"}):
        return observed, "Likely"
    if observed == "Yes" and not endpoint.get("seen_without_auth"):
        return observed, "Likely"
    if observed == "Yes":
        return observed, "Unclear"
    return observed, "No evidence"


def _is_auth_export_candidate(endpoint: dict[str, object]) -> bool:
    """Include auth-adjacent routes, not just explicit login paths."""
    path = str(endpoint.get("path", "")).lower()
    compact_path = path.replace("-", "").replace("_", "")
    categories = {value.lower() for value in _as_str_list(endpoint.get("categories", []))}
    flags = {value.lower() for value in _as_str_list(endpoint.get("flags", []))}

    if "auth" in categories or "auth_bootstrap_probe" in flags:
        return True
    if any(token in path for token in ("auth", "oauth", "login", "logout", "token", "session", "client-id", "clientid")):
        return True
    if any(token in compact_path for token in ("userinfo", "currentuser", "isflogin")):
        return True
    return False


def _render_endpoints_txt(endpoints: list[dict[str, object]], frontend_routes: list[str], context_signals: dict[str, object]) -> str:
    lines = ["=== ENDPOINTS ===", ""]
    lines.append("[FIRST-PARTY API ENDPOINTS]")
    if not endpoints:
        lines.append("None found.")
    for endpoint in sorted(endpoints, key=_endpoint_sort_key):
        behavior_note = _endpoint_behavior_note(endpoint, context_signals)
        statuses_seen = _endpoint_status_summary(endpoint)
        auth_observed, auth_likelihood = _auth_observation_summary(endpoint)
        indicators = _as_dict(endpoint.get("response_indicators", {}))
        provenance = _as_dict(endpoint.get("provenance_hints", {}))
        config_reasons = _as_str_list(indicators.get("high_value_config_hints", []))[:4]
        bootstrap_hints = _as_str_list(indicators.get("bootstrap_hints", []))[:3]
        chunk_hints = _as_str_list(provenance.get("initiated_by_chunks", []))[:2]
        route_hints = _as_str_list(provenance.get("lazy_route_hints", []))[:2]
        lines.extend(
            [
                f"[{str(endpoint.get('method', '')).upper()}] {str(endpoint.get('path', ''))}",
                f"Host: {str(endpoint.get('host', ''))}",
                f"URL: {str(endpoint.get('sample_url', ''))}",
                f"Authenticated Request Observed: {auth_observed}",
                f"Likely Requires Auth: {auth_likelihood}",
                f"Statuses Seen: {statuses_seen}",
            ]
        )
        if "high_value_config" in _as_str_list(endpoint.get("flags", [])):
            explanation_bits = []
            if config_reasons:
                explanation_bits.append("returned " + ", ".join(config_reasons))
            if bootstrap_hints:
                explanation_bits.append("bootstrap metadata: " + ", ".join(bootstrap_hints))
            lines.append(f"Why It Matters: High-value config/bootstrap surface; {'; '.join(explanation_bits) if explanation_bits else 'response contains tenant/project/token-style application metadata'}")
        script_urls = _as_str_list(provenance.get("initiated_by_scripts", []))
        if script_urls:
            lines.append(f"Initiated By: {script_urls[0]}")
        if chunk_hints:
            lines.append(f"Chunk Hint: {', '.join(chunk_hints)}")
        if route_hints:
            lines.append(f"Lazy Route Hint: {', '.join(route_hints)}")
        if behavior_note:
            lines.append(f"Behavior Note: {behavior_note}")
        lines.append("---")
    lines.extend(["", "[FIRST-PARTY FRONTEND ROUTES]"])
    clean_routes = [route for route in frontend_routes if route and not _is_api_export_candidate(route)]
    lines.extend(clean_routes or ["None found."])
    return "\n".join(lines)


def _render_tokens_txt(auth_artifacts: dict[str, object]) -> str:
    findings = [
        _as_dict(item)
        for item in _as_list(auth_artifacts.get("token_findings", []))
        if isinstance(item, dict) and str(_as_dict(item).get("value", "")).strip()
    ]
    lines = ["=== AUTH TOKENS & SECRETS ===", ""]
    if not findings:
        lines.append("None found.")
        return "\n".join(lines)
    grouped: dict[tuple[str, str], dict[str, object]] = {}
    for finding in findings:
        artifact_label = str(finding.get("artifact_label", "")).strip() or str(finding.get("label", "TOKEN"))
        value = str(finding.get("value", ""))
        found_in = str(finding.get("found_in", "Unknown"))
        source_name = str(finding.get("source_name", "")).strip()
        key = (artifact_label, value)
        group = grouped.setdefault(
            key,
            {
                "label": artifact_label,
                "observed_as": [],
                "endpoints": [],
                "found_in": [],
                "value": value,
                "source_names": [],
            },
        )
        observed = str(finding.get("label", "TOKEN"))
        endpoint = str(finding.get("endpoint", "")) or "[unknown]"
        if observed not in _as_str_list(group.get("observed_as", [])):
            group["observed_as"] = _as_str_list(group.get("observed_as", [])) + [observed]
        if found_in not in _as_str_list(group.get("found_in", [])):
            group["found_in"] = _as_str_list(group.get("found_in", [])) + [found_in]
        if source_name and source_name not in _as_str_list(group.get("source_names", [])):
            group["source_names"] = _as_str_list(group.get("source_names", [])) + [source_name]
        if endpoint not in _as_str_list(group.get("endpoints", [])):
            group["endpoints"] = _as_str_list(group.get("endpoints", [])) + [endpoint]
    for group in grouped.values():
        endpoints = _as_str_list(group.get("endpoints", []))
        found_in_values = _as_str_list(group.get("found_in", []))
        source_names = _as_str_list(group.get("source_names", []))
        lines.extend(
            [
                f"[{str(group.get('label', 'TOKEN'))}]",
                f"Observed As: {', '.join(_as_str_list(group.get('observed_as', [])))}",
                f"Value: {_full_value(str(group.get('value', '')))}",
                f"Found in: {', '.join(found_in_values) if found_in_values else 'Unknown'}",
                f"Source Names: {', '.join(source_names) if source_names else '[not captured]'}",
                f"Distinct Endpoint Count: {len(endpoints)}",
                f"Endpoints: {', '.join(endpoints[:5])}{' ...' if len(endpoints) > 5 else ''}",
                "---",
            ]
        )
    return "\n".join(lines)


def _render_parameters_txt(auth_artifacts: dict[str, object]) -> str:
    findings = [
        _as_dict(item)
        for item in _as_list(auth_artifacts.get("parameter_findings", []))
        if isinstance(item, dict) and str(_as_dict(item).get("name", "")).strip()
    ]
    lines = ["=== EXTRACTED PARAMETERS ===", ""]
    if not findings:
        lines.append("None found.")
        return "\n".join(lines)
    rank = {
        "identity_or_oauth": 0,
        "widget_or_bootstrap": 1,
        "unknown_sensitive": 2,
        "tracking": 3,
        "unknown": 4,
    }
    for finding in sorted(findings, key=lambda item: (rank.get(str(item.get("classification", "")), 9), str(item.get("name", "")))):
        value = str(finding.get("value", ""))
        lines.extend(
            [
                f"[{str(finding.get('label', 'Unknown'))}]",
                f"Name: {str(finding.get('name', ''))}",
                f"Source: {str(finding.get('source', 'unknown'))}",
                f"Endpoint: {str(finding.get('endpoint', '')) or '[unknown]'}",
                f"URL: {str(finding.get('url', '')) or '[unknown]'}",
                f"Value: {_full_value(value) if value else '[name only]'}",
                f"Sensitivity: {'Sensitive-looking' if finding.get('sensitive', False) else 'Low'}",
                "---",
            ]
        )
    return "\n".join(lines)

def _redact_cookie_value(value: str) -> str:
    if not value:
        return "[not available]"
    if len(value) <= 8:
        return "[redacted]"
    return f"{value[:4]}...{value[-2:]}"


def _classify_cookie(cookie_name: str, domain: str = "") -> tuple[str, str]:
    lowered = cookie_name.lower()
    lowered_domain = domain.lower()
    if lowered == "lsolh" and "accounts.google.com" in lowered_domain:
        return "third_party_identity", "Third-Party Identity / Sign-In State"
    if lowered in {"_token"} or lowered.startswith("session") or lowered.startswith("sid") or lowered in {"connect.sid", "phpsessid"}:
        return "first_party_auth_or_session", "First-Party Auth/Session"
    if lowered in {"tenant_id", "org_id", "account_id"} or lowered.startswith("shulex_chatbot_"):
        return "first_party_app_state", "First-Party App State"
    if lowered in {"papvisitorid", "lsoh", "lsolh"}:
        return "marketing", "Partner/Marketing Attribution"
    if (
        lowered.endswith("token")
    ):
        return "first_party_auth_or_session", "First-Party Auth/Session"
    if lowered == "nid" or cookie_name.startswith("__Secure-3P") or cookie_name.startswith("__Host-3P") or lowered in {"g_state", "lsolh"} or "accounts.google.com" in lowered_domain:
        return "third_party_identity", "Third-Party Identity / Sign-In State"
    if lowered.startswith("_cs_") or lowered.startswith("ph_") or lowered.startswith("posthog") or lowered.startswith("mp_"):
        return "analytics_or_replay", "Analytics/Replay"
    if lowered.startswith("__hs") or lowered.startswith("hubspot") or lowered.startswith("_ga") or lowered.startswith("_gid") or lowered.startswith("_gcl"):
        return "marketing", "Marketing"
    if lowered == "__cf_bm":
        return "security_vendor", "Security / Bot Mitigation"
    return "unknown", "Unknown"


def _render_cookies_txt(auth_artifacts: dict[str, object]) -> str:
    cookie_findings = [
        _as_dict(item) for item in _as_list(auth_artifacts.get("cookie_findings", [])) if isinstance(item, dict)
    ]
    cookie_names = sorted(_dedupe_preserve_order(_as_str_list(auth_artifacts.get("cookie_inventory", []))), key=str.lower)
    lines = ["=== COOKIES ===", ""]
    if not cookie_names and not cookie_findings:
        lines.append("None found.")
        return "\n".join(lines)

    finding_map: dict[str, dict[str, object]] = {}
    for finding in cookie_findings:
        name = str(finding.get("name", "")).strip()
        if not name:
            continue
        if name not in finding_map:
            finding_map[name] = finding
            continue
        existing = finding_map[name]
        existing_score = sum(
            [
                bool(existing.get("domain")),
                bool(existing.get("path")),
                bool(existing.get("secure")),
                bool(existing.get("httponly")),
                bool(existing.get("samesite")),
            ]
        )
        incoming_score = sum(
            [
                bool(finding.get("domain")),
                bool(finding.get("path")),
                bool(finding.get("secure")),
                bool(finding.get("httponly")),
                bool(finding.get("samesite")),
            ]
        )
        if incoming_score >= existing_score:
            finding_map[name] = finding

    for cookie_name in sorted(set(cookie_names) | set(finding_map), key=str.lower):
        finding = finding_map.get(cookie_name, {})
        label, cookie_type = _classify_cookie(cookie_name, str(finding.get("domain", "")))
        lines.extend(
            [
                f"[{label}]",
                f"Name: {cookie_name}",
                f"Type: {cookie_type}",
                f"Source: {str(finding.get('source', '')).strip() or '[unknown]'}",
                f"Domain: {str(finding.get('domain', '')).strip() or '[unknown]'}",
                f"Secure: {'Yes' if finding.get('secure', False) else 'No'}",
                f"HttpOnly: {'Yes' if finding.get('httponly', False) else 'No'}",
                f"SameSite: {str(finding.get('samesite', '')).strip() or '[unknown]'}",
                f"Value: {_full_value(str(finding.get('value', '')))}",
                "---",
            ]
        )
    return "\n".join(lines)


def _cors_profile_label(profile: str) -> str:
    labels = {
        "first_party_credentialed_cors": "HIGH-VALUE OBSERVED - First-Party Credentialed CORS",
        "first_party_non_credentialed_cors": "MEDIUM-VALUE OBSERVED - First-Party CORS",
        "third_party_telemetry_cors": "LOW-VALUE OBSERVED - Telemetry CORS",
        "asset_cors": "LOW-VALUE OBSERVED - Asset/CDN CORS",
        "wildcard_origin_cors": "LOW-VALUE OBSERVED - Wildcard-Origin CORS",
        "external_cors": "MEDIUM-VALUE OBSERVED - External CORS",
    }
    return labels.get(profile, "MEDIUM INTEREST")


def _cors_profile_rank(profile: str) -> int:
    ranks = {
        "first_party_credentialed_cors": 0,
        "first_party_non_credentialed_cors": 1,
        "external_cors": 2,
        "wildcard_origin_cors": 3,
        "asset_cors": 4,
        "third_party_telemetry_cors": 5,
    }
    return ranks.get(profile, 5)


def _render_cors_full_txt(context_signals: dict[str, object]) -> str:
    cors_entries = [entry for entry in _as_list(context_signals.get("cors", [])) if isinstance(entry, dict)]
    lines = ["=== CORS FINDINGS (FULL) ===", ""]
    if not cors_entries:
        lines.append("None found.")
        return "\n".join(lines)
    sorted_entries = sorted(
        cors_entries,
        key=lambda entry: (
            _cors_profile_rank(str(entry.get("cors_profile", ""))),
            str(entry.get("host", "")),
            str(entry.get("path", "")),
        ),
    )
    grouped_low_signal: dict[tuple[str, str], list[str]] = {}
    direct_entries: list[dict[str, object]] = []
    for entry in sorted_entries:
        profile = str(entry.get("cors_profile", "")).strip() or "external_cors"
        host = str(entry.get("host", "")).strip()
        path = str(entry.get("path", "")).strip()
        if profile in {"asset_cors", "third_party_telemetry_cors"}:
            grouped_low_signal.setdefault((profile, host), [])
            if path and path not in grouped_low_signal[(profile, host)]:
                grouped_low_signal[(profile, host)].append(path)
            continue
        direct_entries.append(entry)

    for entry in direct_entries:
        profile = str(entry.get("cors_profile", "")).strip() or "external_cors"
        label = _cors_profile_label(profile)
        allow_credentials = "true" if str(entry.get("allow_credentials", "")).strip().lower() == "true" else "false"
        lines.extend(
            [
                f"[{label}]",
                f"Endpoint: {str(entry.get('method', '')).upper()} {str(entry.get('path', ''))}",
                f"Host: {str(entry.get('host', ''))}",
                f"Host Role: {str(entry.get('host_role', 'unknown'))}",
                f"Allow-Origin: {str(entry.get('allow_origin', '')) or '[empty]'}",
                f"Credentials: {allow_credentials}",
                "---",
            ]
        )
    for (profile, host), paths in grouped_low_signal.items():
        label = _cors_profile_label(profile)
        lines.extend(
            [
                f"[{label}]",
                f"Host: {host}",
                f"Sample Paths: {', '.join(paths[:5]) if paths else '[unknown]'}",
                f"Count: {len(paths)}",
                "---",
            ]
        )
    return "\n".join(lines)


def _render_cors_txt(context_signals: dict[str, object]) -> str:
    cors_entries = [entry for entry in _as_list(context_signals.get("cors", [])) if isinstance(entry, dict)]
    lines = ["=== CORS FINDINGS ===", ""]
    if not cors_entries:
        lines.append("None found.")
        return "\n".join(lines)
    grouped: dict[str, dict[str, object]] = {}
    for entry in cors_entries:
        profile = str(entry.get("cors_profile", "")).strip() or "external_cors"
        group = grouped.setdefault(profile, {"count": 0, "hosts": set(), "samples": []})
        group["count"] = int(group.get("count", 0)) + 1
        host = str(entry.get("host", "")).strip()
        if host:
            hosts = group.get("hosts", set())
            if isinstance(hosts, set):
                hosts.add(host)
                group["hosts"] = hosts
        sample = f"{str(entry.get('method', '')).upper()} {str(entry.get('path', ''))} @ {host}"
        if sample not in _as_str_list(group.get("samples", [])):
            group["samples"] = _as_str_list(group.get("samples", [])) + [sample]
    for profile in sorted(grouped, key=_cors_profile_rank):
        group = grouped[profile]
        host_values = sorted(group.get("hosts", set())) if isinstance(group.get("hosts", set()), set) else []
        lines.extend(
            [
                f"[{_cors_profile_label(profile)}]",
                f"Count: {group['count']}",
                f"Hosts: {', '.join(host_values[:8]) if host_values else '[unknown]'}",
                f"Examples: {', '.join(_as_str_list(group.get('samples', []))[:4])}",
                "---",
            ]
        )
    lines.extend(["", "See: cors_full.txt for raw detailed entries."])
    return "\n".join(lines)


def _guess_error_note(entry: dict[str, object]) -> str:
    status = str(entry.get("status", ""))
    host = str(entry.get("host", "")).lower()
    snippet = str(entry.get("error_snippet", "")).lower()
    path = str(entry.get("path", "")).lower()
    if status == "401" and ("invalid token" in snippet or "unauthorized" in snippet):
        return "Likely a session bootstrap probe — app checks auth state on startup"
    if status == "403" and host == "ipapi.co":
        return "Possible geo-detection attempt, blocked by Cloudflare"
    if status == "403" and "/graphql" in path:
        return "GraphQL endpoint rejects the current request context but still exposes useful behavior"
    if status.startswith("5"):
        return "Server-side failure surfaced during capture — useful for deeper error-path review"
    return "Review manually for environment-specific behavior"


def _render_errors_txt(context_signals: dict[str, object]) -> str:
    error_entries = [entry for entry in _as_list(context_signals.get("errors", [])) if isinstance(entry, dict)]
    bootstrap_entries = [
        entry for entry in _as_list(context_signals.get("auth_bootstrap_probes", [])) if isinstance(entry, dict)
    ]
    lines = ["=== ERROR RESPONSES ===", ""]
    if bootstrap_entries:
        lines.append("[AUTH BOOTSTRAP PROBES]")
        for entry in bootstrap_entries:
            lines.extend(
                [
                    f"Endpoint: {str(entry.get('method', '')).upper()} {str(entry.get('path', ''))}",
                    f"Host: {str(entry.get('host', ''))}",
                    f"URL: {str(entry.get('sample_url', ''))}",
                    f"Response: {str(entry.get('response', '')) or '[empty]'}",
                    f"Note: {str(entry.get('note', ''))}",
                    "---",
                ]
            )
        lines.append("")

    if not bootstrap_entries:
        lines.extend(["[AUTH BOOTSTRAP PROBES]", "None observed in this capture.", ""])

    if not error_entries:
        if bootstrap_entries:
            lines.append("[GENERIC ERRORS]")
            lines.append("None found.")
            return "\n".join(lines)
        lines.append("[GENERIC ERRORS]")
        lines.append("None found.")
        return "\n".join(lines)
    labels = {
        "401": "Unauthorized",
        "403": "Forbidden",
        "404": "Not Found",
        "429": "Rate Limited",
        "500": "Internal Server Error",
        "502": "Bad Gateway",
        "503": "Service Unavailable",
    }
    for entry in error_entries:
        status = str(entry.get("status", "")) or "Unknown"
        response = str(entry.get("error_snippet", "")).strip() or "[empty]"
        lines.extend(
            [
                f"[{status} - {labels.get(status, 'Error')}]",
                f"Endpoint: {str(entry.get('method', '')).upper()} {str(entry.get('path', ''))}",
                f"Host: {str(entry.get('host', ''))}",
                f"URL: {str(entry.get('sample_url', ''))}",
                f"Response: {response}",
                f"Note: {_guess_error_note(entry)}",
                "---",
            ]
        )
    return "\n".join(lines)

def _classify_third_party_host(host: str, primary_hosts: set[str]) -> tuple[str, str]:
    lowered = host.lower()
    if lowered in {"www.w3.org", "developer.mozilla.org", "github.com", "reactjs.org", "prosemirror.net", "momentjs.com", "npms.io", "fb.me", "j.mp", "ns.adobe.com"}:
        return "DOCS / REFERENCE", host
    if lowered == "ipapi.co":
        return "GEO DETECTION", host
    if lowered == "discord.gg":
        return "SOCIAL/SUPPORT", host
    if lowered == "sentry.io" or lowered.endswith(".sentry.io"):
        return "ERROR TRACKING", host
    if lowered == "csp.withgoogle.com":
        return "BROWSER POLICY / CSP REPORTING", host
    if lowered == "fonts.gstatic.com":
        return "FONT / STATIC DEPENDENCY", host
    if lowered == "apps.voc.ai":
        return "RELATED VENDOR PLATFORM", host
    if lowered == "stripe.com" or lowered.endswith(".stripe.com"):
        return "PAYMENTS", host
    if lowered.endswith(".stripe.network") or lowered.endswith(".stripecdn.com"):
        return "PAYMENTS / DEPENDENCY CDN", host
    if lowered.endswith(".hcaptcha.com") or lowered.endswith(".px-cloud.net"):
        return "CAPTCHA / BOT DEFENSE", host
    if lowered == "mixpanel.com" or lowered.endswith(".mixpanel.com"):
        return "ANALYTICS - Mixpanel", host
    if lowered == "contentsquare.net" or lowered.endswith(".contentsquare.net"):
        return "ANALYTICS - ContentSquare", host
    if lowered == "accounts.google.com":
        return "GOOGLE - Identity/Auth", host
    if lowered == "www.google-analytics.com":
        return "GOOGLE - Analytics", host
    if lowered == "www.google.com":
        return "GOOGLE - Utility / Platform", host
    if lowered == "play.google.com":
        return "GOOGLE - Platform Utility", host
    if lowered.endswith("googleapis.com"):
        return "GOOGLE", host

    host_labels = [label for label in lowered.split(".") if label]
    primary_labels = {label for item in primary_hosts for label in item.lower().split(".") if label}
    if host_labels[:1] and host_labels[0] in {"cdn", "assets"} and any(label in primary_labels for label in host_labels[1:]):
        return "CDN/FRONTEND - Target App", "This is the target app's own CDN — frontend JS delivery origin"
    return "THIRD-PARTY SERVICE", host


def _host_role_note(role: str) -> str:
    notes = {
        "first_party_app": "Primary application origin or backend host",
        "first_party_asset_or_cdn": "Frontend asset delivery or CDN origin tied to the target app",
        "third_party_identity": "Identity or federated-auth infrastructure",
        "third_party_telemetry": "Analytics, replay, or event collection infrastructure",
        "third_party_marketing": "Marketing, remarketing, or attribution infrastructure",
        "third_party_payments": "Payment processor or checkout infrastructure",
        "third_party_security": "Captcha, anti-bot, or browser-policy infrastructure",
        "support_or_social": "Support, community, or social link rather than direct app attack surface",
        "unknown_external": "External dependency or infrastructure seen during traffic capture",
    }
    return notes.get(role, "Observed external host during traffic capture")


def _collect_seen_paths_for_host(host: str, context_signals: dict[str, object]) -> list[str]:
    seen_paths: list[str] = []
    for key in ("redirects", "cors", "errors", "config_like"):
        for item in _as_list(context_signals.get(key, [])):
            entry = _as_dict(item)
            if str(entry.get("host", "")).lower() == host.lower():
                path = str(entry.get("path", "")).strip()
                if path:
                    seen_paths.append(path)
    for item in _as_list(context_signals.get("script_reference_hints", [])):
        hint = _as_dict(item)
        sample_url = str(hint.get("sample_url", "")).strip()
        if sample_url:
            parsed = urlparse(sample_url)
            if parsed.hostname and parsed.hostname.lower() == host.lower() and parsed.path:
                seen_paths.append(parsed.path)
    for key in ("interesting_urls", "storage_links"):
        for raw_url in _as_str_list(context_signals.get(key, [])):
            parsed = urlparse(raw_url)
            if parsed.hostname and parsed.hostname.lower() == host.lower() and parsed.path:
                seen_paths.append(parsed.path)
    return _dedupe_preserve_order(seen_paths)


def _render_third_party_txt(context_signals: dict[str, object], endpoints: list[dict[str, object]]) -> str:
    hosts = _dedupe_preserve_order(_as_str_list(context_signals.get("third_party_hosts", [])))
    reference_hosts = _dedupe_preserve_order(_as_str_list(context_signals.get("reference_hosts", [])))
    primary_hosts = {str(item.get("host", "")).lower() for item in endpoints if isinstance(item, dict)}
    host_role_map = {
        str(item.get("host", "")).lower(): str(item.get("role", "unknown_external"))
        for item in _as_list(context_signals.get("host_roles", []))
        if isinstance(item, dict) and str(item.get("host", "")).strip()
    }
    grouped: dict[str, dict[str, object]] = {}
    for host in hosts:
        normalized_host = host.strip().strip("\\/")
        if not normalized_host:
            continue
        role = host_role_map.get(normalized_host.lower(), "unknown_external")
        if role in {"third_party_telemetry", "third_party_marketing"}:
            continue
        if role == "unknown_external":
            label, note_or_host = _classify_third_party_host(normalized_host, primary_hosts)
        elif role == "third_party_identity":
            label, note_or_host = "IDENTITY / FEDERATED AUTH", _host_role_note(role)
        elif role == "third_party_payments":
            label, note_or_host = "PAYMENTS", _host_role_note(role)
        elif role == "third_party_security":
            label, note_or_host = "CAPTCHA / SECURITY", _host_role_note(role)
        else:
            label, note_or_host = role, _host_role_note(role)
        group = grouped.setdefault(label, {"hosts": [], "paths": [], "note": "", "role": label})
        group["hosts"] = _dedupe_preserve_order(_as_str_list(group.get("hosts", [])) + [normalized_host])
        group["paths"] = _dedupe_preserve_order(
            _as_str_list(group.get("paths", [])) + _collect_seen_paths_for_host(normalized_host, context_signals)
        )
        if label in {"CDN/FRONTEND - Target App", "first_party_asset_or_cdn", "support_or_social"}:
            group["note"] = str(note_or_host)

    lines = ["=== THIRD-PARTY SERVICES ===", ""]
    if not grouped:
        lines.append("None found.")
        return "\n".join(lines)
    for label in sorted(grouped):
        group = grouped[label]
        hosts_list = _as_str_list(group.get("hosts", []))
        paths = _as_str_list(group.get("paths", []))
        lines.append(f"[{label}]")
        lines.append(f"Role: {str(group.get('role', label))}")
        lines.append(f"{'Host' if len(hosts_list) == 1 else 'Hosts'}: {hosts_list[0] if len(hosts_list) == 1 else ', '.join(hosts_list)}")
        lines.append(f"Seen: {', '.join(paths) if paths else '[unknown]'}")
        note = str(group.get("note", "")).strip()
        if note:
            lines.append(f"Note: {note}")
        lines.append("---")
    if reference_hosts:
        lines.extend(["", "[DOCS / REFERENCE DOMAINS]"])
        for host in sorted(reference_hosts):
            lines.append(host)
        lines.append("---")
    telemetry_entries = [
        _as_dict(item) for item in _as_list(context_signals.get("telemetry_endpoints", [])) if isinstance(item, dict)
    ]
    if telemetry_entries:
        telemetry_groups: dict[str, list[str]] = {}
        for entry in telemetry_entries:
            host = str(entry.get("host", "")).strip()
            path = str(entry.get("path", "")).strip()
            if not host:
                continue
            telemetry_groups.setdefault(host, [])
            if path and path not in telemetry_groups[host]:
                telemetry_groups[host].append(path)
        lines.append("")
        lines.append("[TELEMETRY / ANALYTICS]")
        for host in sorted(telemetry_groups):
            paths = telemetry_groups[host]
            lines.append(f"Host: {host}")
            lines.append(f"Seen: {', '.join(paths[:6]) if paths else '[unknown]'}")
            lines.append("---")
    return "\n".join(lines)


def _render_discovery_txt(context_signals: dict[str, object], auth_artifacts: dict[str, object]) -> str:
    route_hints = [
        route
        for route in _as_str_list(context_signals.get("route_reference_hints", []))
        if _meaningful_route(route) and not _is_api_export_candidate(route)
    ]
    api_paths = [
        path
        for path in _as_str_list(context_signals.get("discovered_api_like_paths", []))
        if _is_api_export_candidate(path) and not path.lower().endswith(".html")
    ]
    frontend_routes = [route for route in _as_str_list(context_signals.get("frontend_routes", [])) if _meaningful_route(route)]
    hash_routes = [route for route in _as_str_list(context_signals.get("hash_route_hints", [])) if _meaningful_hash_route(route)]
    interesting_urls = [url for url in _as_str_list(context_signals.get("interesting_urls", [])) if _useful_interesting_url(url)]
    script_hints: list[str] = []
    for hint in _as_list(context_signals.get("script_reference_hints", [])):
        hint_map = _as_dict(hint)
        sample_url = str(hint_map.get("sample_url", "")).strip()
        if sample_url:
            parsed = urlparse(sample_url)
            script_hints.append(f"{parsed.netloc}{parsed.path}" if parsed.netloc else sample_url)
    provenance_hints: list[str] = []
    for item in _as_list(context_signals.get("script_provenance_hints", [])):
        hint = _as_dict(item)
        path = str(hint.get("path", "")).strip()
        script = str(hint.get("initiated_by_script", "")).strip()
        chunk = str(hint.get("initiated_by_chunk", "")).strip()
        route = str(hint.get("lazy_route_hint", "")).strip()
        parts = [part for part in [script, chunk, route] if part]
        if path and parts:
            provenance_hints.append(f"{path} <- {' | '.join(parts)}")
    high_value_params: list[str] = []
    for item in _as_list(auth_artifacts.get("parameter_findings", [])):
        finding = _as_dict(item)
        classification = str(finding.get("classification", ""))
        if classification not in {"identity_or_oauth", "widget_or_bootstrap", "unknown_sensitive", "account_identifier", "api_key_material"}:
            continue
        name = str(finding.get("name", "")).strip()
        endpoint = str(finding.get("endpoint", "")).strip()
        label = str(finding.get("label", "")).strip() or classification
        value = str(finding.get("value", "")).strip()
        if not name:
            continue
        high_value_params.append(
            f"{name} ({label}) -> {endpoint or '[unknown]'} = {_full_value(value) if value else '[name only]'}"
        )

    sections = [
        ("[ROUTES FOUND]", _dedupe_preserve_order(route_hints)),
        ("[FRONTEND ROUTES]", frontend_routes),
        ("[HASH ROUTES]", hash_routes),
        ("[API-LIKE PATHS]", api_paths),
        ("[HIGH-VALUE PARAMETERS]", _dedupe_preserve_order(high_value_params)),
        ("[INTERESTING URLS]", interesting_urls),
        ("[SCRIPT/BUNDLE HINTS]", _dedupe_preserve_order(script_hints)),
        ("[REQUEST PROVENANCE]", _dedupe_preserve_order(provenance_hints)),
    ]
    lines = ["=== DISCOVERY HINTS ===", ""]
    for index, (title, values) in enumerate(sections):
        lines.append(title)
        lines.extend(values or ["None found."])
        if index < len(sections) - 1:
            lines.append("")
    lines.extend(["", "---"])
    return "\n".join(lines)


def _render_telemetry_txt(context_signals: dict[str, object]) -> str:
    telemetry_entries = [
        _as_dict(item) for item in _as_list(context_signals.get("telemetry_endpoints", [])) if isinstance(item, dict)
    ]
    lines = ["=== TELEMETRY & ANALYTICS ===", ""]
    if not telemetry_entries:
        lines.append("None found.")
        return "\n".join(lines)

    for entry in telemetry_entries:
        lines.extend(
            [
                f"[{str(entry.get('role', 'third_party_telemetry'))}]",
                f"Endpoint: {str(entry.get('method', '')).upper()} {str(entry.get('path', ''))}",
                f"Host: {str(entry.get('host', ''))}",
                f"URL: {str(entry.get('sample_url', ''))}",
                "---",
            ]
        )
    return "\n".join(lines)

def _compact_response_indicators(value: object) -> dict[str, object]:
    indicators = _as_dict(value)
    compact: dict[str, object] = {}
    for key in ("response_url_count", "storage_link_count"):
        raw = indicators.get(key, 0)
        count = int(raw) if isinstance(raw, int) or str(raw).isdigit() else 0
        if count > 0:
            compact[key] = count
    for key in ("role_hints", "config_hints", "object_id_hints", "high_value_config_hints", "bootstrap_hints", "secret_material_hints"):
        values = _as_str_list(indicators.get(key, []))
        if values:
            compact[key] = values[:10]
    config_score = indicators.get("high_value_config_score", 0)
    if isinstance(config_score, int) and config_score > 0:
        compact["high_value_config_score"] = config_score
    return compact


def _compact_provenance_hints(value: object) -> dict[str, object]:
    provenance = _as_dict(value)
    compact: dict[str, object] = {}
    for key in ("initiated_by_scripts", "initiated_by_chunks", "script_host_roles", "lazy_route_hints"):
        values = _as_str_list(provenance.get(key, []))
        if values:
            compact[key] = values[:5]
    return compact


def _compact_endpoint(endpoint: object) -> dict[str, object]:
    endpoint_map = _as_dict(endpoint)
    compact = {
        "method": str(endpoint_map.get("method", "")),
        "host": str(endpoint_map.get("host", "")),
        "path": str(endpoint_map.get("path", "")),
        "sample_url": str(endpoint_map.get("sample_url", "")),
        "statuses_seen": _as_str_list(endpoint_map.get("statuses_seen", [])),
        "content_types_seen": _as_str_list(endpoint_map.get("content_types_seen", [])),
        "categories": _as_str_list(endpoint_map.get("categories", [])),
        "flags": _as_str_list(endpoint_map.get("flags", [])),
    }
    query_params = _as_str_list(endpoint_map.get("query_params", []))
    redirects_seen = _as_str_list(endpoint_map.get("redirects_seen", []))
    response_indicators = _compact_response_indicators(endpoint_map.get("response_indicators", {}))
    provenance_hints = _compact_provenance_hints(endpoint_map.get("provenance_hints", {}))
    if query_params:
        compact["query_params"] = query_params
    if redirects_seen:
        compact["redirects_seen"] = redirects_seen
    if response_indicators:
        compact["response_indicators"] = response_indicators
    if provenance_hints:
        compact["provenance_hints"] = provenance_hints
    if endpoint_map.get("seen_with_auth", False):
        compact["seen_with_auth"] = True
    if endpoint_map.get("seen_with_session_cookie", False):
        compact["seen_with_session_cookie"] = True
    return compact


def _compact_endpoint_list(endpoints: object) -> list[dict[str, object]]:
    return [_compact_endpoint(endpoint) for endpoint in _as_list(endpoints) if isinstance(endpoint, dict)]


def _compact_graphql_ops(graphql_ops: object) -> list[dict[str, object]]:
    compact_ops: list[dict[str, object]] = []
    for operation in _as_list(graphql_ops):
        op = _as_dict(operation)
        compact: dict[str, object] = {
            "host": str(op.get("host", "")),
            "path": str(op.get("path", "")),
            "sample_url": str(op.get("sample_url", "")),
            "operation_name": str(op.get("operation_name", "")),
            "type": str(op.get("type", "")),
        }
        field_hints = _as_str_list(op.get("field_hints", []))
        if field_hints:
            compact["field_hints"] = field_hints[:15]
        if op.get("introspection_detected", False):
            compact["introspection_detected"] = True
        compact_ops.append(compact)
    return compact_ops


def _compact_high_value_artifacts(auth_artifacts: object) -> dict[str, object]:
    artifacts = _as_dict(auth_artifacts)
    compact: dict[str, object] = {}
    mapping = {
        "auth_headers": "auth_headers",
        "bearer_tokens": "bearer_tokens",
        "jwts": "jwts",
        "cookies": "cookies",
        "csrf_tokens": "csrf_token_names",
        "csrf_like_values": "csrf_like_values",
        "session_identifiers": "session_identifiers",
        "session_token_like_values": "session_token_like_values",
        "generic_secret_like_values": "generic_secret_like_values",
    }
    for source_key, output_key in mapping.items():
        values = _as_str_list(artifacts.get(source_key, []))
        if values:
            compact[output_key] = values
    parameter_findings = []
    for item in _as_list(artifacts.get("parameter_findings", []))[:25]:
        finding = _as_dict(item)
        if str(finding.get("classification", "")) in {"tracking", "unknown", "feature_flag"}:
            continue
        compact_finding = {
            "name": str(finding.get("name", "")),
            "source": str(finding.get("source", "")),
            "classification": str(finding.get("classification", "")),
            "endpoint": str(finding.get("endpoint", "")),
        }
        if any(compact_finding.values()):
            parameter_findings.append(compact_finding)
    if parameter_findings:
        compact["parameter_findings"] = parameter_findings
    return compact


def _compact_context_signals(context_signals: object) -> dict[str, object]:
    signals = _as_dict(context_signals)
    compact: dict[str, object] = {}
    for key in ("redirects", "errors", "config_like", "auth_bootstrap_probes", "telemetry_endpoints"):
        values = _as_list(signals.get(key, []))
        if values:
            compact[key] = values
    for key in (
        "third_party_hosts",
        "reference_hosts",
        "storage_links",
        "interesting_urls",
        "discovered_api_like_paths",
        "discovered_subdomains",
        "route_reference_hints",
        "frontend_routes",
        "hash_route_hints",
    ):
        values = _as_str_list(signals.get(key, []))
        if values:
            compact[key] = values[:50]
    script_hints: list[dict[str, object]] = []
    for item in _as_list(signals.get("script_reference_hints", []))[:25]:
        hint = _as_dict(item)
        compact_hint = {
            "sample_url": str(hint.get("sample_url", "")),
            "discovered_paths": _as_str_list(hint.get("discovered_paths", []))[:15],
            "discovered_api_paths": _as_str_list(hint.get("discovered_api_paths", []))[:15],
            "discovered_hosts": _as_str_list(hint.get("discovered_hosts", []))[:15],
        }
        if any(compact_hint.values()):
            script_hints.append(compact_hint)
    if script_hints:
        compact["script_reference_hints"] = script_hints
    provenance_hints = []
    for item in _as_list(signals.get("script_provenance_hints", []))[:25]:
        hint = _as_dict(item)
        compact_hint = {
            "path": str(hint.get("path", "")),
            "initiated_by_script": str(hint.get("initiated_by_script", "")),
            "initiated_by_chunk": str(hint.get("initiated_by_chunk", "")),
            "script_host_role": str(hint.get("script_host_role", "")),
            "lazy_route_hint": str(hint.get("lazy_route_hint", "")),
        }
        if any(compact_hint.values()):
            provenance_hints.append(compact_hint)
    if provenance_hints:
        compact["script_provenance_hints"] = provenance_hints
    cors_entries = [entry for entry in _as_list(signals.get("cors", [])) if isinstance(entry, dict)]
    if cors_entries:
        compact["cors"] = cors_entries[:25]
    return compact


def _build_file_payload(summary: dict[str, int], sections: dict[str, object]) -> dict[str, object]:
    return {"summary": summary, **sections}

def _write_text_outputs(scored_data: dict[str, object], output_dir: Path) -> dict[str, str]:
    endpoints = _all_endpoints(scored_data)
    auth_artifacts = _as_dict(scored_data.get("auth_artifacts", {}))
    context_signals = _as_dict(scored_data.get("context_signals", {}))
    host_role_map = {
        str(item.get("host", "")).lower(): str(item.get("role", "unknown_external"))
        for item in _as_list(context_signals.get("host_roles", []))
        if isinstance(item, dict) and str(item.get("host", "")).strip()
    }
    report_endpoints = [
        endpoint
        for endpoint in endpoints
        if isinstance(endpoint, dict)
        and host_role_map.get(str(endpoint.get("host", "")).lower(), "unknown_external") == "first_party_app"
        and _is_api_export_candidate(str(endpoint.get("path", "")))
        and not _is_static_asset_path(str(endpoint.get("path", "")))
        and not _is_telemetry_path(str(endpoint.get("path", "")))
    ]
    first_party_hosts = sorted(
        {
            str(item.get("host", "")).strip()
            for item in _as_list(context_signals.get("host_roles", []))
            if isinstance(item, dict)
            and str(item.get("host", "")).strip()
            and str(item.get("role", "")).strip() in {"first_party_app", "first_party_asset_or_cdn"}
        },
        key=str.lower,
    )
    external_hosts = sorted(
        {
            host.strip().strip("\\/")
            for host in _as_str_list(context_signals.get("third_party_hosts", []))
            if host.strip().strip("\\/") and _looks_like_host(host.strip().strip("\\/"))
        },
        key=str.lower,
    )
    files = {
        "subdomains": output_dir / "subdomains.txt",
        "endpoints": output_dir / "endpoints.txt",
        "tokens": output_dir / "tokens.txt",
        "cookies": output_dir / "cookies.txt",
        "cors": output_dir / "cors.txt",
        "cors_full": output_dir / "cors_full.txt",
        "errors": output_dir / "errors.txt",
        "third_party": output_dir / "third_party.txt",
        "discovery": output_dir / "discovery.txt",
    }
    for stale_name in ("parameters.txt", "telemetry.txt", "core_attack_surface.json", "context_signals.json", "evidence_index.json"):
        stale_path = output_dir / stale_name
        if stale_path.exists():
            stale_path.unlink()
    frontend_routes = [route for route in _as_str_list(context_signals.get("frontend_routes", [])) if _meaningful_route(route)]
    subdomain_lines = [
        "=== SUBDOMAINS FOUND ===",
        "",
        "[TARGET / FIRST-PARTY SUBDOMAINS]",
        *(first_party_hosts or ["None found."]),
        "",
        "[OBSERVED EXTERNAL HOSTS]",
        *(external_hosts or ["None found."]),
    ]
    _write_text_file(files["subdomains"], "\n".join(subdomain_lines))
    _write_text_file(files["endpoints"], _render_endpoints_txt(report_endpoints, _dedupe_preserve_order(frontend_routes), context_signals))
    _write_text_file(files["tokens"], _render_tokens_txt(auth_artifacts))
    _write_text_file(files["cookies"], _render_cookies_txt(auth_artifacts))
    _write_text_file(files["cors"], _render_cors_txt(context_signals))
    _write_text_file(files["cors_full"], _render_cors_full_txt(context_signals))
    _write_text_file(files["errors"], _render_errors_txt(context_signals))
    _write_text_file(files["third_party"], _render_third_party_txt(context_signals, endpoints))
    _write_text_file(files["discovery"], _render_discovery_txt(context_signals, auth_artifacts))
    return {key: str(path.resolve()) for key, path in files.items()}


def _write_json_outputs(scored_data: dict[str, object], output_dir: Path, summary: dict[str, int]) -> dict[str, str]:
    tier1 = _as_list(scored_data.get("tier1", []))
    tier2 = _as_list(scored_data.get("tier2", []))
    tier3 = _as_list(scored_data.get("tier3", []))
    auth_artifacts = _as_dict(scored_data.get("auth_artifacts", {}))
    graphql_ops = _as_list(scored_data.get("graphql_ops", []))
    context_signals = _as_dict(scored_data.get("context_signals", {}))
    compact_tier2 = _compact_endpoint_list(tier2)
    compact_tier3 = _compact_endpoint_list(tier3)
    compact_graphql = _compact_graphql_ops(graphql_ops)
    compact_context = _compact_context_signals(context_signals)
    raw_dir = output_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    core_attack_surface_path = raw_dir / "core_attack_surface.json"
    context_signals_path = raw_dir / "context_signals.json"
    evidence_index_path = raw_dir / "evidence_index.json"

    _write_json_file(
        core_attack_surface_path,
        _build_file_payload(
            summary,
            {
                "auth_endpoints": [
                    _compact_endpoint(item)
                    for item in tier1 + tier2 + tier3
                    if isinstance(item, dict) and _is_auth_export_candidate(item)
                ],
                "graphql_endpoints": [
                    _compact_endpoint(item)
                    for item in tier1 + tier2 + tier3
                    if isinstance(item, dict) and "/graphql" in str(item.get("path", "")).lower()
                ],
                "api_endpoints": [
                    _compact_endpoint(item)
                    for item in tier1 + tier2 + tier3
                    if isinstance(item, dict)
                    and _is_api_export_candidate(str(item.get("path", "")))
                    and "/graphql" not in str(item.get("path", "")).lower()
                ],
                "authenticated_page_routes": [
                    _compact_endpoint(item)
                    for item in tier1 + tier2
                    if isinstance(item, dict)
                    and not _is_api_export_candidate(str(item.get("path", "")))
                    and "/graphql" not in str(item.get("path", "")).lower()
                ],
                "high_value_artifacts": _compact_high_value_artifacts(auth_artifacts),
                "auth_bootstrap_probes": [
                    _as_dict(item)
                    for item in _as_list(context_signals.get("auth_bootstrap_probes", []))
                    if isinstance(item, dict)
                ],
                "discovery_hints": {
                    "interesting_urls": compact_context.get("interesting_urls", []),
                    "discovered_api_like_paths": compact_context.get("discovered_api_like_paths", []),
                    "discovered_subdomains": compact_context.get("discovered_subdomains", []),
                    "route_reference_hints": compact_context.get("route_reference_hints", []),
                    "script_reference_hints": compact_context.get("script_reference_hints", []),
                },
                "graphql_ops": compact_graphql,
            },
        ),
    )
    _write_json_file(context_signals_path, _build_file_payload(summary, {"tier2": compact_tier2, "context_signals": compact_context}))
    _write_json_file(
        evidence_index_path,
        _build_file_payload(summary, {"tier3": compact_tier3, "tier3_entry_indexes": _flatten_unique_entry_indexes(tier3)}),
    )
    return {
        "core_attack_surface": str(core_attack_surface_path.resolve()),
        "context_signals": str(context_signals_path.resolve()),
        "evidence_index": str(evidence_index_path.resolve()),
    }

def _write_important_outputs(
    scored_data: dict[str, object],
    output_dir: Path,
    dump_mode: bool = False,
    *,
    include_telemetry: bool = False,
    include_captcha: bool = False,
) -> dict[str, str]:
    important_dir = output_dir / "important"
    important_dir.mkdir(parents=True, exist_ok=True)
    sections = {
        "00_important_findings": _render_important_findings(scored_data, include_telemetry=include_telemetry, include_captcha=include_captcha),
        "01_high_value_tokens": _render_important_tokens(scored_data, include_telemetry=include_telemetry, include_captcha=include_captcha),
        "02_emails_and_accounts": _render_important_emails(scored_data),
        "03_high_value_endpoints": _render_important_endpoints(scored_data),
        "04_auth_and_session_clues": _render_important_auth_clues(scored_data),
        "05_high_value_response_data": _render_important_response_data(scored_data),
        "06_follow_up_pointers": _render_follow_up_pointers(),
    }
    if dump_mode:
        dump_lines = []
        section_aliases = {
            "00_important_findings": "imp_findings",
            "01_high_value_tokens": "imp_tokens",
            "02_emails_and_accounts": "imp_emails_and_accounts",
            "03_high_value_endpoints": "imp_endpoints",
            "04_auth_and_session_clues": "imp_auth_and_session",
            "05_high_value_response_data": "imp_response_data",
            "06_follow_up_pointers": "imp_follow_up",
        }
        for key, content in sections.items():
            dump_lines.append(f"{section_aliases[key]}:")
            dump_lines.append(content)
            dump_lines.append("")
        dump_path = important_dir / "important_dump.txt"
        _write_text_file(dump_path, "\n".join(dump_lines))
        for stale_file in important_dir.glob("0*_*.txt"):
            if stale_file.name != dump_path.name:
                stale_file.unlink()
        return {"important_dump": str(dump_path.resolve())}

    written: dict[str, str] = {}
    for key, content in sections.items():
        path = important_dir / f"{key}.txt"
        _write_text_file(path, content)
        written[key] = str(path.resolve())
    dump_path = important_dir / "important_dump.txt"
    if dump_path.exists():
        dump_path.unlink()
    return written


def write_output(
    scored_data: dict[str, object],
    output_dir: Path,
    write_json: bool = False,
    write_imp: bool = False,
    write_imp_dump: bool = False,
    imp_include_telemetry: bool = False,
    imp_include_captcha: bool = False,
    cookie_audit: dict[str, object] | None = None,
    security_review: dict[str, object] | None = None,
    export_evidence: bool = False,
) -> dict[str, object]:
    output_dir.mkdir(parents=True, exist_ok=True)
    summary = _build_summary(scored_data)
    output_summary: dict[str, object] = {**summary, **_write_text_outputs(scored_data, output_dir)}
    if cookie_audit is not None:
        audit_path = output_dir / "cookie_audit.txt"
        _write_text_file(audit_path, _render_cookie_audit(cookie_audit))
        output_summary["cookie_audit"] = str(audit_path.resolve())
    if security_review is not None:
        findings_path = output_dir / "security_findings.txt"
        _write_text_file(findings_path, _render_security_review(security_review))
        output_summary["security_findings"] = str(findings_path.resolve())
        output_summary["major_security_findings"] = security_review["major_count"]
        output_summary["review_security_findings"] = security_review["review_count"]
        output_summary["security_finding_groups"] = len(_as_list(security_review["groups"]))
        if export_evidence:
            packet_path = output_dir / "evidence_packet.json"
            _write_json_file(packet_path, packet_for_review(security_review))
            output_summary["evidence_packet"] = str(packet_path.resolve())
    if write_json:
        output_summary.update(_write_json_outputs(scored_data, output_dir, summary))
        if cookie_audit is not None:
            audit_json_path = output_dir / "raw" / "cookie_audit.json"
            _write_json_file(audit_json_path, cookie_audit)
            output_summary["cookie_audit_json"] = str(audit_json_path.resolve())
        if security_review is not None:
            findings_json_path = output_dir / "raw" / "security_findings.json"
            _write_json_file(findings_json_path, security_review)
            output_summary["security_findings_json"] = str(findings_json_path.resolve())
    else:
        raw_dir = output_dir / "raw"
        if raw_dir.exists():
            for child in raw_dir.iterdir():
                if child.is_file():
                    child.unlink()
            raw_dir.rmdir()
    important_dir = output_dir / "important"
    if write_imp or write_imp_dump:
        output_summary.update(
            _write_important_outputs(
                scored_data,
                output_dir,
                dump_mode=write_imp_dump,
                include_telemetry=imp_include_telemetry,
                include_captcha=imp_include_captcha,
            )
        )
    elif important_dir.exists():
        for child in important_dir.iterdir():
            if child.is_file():
                child.unlink()
        important_dir.rmdir()
    return output_summary
