"""Group security observations and build an allowlisted packet for sharing."""

from __future__ import annotations

import json
import re
from collections import Counter


IDENTIFIER = re.compile(
    r"\d{5,}|[0-9a-f]{16,}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|"
    r"[A-Za-z0-9_+=%-]{32,}|eyJ[A-Za-z0-9._-]{20,}", re.IGNORECASE
)
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"}
COOKIE_COVERAGE = {"checked", "no_set_cookie_evidence", "no_session_cookies_observed"}
RULES = {
    "credential-in-url-query": (
        "Credential-like value in URL query", "A credential-named URL parameter contained a non-placeholder value.",
        "Move credentials out of URLs. Review exposure through logs and rotate affected credentials if valid.",
    ),
    "private-key-material-in-response": (
        "Private key material in response", "The response contained a structurally recognized private-key block.",
        "Remove private keys from responses and rotate any exposed real key.",
    ),
    "authorization-over-cleartext": (
        "Authorization observed over cleartext", "The completed cleartext request carried Basic or Bearer authorization.",
        "Require HTTPS or wss before sending authentication and rotate exposed credentials if needed.",
    ),
    "session-cookie-over-cleartext": (
        "Session-like cookie observed over cleartext", "The completed cleartext request carried a configured or session-like cookie.",
        "Verify the cookie's purpose. Require HTTPS and set Secure on session cookies.",
    ),
    "session-cookie-missing-secure": (
        "Session cookie missing Secure", "The recorded Set-Cookie header lacked Secure.",
        "Set Secure when issuing the session cookie and serve the application over HTTPS.",
    ),
    "session-cookie-missing-httponly": (
        "Session cookie missing HttpOnly", "The recorded Set-Cookie header lacked HttpOnly.",
        "Set HttpOnly on the session cookie.",
    ),
}


def display_path(value: object) -> str:
    path = str(value or "/").split("?", 1)[0].split("#", 1)[0]
    segments = ["{id}" if IDENTIFIER.fullmatch(part) else part for part in path.split("/")]
    return CONTROL.sub("", "/".join(segments))[:360]


def finding_groups(findings: list[dict]) -> list[dict]:
    groups: dict[str, dict] = {}
    for index, item in enumerate(findings):
        fields = ("priority", "rule_id", "origin", "method", "path", "subject", "same_site")
        dimensions = {field: item[field] for field in fields}
        key = json.dumps(list(dimensions.values()), ensure_ascii=False, separators=(",", ":"))
        group = groups.setdefault(key, {"key": key, **dimensions, "title": item["title"], "occurrence_indexes": []})
        group["occurrence_indexes"].append(index)
    return list(groups.values())


def packet_for_review(review: dict) -> dict:
    captures = [{"id": "single-capture", "entries_checked": review["entries_checked"],
                 "entry_index_limit": review["entry_index_limit"], "cookie_status": review["cookie_status"]}]
    groups = []
    for group in review["groups"]:
        occurrences = [
            {**review["findings"][index], "capture_id": "single-capture"}
            for index in group["occurrence_indexes"]
        ]
        groups.append({**group, "occurrences": occurrences})
    return build_evidence_packet(captures, groups)


def build_evidence_packet(captures: object, groups: object) -> dict:
    """Emit only aliases, checked metadata, known rule text, and original entry indices."""
    if not isinstance(captures, list) or not isinstance(groups, list):
        raise ValueError("Expected captures and finding groups.")
    capture_map = {}
    index_limits = {}
    for item in captures:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or item["id"] in capture_map:
            raise ValueError("Invalid capture reference.")
        total = item.get("entries_checked")
        limit = item.get("entry_index_limit")
        status = item.get("cookie_status")
        if (type(total) is not int or total < 0 or type(limit) is not int or limit < total
                or not isinstance(status, str) or status not in COOKIE_COVERAGE):
            raise ValueError("Invalid capture coverage.")
        index_limits[item["id"]] = limit
        capture_map[item["id"]] = {
            "capture": f"Capture {len(capture_map) + 1}", "entries_checked": total, "cookie_status": status,
        }

    origins: dict[str, str] = {}
    routes: dict[tuple, str] = {}
    packet_groups = []
    counts: Counter[str] = Counter()
    for group in groups:
        if not isinstance(group, dict):
            raise ValueError("Invalid finding group.")
        rule, priority = group.get("rule_id"), group.get("priority")
        origin, path, method = group.get("origin"), group.get("path"), group.get("method")
        occurrences = group.get("occurrences")
        if not all(isinstance(value, str) for value in (rule, priority, origin, path, method)):
            raise ValueError("Invalid finding grouping fields.")
        if rule not in RULES or priority not in ("major", "review") or not isinstance(occurrences, list) or not occurrences:
            raise ValueError("Invalid finding rule, priority, or evidence.")
        origin_alias = origins.setdefault(origin, f"Origin {len(origins) + 1}")
        route_alias = routes.setdefault((origin, method, path), f"Route {len(routes) + 1}")
        title, observation, remedy = RULES[rule]
        if rule == "session-cookie-missing-secure" and group.get("same_site") == "None":
            title = "Session cookie sets SameSite=None without Secure"
            observation = "The recorded Set-Cookie header used SameSite=None without Secure."

        evidence = []
        for item in occurrences:
            if not isinstance(item, dict) or not isinstance(item.get("capture_id"), str):
                raise ValueError("Invalid occurrence capture reference.")
            capture = capture_map.get(item["capture_id"])
            index, status, confidence = item.get("entry_index"), item.get("status"), item.get("confidence")
            if not capture or type(index) is not int or index < 0 or index >= index_limits[item["capture_id"]]:
                raise ValueError("Invalid HAR entry index.")
            if not isinstance(confidence, str) or confidence not in ("high", "medium"):
                raise ValueError("Invalid evidence confidence.")
            evidence.append({
                "capture": capture["capture"], "har_entry_index": index, "confidence": confidence,
                "http_status": status if type(status) is int and 100 <= status <= 599 else None,
            })
        counts[priority] += len(evidence)
        packet_groups.append({
            "group": f"Finding {len(packet_groups) + 1}", "rule_id": rule, "priority": priority,
            "title": title, "observation": observation, "recommendation": remedy,
            "origin": origin_alias, "route": route_alias, "method": method if method in METHODS else "OTHER",
            "occurrence_count": len(evidence), "occurrences": evidence,
        })
    return {
        "schema_version": 1, "format": "harvestr-redacted-evidence",
        "captures": list(capture_map.values()), "group_count": len(packet_groups), "occurrence_count": sum(counts.values()),
        "major_occurrences": counts["major"], "review_occurrences": counts["review"], "groups": packet_groups,
    }
