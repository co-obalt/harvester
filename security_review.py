"""Evaluate captured security evidence and emit findings without credential values."""

from __future__ import annotations

import base64
import binascii
import re
from collections import Counter
from ipaddress import ip_address

from cookie_audit import is_likely_session_cookie
from evidence import display_path, finding_groups
from extractor import _extract_cookie_pairs
from parser import COOKIE_NAME_PATTERN


URL_CREDENTIAL_NAMES = {
    "access_token", "refresh_token", "id_token", "session_token", "client_secret",
    "password", "passwd",
}
URL_CREDENTIAL_CANONICAL = {name.replace("_", ""): name for name in URL_CREDENTIAL_NAMES}
PEM = re.compile(
    r"-----BEGIN (?P<kind>(?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY)-----"
    r"\s*(?P<payload>[A-Za-z0-9+/=\s]{64,65536}?)\s*-----END (?P=kind)-----"
)
REDACTION = re.compile(r"^(?:redacted|masked|placeholder|removed|changeme|your[_ -].*|[x*]+)$", re.I)


def _plausible_value(value: object, minimum: int = 8) -> bool:
    text = str(value or "").strip().strip('"')
    return len(text) >= minimum and not text.startswith(("<", "[", "{")) and not REDACTION.fullmatch(text)


def _headers(entry: dict, name: str) -> list[str]:
    return [line for key, value in entry["request_headers"].items() if key.lower() == name
            for line in value.splitlines()]


def _observed_authorization(entry: dict) -> str:
    for value in _headers(entry, "authorization"):
        scheme, _, credential = value.strip().partition(" ")
        if scheme.lower() == "bearer" and _plausible_value(credential):
            return "Bearer"
        if scheme.lower() == "basic":
            try:
                raw = base64.b64decode(credential.strip(), validate=True)
            except (ValueError, binascii.Error):
                continue
            user, separator, password = raw.partition(b":")
            if separator and user and password:
                return "Basic"
    return ""


def _cleartext_observed(entry: dict) -> bool:
    if entry["scheme"] not in ("http", "ws") or not re.fullmatch(r"[1-5][0-9]{2}", str(entry["status"])):
        return False
    host = entry["host"].rstrip(".").lower()
    if not host or host == "localhost" or host.endswith(".localhost"):
        return False
    try:
        return not ip_address(host).is_loopback
    except ValueError:
        return True


def _private_key_kind(body: str) -> str:
    if "PRIVATE KEY-----" not in body:
        return ""
    for match in PEM.finditer(body.replace(r"\n", "\n").replace(r"\r", "\r")):
        try:
            payload = base64.b64decode("".join(match["payload"].split()), validate=True)
        except (ValueError, binascii.Error):
            continue
        kind = match["kind"]
        if len(payload) < 48:
            continue
        if kind == "OPENSSH PRIVATE KEY":
            if payload.startswith(b"openssh-key-v1\0"):
                return kind
            continue
        if payload[0] != 0x30:  # DER SEQUENCE
            continue
        count = payload[1]
        if count < 128:
            length, offset = count, 2
        elif 1 <= (count & 127) <= 4:
            offset = 2 + (count & 127)
            length = int.from_bytes(payload[2:offset], "big")
        else:
            continue
        if length == len(payload) - offset and payload[offset] in (0x02, 0x30):
            return kind
    return ""


def _origin(entry: dict) -> str:
    scheme = entry["scheme"]
    host = entry["host"]
    authority = f"[{host}]" if ":" in host else host
    port = entry["port"]
    if port and (scheme, port) not in (("http", 80), ("https", 443), ("ws", 80), ("wss", 443)):
        authority += f":{port}"
    return f"{scheme}://{authority}"


def build_security_review(entries: list[dict], cookie_audit: dict, session_names: list[str]) -> dict:
    """List major evidence first, with conservative review priority for cookie observations."""
    findings = []
    entries_by_index = {entry["entry_index"]: entry for entry in entries}
    configured = set(session_names)

    def add(entry: dict, rule_id: str, title: str, subject: str, observation: str, fix: str, *,
            priority: str = "major", confidence: str = "high", same_site: str = "") -> None:
        status = str(entry["status"])
        findings.append({
            "rule_id": rule_id, "title": title, "priority": priority, "confidence": confidence,
            "entry_index": entry["entry_index"], "origin": _origin(entry), "subject": subject,
            "method": str(entry["method"]).strip().upper()[:16], "path": display_path(entry["path"]),
            "status": int(status) if re.fullmatch(r"[1-5][0-9]{2}", status) else None,
            "observation": observation, "remediation": fix, "same_site": same_site,
        })

    for entry in entries:
        if entry["scheme"] not in ("http", "https", "ws", "wss") or not entry["host"]:
            continue
        for param, samples in entry["query_param_samples"].items():
            canonical = URL_CREDENTIAL_CANONICAL.get(param.lower().replace("-", "").replace("_", ""))
            if canonical and any(_plausible_value(value) for value in samples):
                add(entry, "credential-in-url-query", "Credential-like value in URL query", canonical,
                    "An explicitly credential-named query parameter held a non-placeholder value.",
                    "Move credentials out of URLs, check log exposure, and rotate affected credentials if valid.",
                    confidence="medium")
        key_kind = _private_key_kind(entry["response_body_text"])
        if key_kind:
            add(entry, "private-key-material-in-response", "Private key material in response", key_kind,
                "The captured response contains a complete private-key envelope with a recognized binary structure.",
                "Remove private keys from client responses and rotate any real key that was exposed.")
        if not _cleartext_observed(entry):
            continue
        auth_scheme = _observed_authorization(entry)
        if auth_scheme:
            add(entry, "authorization-over-cleartext", "Authorization observed over cleartext", auth_scheme,
                "A completed HTTP or ws request included a credential in its Authorization header.",
                "Require HTTPS or wss before sending authentication and rotate affected credentials if exposed.")
        pairs = [pair for header in _headers(entry, "cookie") for pair in _extract_cookie_pairs(header)]
        seen = set()
        for name, value in pairs:
            if name in seen or not COOKIE_NAME_PATTERN.fullmatch(name) or not _plausible_value(value):
                continue
            if name not in configured and not is_likely_session_cookie(name):
                continue
            seen.add(name)
            add(entry, "session-cookie-over-cleartext", "Session-like cookie observed over cleartext", name,
                "The request sent a cookie with a configured or session-like name over cleartext.",
                "Verify what the cookie represents. Require HTTPS and set Secure on session cookies.",
                priority="major" if name in configured else "review", confidence="high" if name in configured else "medium")

    for item in cookie_audit["findings"]:
        evidence = item["evidence"]
        add(entries_by_index[evidence["entry_index"]], item["rule_id"], item["title"], item["cookie_name"],
            evidence["observation"], item["remediation"], priority="review",
            confidence="high" if item["session_identification"] == "configured_name" else "medium",
            same_site=evidence.get("same_site", ""))

    findings.sort(key=lambda item: (item["priority"] != "major", item["entry_index"], item["rule_id"], item["subject"]))
    counts = Counter(item["priority"] for item in findings)
    groups = finding_groups(findings)
    return {
        "schema_version": 1, "entries_checked": len(entries), "cookie_status": cookie_audit["status"],
        "entry_index_limit": max(entries_by_index, default=-1) + 1,
        "major_count": counts["major"], "review_count": counts["review"], "findings": findings,
        "groups": groups,
    }
