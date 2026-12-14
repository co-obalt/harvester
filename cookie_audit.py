"""Audit session-cookie attributes using captured response headers."""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime
from email.utils import parsedate_to_datetime

from extractor import SESSION_NAME_PATTERN
from parser import COOKIE_NAME_PATTERN


SESSION_COOKIE_NAMES = {
    ".aspxauth",
    "access_token",
    "asp.net_sessionid",
    "id_token",
    "jsessionid",
    "phpsessid",
    "refresh_token",
    "session_id",
    "sessionid",
}
MISSING_SECURE_TITLE = "Session cookie missing Secure"
MISSING_SECURE_FIX = "Set the Secure attribute when issuing this cookie and serve the application over HTTPS."


def is_likely_session_cookie(name: str) -> bool:
    name = name.removeprefix("__Host-").removeprefix("__Secure-").lower()
    return (
        name in SESSION_COOKIE_NAMES
        or name.startswith("wordpress_logged_in_")
        or bool(SESSION_NAME_PATTERN.search(name))
    )


def _is_cookie_removal(cookie: dict[str, object], started_at: str) -> bool:
    if not cookie.get("value") or cookie["value"] == '""':
        return True

    max_age = str(cookie.get("max_age", ""))
    if re.fullmatch(r"-?[0-9]+", max_age):
        try:
            return int(max_age) <= 0
        except ValueError:
            pass

    expires = str(cookie.get("expires", ""))
    if not expires or not started_at:
        return False
    try:
        expiration = parsedate_to_datetime(expires)
        captured_at = datetime.fromisoformat(started_at)
        return expiration <= captured_at
    except (TypeError, ValueError, OverflowError):
        return False


def _cookie_issues(cookie: dict[str, object]) -> Iterator[dict[str, object]]:
    if not cookie["secure"]:
        issue = {
            "rule_id": "session-cookie-missing-secure",
            "title": MISSING_SECURE_TITLE,
            "remediation": MISSING_SECURE_FIX,
            "evidence": {"secure": False, "observation": "Set-Cookie lacked Secure"},
        }
        if str(cookie["samesite"]).lower() == "none":
            issue["title"] = "Session cookie sets SameSite=None without Secure"
            issue["evidence"] = {
                "secure": False,
                "same_site": "None",
                "observation": "Set-Cookie used SameSite=None without Secure, a combination browsers can reject.",
            }
        yield issue

    if not cookie["httponly"]:
        yield {
            "rule_id": "session-cookie-missing-httponly",
            "title": "Session cookie missing HttpOnly",
            "remediation": "Set HttpOnly on the session cookie so browser scripts cannot read it.",
            "evidence": {"http_only": False, "observation": "Set-Cookie lacked HttpOnly"},
        }


def audit_session_cookies(
    entries: list[dict[str, object]], session_cookie_names: list[str]
) -> dict[str, object]:
    """Report session-cookie issues with a reference to the original HAR entry."""
    explicit_names = set(session_cookie_names)
    findings: list[dict[str, object]] = []
    headers_inspected = 0
    headers_skipped = 0
    session_cookies_checked = 0

    for entry in entries:
        scheme = entry["scheme"]
        host = str(entry["host"])
        if scheme not in ("http", "https") or not host:
            continue
        authority = f"[{host}]" if ":" in host else host
        port = entry["port"]
        if port and (scheme, port) not in (("http", 80), ("https", 443)):
            authority = f"{authority}:{port}"
        origin = f"{scheme}://{authority}"

        cookies = entry["response_set_cookie_details"]
        if not isinstance(cookies, list):
            continue
        for cookie in cookies:
            name = str(cookie["name"])
            if cookie["folded"] or not COOKIE_NAME_PATTERN.fullmatch(name):
                headers_skipped += 1
                continue
            headers_inspected += 1

            explicitly_named = name in explicit_names
            if not (explicitly_named or is_likely_session_cookie(name)):
                continue
            if _is_cookie_removal(cookie, str(entry["started_at"])):
                continue
            session_cookies_checked += 1
            for issue in _cookie_issues(cookie):
                findings.append({
                    **issue,
                    "cookie_name": name,
                    "session_identification": "configured_name" if explicitly_named else "name_heuristic",
                    "evidence": {
                        "entry_index": entry["entry_index"],
                        "origin": origin,
                        "source": "response Set-Cookie",
                        **issue["evidence"],
                    },
                })

    status = "checked"
    if not headers_inspected:
        status = "no_set_cookie_evidence"
    elif not session_cookies_checked:
        status = "no_session_cookies_observed"

    return {
        "schema_version": 1,
        "status": status,
        "set_cookie_headers_inspected": headers_inspected,
        "set_cookie_headers_skipped": headers_skipped,
        "session_cookies_checked": session_cookies_checked,
        "findings": findings,
    }
