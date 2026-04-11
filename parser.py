"""Helpers for loading and parsing HAR files."""

from __future__ import annotations

import base64
import json
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlparse


def _stringify(value: object) -> str:
    """Return a safe string representation for parsed values."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    return str(value)


def _extract_header_map(headers: object) -> dict[str, str]:
    """Convert HAR header objects into a simple name-to-value mapping."""
    if not isinstance(headers, list):
        return {}

    header_map: dict[str, str] = {}

    for header in headers:
        if not isinstance(header, dict):
            continue

        name = _stringify(header.get("name", "")).strip()
        value = _stringify(header.get("value", ""))
        if not name:
            continue

        if name in header_map and value:
            header_map[name] = f"{header_map[name]}\n{value}" if header_map[name] else value
        else:
            header_map[name] = value

    return header_map


def _get_header_value(headers: dict[str, str], header_name: str) -> str:
    """Look up a header value case-insensitively."""
    for name, value in headers.items():
        if name.lower() == header_name.lower():
            return value
    return ""


def _safe_json_loads(text: str) -> object | None:
    """Parse JSON text safely."""
    if not isinstance(text, str) or not text.strip():
        return None

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _collect_json_key_paths(value: object) -> list[str]:
    """Collect recursive JSON key paths with stable ordering and deduplication."""
    paths: list[str] = []
    seen: set[str] = set()

    def add_path(path: str) -> None:
        if path and path not in seen:
            seen.add(path)
            paths.append(path)

    def visit(node: object, prefix: str = "") -> None:
        if isinstance(node, dict):
            for key, child in node.items():
                key_text = _stringify(key)
                path = f"{prefix}.{key_text}" if prefix else key_text
                add_path(path)
                visit(child, path)
            return

        if isinstance(node, list):
            list_path = f"{prefix}[]" if prefix else "[]"
            add_path(list_path)
            for item in node:
                visit(item, list_path)

    visit(value)
    return paths


def _extract_json_key_paths(text: str) -> list[str]:
    """Extract recursive key paths from a JSON string."""
    parsed = _safe_json_loads(text)
    if parsed is None:
        return []
    return _collect_json_key_paths(parsed)


def _dedupe_preserve_order(values: list[str]) -> list[str]:
    """Return values with duplicates removed while preserving order."""
    deduped: list[str] = []
    seen: set[str] = set()

    for value in values:
        if value not in seen:
            seen.add(value)
            deduped.append(value)

    return deduped


def _extract_post_data_params(post_data: object) -> tuple[list[str], dict[str, list[str]]]:
    """Extract parameter names and sample values from HAR postData.params."""
    if not isinstance(post_data, dict):
        return [], {}

    params = post_data.get("params", [])
    if not isinstance(params, list):
        return [], {}

    param_names: list[str] = []
    param_samples: dict[str, list[str]] = {}

    for param in params:
        if not isinstance(param, dict):
            continue

        name = _stringify(param.get("name", "")).strip()
        if not name:
            continue

        param_names.append(name)

        samples: list[str] = []
        value = param.get("value")
        file_name = param.get("fileName")

        if value not in (None, ""):
            samples.append(_stringify(value))
        if file_name not in (None, ""):
            samples.append(_stringify(file_name))

        if name not in param_samples:
            param_samples[name] = []

        for sample in samples:
            if sample not in param_samples[name]:
                param_samples[name].append(sample)

    return _dedupe_preserve_order(param_names), param_samples


def _extract_request_body_details(request: object) -> tuple[str, list[str], dict[str, list[str]]]:
    """Extract request body text plus param names and sample values."""
    if not isinstance(request, dict):
        return "", [], {}

    post_data = request.get("postData", {})
    if not isinstance(post_data, dict):
        return "", [], {}

    body_text = _stringify(post_data.get("text", ""))
    param_names, param_samples = _extract_post_data_params(post_data)

    if body_text:
        return body_text, param_names, param_samples

    if not param_names:
        return "", [], {}

    encoded_parts: list[str] = []
    for name in param_names:
        samples = param_samples.get(name, [])
        if samples:
            for sample in samples:
                encoded_parts.append(f"{name}={sample}")
        else:
            encoded_parts.append(name)

    return "&".join(encoded_parts), param_names, param_samples


def _extract_response_body_text(response: object) -> str:
    """Extract raw response body text, decoding base64 when necessary."""
    if not isinstance(response, dict):
        return ""

    content = response.get("content", {})
    if not isinstance(content, dict):
        return ""

    raw_text = content.get("text", "")
    if not isinstance(raw_text, str):
        return ""

    encoding = _stringify(content.get("encoding", "")).lower()
    if encoding != "base64":
        return raw_text

    try:
        decoded = base64.b64decode(raw_text, validate=False)
        return decoded.decode("utf-8", errors="replace")
    except (ValueError, TypeError):
        return raw_text


def _extract_cookie_names(cookie_header: str) -> list[str]:
    """Extract cookie names from a Cookie header value."""
    if not isinstance(cookie_header, str) or not cookie_header.strip():
        return []

    cookie = SimpleCookie()
    try:
        cookie.load(cookie_header)
        return list(cookie.keys())
    except (CookieError, ValueError):
        names: list[str] = []
        seen: set[str] = set()

        for part in cookie_header.split(";"):
            if "=" not in part:
                continue

            name = part.split("=", 1)[0].strip()
            if name and name not in seen:
                seen.add(name)
                names.append(name)

        return names


def _extract_set_cookie_names(set_cookie_header: str) -> list[str]:
    """Extract cookie names from a Set-Cookie header value."""
    if not isinstance(set_cookie_header, str) or not set_cookie_header.strip():
        return []

    names: list[str] = []
    seen: set[str] = set()
    reserved = {"path", "expires", "domain", "max-age", "secure", "httponly", "samesite"}

    for cookie_line in set_cookie_header.splitlines():
        candidate = cookie_line.strip()
        if not candidate or "=" not in candidate:
            continue

        name = candidate.split(";", 1)[0].split("=", 1)[0].strip()
        if name and name not in seen:
            seen.add(name)
            names.append(name)

    if names:
        return names

    for cookie_part in set_cookie_header.split(","):
        candidate = cookie_part.strip()
        if not candidate or "=" not in candidate:
            continue

        name = candidate.split(";", 1)[0].split("=", 1)[0].strip()
        if name and name.lower() not in reserved and name not in seen:
            seen.add(name)
            names.append(name)

    return names


def _resolve_content_types(response: object, response_headers: dict[str, str]) -> tuple[str, str]:
    """Resolve effective content type and mime type."""
    mime_type = ""

    if isinstance(response, dict):
        content = response.get("content", {})
        if isinstance(content, dict):
            mime_type = _stringify(content.get("mimeType", "")).strip()

    header_content_type = _get_header_value(response_headers, "Content-Type").strip()
    resolved_mime_type = mime_type or header_content_type
    content_type = resolved_mime_type

    return content_type, resolved_mime_type


def parse_har_file(file_path: str | Path) -> list[dict[str, object]]:
    """Load a HAR file and return cleaned request/response entry data."""
    path = Path(file_path)

    with path.open("r", encoding="utf-8") as har_file:
        data = json.load(har_file)

    log = data.get("log", {})
    if not isinstance(log, dict):
        return []

    raw_entries = log.get("entries", [])
    if not isinstance(raw_entries, list):
        return []

    cleaned_entries: list[dict[str, object]] = []

    for entry_index, entry in enumerate(raw_entries):
        if not isinstance(entry, dict):
            continue

        request = entry.get("request", {})
        response = entry.get("response", {})

        if not isinstance(request, dict):
            request = {}
        if not isinstance(response, dict):
            response = {}

        url = _stringify(request.get("url", ""))
        parsed_url = urlparse(url) if url else urlparse("")
        parsed_query = parse_qs(parsed_url.query, keep_blank_values=True)
        query_params = list(parsed_query.keys())
        query_param_samples = {
            name: [_stringify(value) for value in values]
            for name, values in parsed_query.items()
        }

        status = response.get("status", "")
        if not isinstance(status, (int, str)):
            status = ""

        request_headers = _extract_header_map(request.get("headers", []))
        response_headers = _extract_header_map(response.get("headers", []))

        request_body_text, request_body_param_names, request_body_param_samples = _extract_request_body_details(request)
        response_body_text = _extract_response_body_text(response)

        content_type, mime_type = _resolve_content_types(response, response_headers)

        request_body_keys = _extract_json_key_paths(request_body_text)
        if request_body_param_names:
            request_body_keys = _dedupe_preserve_order(request_body_keys + request_body_param_names)

        cleaned_entries.append(
            {
                "entry_index": entry_index,
                "started_at": _stringify(entry.get("startedDateTime", "")),
                "method": _stringify(request.get("method", "")),
                "url": url,
                "status": status,
                "scheme": parsed_url.scheme,
                "netloc": parsed_url.netloc,
                "host": parsed_url.hostname or "",
                "port": parsed_url.port or "",
                "path": parsed_url.path,
                "query_params": query_params,
                "query_param_samples": query_param_samples,
                "request_headers": request_headers,
                "response_headers": response_headers,
                "request_body_text": request_body_text,
                "response_body_text": response_body_text,
                "request_body_keys": request_body_keys,
                "request_body_param_samples": request_body_param_samples,
                "response_body_keys": _extract_json_key_paths(response_body_text),
                "request_cookie_names": _extract_cookie_names(_get_header_value(request_headers, "Cookie")),
                "response_set_cookie_names": _extract_set_cookie_names(
                    _get_header_value(response_headers, "Set-Cookie")
                ),
                "request_body_size": len(request_body_text),
                "response_body_size": len(response_body_text),
                "redirect_target": _get_header_value(response_headers, "Location"),
                "content_type": content_type,
                "mime_type": mime_type,
            }
        )

    return cleaned_entries
