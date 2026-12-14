"""Helpers for loading and parsing HAR files."""

from __future__ import annotations

import base64
import json
import re
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlparse


COOKIE_NAME_PATTERN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
FOLDED_SET_COOKIE_PATTERN = re.compile(rf",\s*{COOKIE_NAME_PATTERN.pattern}\s*=")
EXTENSION_SCHEMES = {"chrome-extension", "moz-extension", "safari-web-extension", "ms-browser-extension"}
NETWORK_SCHEMES = {"http", "https", "ws", "wss"}
INITIATOR_PREFIXES = tuple(scheme + "://" for scheme in NETWORK_SCHEMES | EXTENSION_SCHEMES)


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


def _extract_set_cookie_details(set_cookie_header: str) -> list[dict[str, object]]:
    """Extract structured cookie metadata from Set-Cookie headers when available."""
    if not isinstance(set_cookie_header, str) or not set_cookie_header.strip():
        return []

    details: list[dict[str, object]] = []
    seen: set[tuple[object, ...]] = set()

    for cookie_line in set_cookie_header.splitlines():
        candidate = cookie_line.strip()
        if not candidate or "=" not in candidate:
            continue

        segments = [segment.strip() for segment in candidate.split(";") if segment.strip()]
        if not segments or "=" not in segments[0]:
            continue

        name, value = segments[0].split("=", 1)
        cookie_name = _stringify(name).strip()
        cookie_value = _stringify(value).strip()
        if not cookie_name:
            continue

        domain = ""
        path = ""
        samesite = ""
        max_age = ""
        expires = ""
        folded = bool(FOLDED_SET_COOKIE_PATTERN.search(candidate))
        secure = False
        httponly = False

        for segment in segments[1:]:
            attr_name, _, attr_value = segment.partition("=")
            attr_name = attr_name.strip().lower()
            attr_value = attr_value.strip()
            if attr_name == "secure":
                secure = True
            elif attr_name == "httponly":
                httponly = True
            elif attr_name == "domain":
                domain = attr_value
            elif attr_name == "path":
                path = attr_value
            elif attr_name == "samesite":
                samesite = attr_value
            elif attr_name == "max-age":
                max_age = attr_value
            elif attr_name == "expires":
                expires = attr_value

        detail_key = (
            cookie_name, domain, path, secure, httponly, samesite, bool(cookie_value), max_age, expires, folded
        )
        if detail_key in seen:
            continue
        seen.add(detail_key)
        details.append(
            {
                "name": cookie_name,
                "value": cookie_value,
                "domain": domain,
                "path": path,
                "secure": secure,
                "httponly": httponly,
                "samesite": samesite,
                "max_age": max_age,
                "expires": expires,
                "folded": folded,
            }
        )

    return details


def _extract_cookie_details(cookies: object) -> list[dict[str, object]]:
    """Extract structured cookie metadata from HAR cookie arrays."""
    if not isinstance(cookies, list):
        return []

    details: list[dict[str, object]] = []
    seen: set[tuple[str, str, str, bool, bool, str]] = set()

    for cookie in cookies:
        if not isinstance(cookie, dict):
            continue
        name = _stringify(cookie.get("name", "")).strip()
        if not name:
            continue
        value = _stringify(cookie.get("value", "")).strip()
        domain = _stringify(cookie.get("domain", "")).strip()
        path = _stringify(cookie.get("path", "")).strip()
        samesite = _stringify(cookie.get("sameSite", "")).strip()
        secure = bool(cookie.get("secure", False))
        httponly = bool(cookie.get("httpOnly", False))
        detail_key = (name, domain, path, secure, httponly, samesite)
        if detail_key in seen:
            continue
        seen.add(detail_key)
        details.append(
            {
                "name": name,
                "value": value,
                "domain": domain,
                "path": path,
                "secure": secure,
                "httponly": httponly,
                "samesite": samesite,
            }
        )

    return details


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


def _extract_first_initiator_url(node: object) -> str:
    """Walk Chromium-style initiator metadata and return the first useful URL."""
    if isinstance(node, dict):
        direct_url = _stringify(node.get("url", "")).strip()
        if direct_url.lower().startswith(INITIATOR_PREFIXES):
            return direct_url

        stack = node.get("stack", node)
        if isinstance(stack, dict):
            call_frames = stack.get("callFrames", [])
            if isinstance(call_frames, list):
                for frame in call_frames:
                    if not isinstance(frame, dict):
                        continue
                    frame_url = _stringify(frame.get("url", "")).strip()
                    if frame_url.lower().startswith(INITIATOR_PREFIXES):
                        return frame_url
            parent = stack.get("parent")
            if parent:
                nested = _extract_first_initiator_url(parent)
                if nested:
                    return nested

        for key in ("initiator", "_initiator"):
            nested = _extract_first_initiator_url(node.get(key))
            if nested:
                return nested

    if isinstance(node, list):
        for item in node:
            nested = _extract_first_initiator_url(item)
            if nested:
                return nested

    return ""


def _extract_request_provenance(entry: object, request_headers: dict[str, str]) -> dict[str, str]:
    """Extract lightweight initiator and chunk provenance from HAR entries."""
    if not isinstance(entry, dict):
        return {
            "initiator_type": "",
            "initiator_url": "",
            "initiator_script_name": "",
            "initiator_chunk_name": "",
            "lazy_route_hint": "",
        }

    initiator = entry.get("_initiator")
    if not isinstance(initiator, dict):
        initiator = entry.get("initiator", {})
    if not isinstance(initiator, dict):
        initiator = {}

    initiator_type = _stringify(initiator.get("type", "")).strip().lower()
    initiator_url = _extract_first_initiator_url(initiator)
    initiator_source = "initiator" if initiator_url else "referrer"
    if not initiator_url:
        initiator_url = _get_header_value(request_headers, "Referer").strip()
    if not initiator_url:
        initiator_url = _get_header_value(request_headers, "Referrer").strip()

    parsed_initiator = urlparse(initiator_url) if initiator_url else urlparse("")
    path = parsed_initiator.path or ""
    script_name = path.rsplit("/", 1)[-1] if path else ""
    chunk_name = ""
    if script_name.endswith(".js"):
        chunk_name = script_name

    lazy_route_hint = ""
    lowered_script_name = script_name.lower()
    for marker in (".chunk.", "-chunk.", ".async.", ".lazy.", "lazy-", "route-"):
        if marker in lowered_script_name:
            base_name = script_name.rsplit(".", 1)[0]
            for splitter in (".chunk", "-chunk", ".async", ".lazy"):
                if splitter in base_name.lower():
                    base_name = base_name[: base_name.lower().find(splitter)]
                    break
            for prefix in ("route-", "routes-", "lazy-", "page-"):
                if base_name.lower().startswith(prefix):
                    base_name = base_name[len(prefix):]
                    break
            lazy_route_hint = base_name.strip("-_.")
            break

    return {
        "initiator_type": initiator_type,
        "initiator_source": initiator_source if initiator_url else "",
        "initiator_url": initiator_url,
        "initiator_script_name": script_name,
        "initiator_chunk_name": chunk_name,
        "lazy_route_hint": lazy_route_hint,
    }


def parse_har_file(file_path: str | Path) -> list[dict[str, object]]:
    """Load a HAR file and return cleaned request/response entry data."""
    path = Path(file_path)

    with path.open("r", encoding="utf-8") as har_file:
        return parse_har_document(json.load(har_file))


def parse_har_document(data: dict[str, object]) -> list[dict[str, object]]:
    """Normalize a HAR document already loaded into memory."""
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
        set_cookie_header = "\n".join(
            value for name, value in response_headers.items() if name.lower() == "set-cookie"
        )
        provenance = _extract_request_provenance(entry, request_headers)

        request_body_text, request_body_param_names, request_body_param_samples = _extract_request_body_details(request)
        response_body_text = _extract_response_body_text(response)

        content_type, mime_type = _resolve_content_types(response, response_headers)

        request_body_keys = _extract_json_key_paths(request_body_text)
        if request_body_param_names:
            request_body_keys = _dedupe_preserve_order(request_body_keys + request_body_param_names)

        cleaned_entries.append(
            {
                "entry_index": entry_index,
                "page_ref": _stringify(entry.get("pageref", "")),
                "resource_type": _stringify(entry.get("_resourceType", "")),
                "server_ip": _stringify(entry.get("serverIPAddress") or entry.get("_serverIPAddress")),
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
                "request_cookie_details": _extract_cookie_details(request.get("cookies", [])),
                "response_set_cookie_names": _extract_set_cookie_names(set_cookie_header),
                "response_set_cookie_details": _extract_set_cookie_details(set_cookie_header),
                "request_body_size": len(request_body_text),
                "response_body_size": len(response_body_text),
                "redirect_target": _get_header_value(response_headers, "Location"),
                "content_type": content_type,
                "mime_type": mime_type,
                "initiator_type": provenance["initiator_type"],
                "initiator_source": provenance["initiator_source"],
                "initiator_url": provenance["initiator_url"],
                "initiator_script_name": provenance["initiator_script_name"],
                "initiator_chunk_name": provenance["initiator_chunk_name"],
                "lazy_route_hint": provenance["lazy_route_hint"],
            }
        )

    return cleaned_entries
