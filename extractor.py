"""Extract security-relevant artifacts and context from parsed HAR entries."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections import Counter
from urllib.parse import unquote, urlparse


JWT_PATTERN = re.compile(r"\b[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
CSRF_NAME_PATTERN = re.compile(r"(csrf|xsrf)", re.IGNORECASE)
SESSION_NAME_PATTERN = re.compile(
    r"(?:^|[-_\.])(session|sess|sid|refresh)(?:$|[-_\.])|connect\.sid",
    re.IGNORECASE,
)
API_KEY_NAME_PATTERN = re.compile(
    r"(api[-_]?key|apikey|x-api-key|token|secret|access[-_]?key|client[-_]?secret)",
    re.IGNORECASE,
)
LONG_TOKEN_PATTERN = re.compile(r"\b[A-Za-z0-9][A-Za-z0-9._-]{23,}\b")
URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
ROUTE_HINT_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])"
    r"((?:\.\./|\./|/)[A-Za-z0-9][A-Za-z0-9/_\-.~%]{0,160}(?:\?[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,120})?)"
)
SUBDOMAIN_PATTERN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE)
GRAPHQL_OPERATION_PATTERN = re.compile(
    r"\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)?",
    re.IGNORECASE,
)
GRAPHQL_ROOT_BLOCK_PATTERN = re.compile(
    r"\b(?:query|mutation|subscription)\b(?:\s+[A-Za-z_][A-Za-z0-9_]*)?(?:\s*\([^)]*\))?\s*\{(.*)\}",
    re.IGNORECASE | re.DOTALL,
)
GRAPHQL_FIELD_TOKEN_PATTERN = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
INTROSPECTION_PATTERN = re.compile(r"__schema|__type", re.IGNORECASE)
VERSION_PATTERN = re.compile(r"(?:^|/)(v[0-9]+)(?:/|$)", re.IGNORECASE)
ROLE_PERMISSION_PATTERN = re.compile(r"(role|permission|scope|admin|staff|superuser)", re.IGNORECASE)
ENV_CONFIG_PATTERN = re.compile(r"(env|config|feature|flag|setting|toggle|manifest|bootstrap)", re.IGNORECASE)
OBJECT_ID_PATTERN = re.compile(r"\b(?:usr|org|acct|team|proj|inv|file)?[_-]?[A-Fa-f0-9]{8,}\b")
HIGH_VALUE_CONFIG_KEY_PATTERN = re.compile(
    r"(accesstoken|access_token|signature|tenantid|tenant_id|projectid|project_id|personaid|persona_id|widgetid|widget_id|clientid|client_id|bootstrap|livechat)",
    re.IGNORECASE,
)
BOOTSTRAP_KEY_PATTERN = re.compile(r"(bootstrap|widget|persona|project|tenant|clientid|client_id)", re.IGNORECASE)
SECRETISH_KEY_PATTERN = re.compile(r"(token|signature|secret|key)", re.IGNORECASE)

SENSITIVE_PATH_MARKERS = (
    "/v1/",
    "/v2/",
    "/v3/",
    "/api/",
    "/graphql",
    "/admin",
    "/internal",
    "/debug",
    "/config",
    "/manage",
    "/staff",
    "/superuser",
    "/swagger",
    "/openapi",
    "/.env",
)

STORAGE_HINTS = (
    "s3",
    "amazonaws.com",
    "storage.googleapis",
    "cloudfront.net",
    "blob.core",
    "supabase",
    "r2.dev",
    "digitaloceanspaces.com",
)

INTERESTING_PATH_HINTS = (
    "bootstrap",
    "config",
    "manifest",
    "feature",
    "flag",
    "permission",
    "permissions",
    "me",
    "profile",
    "org",
    "organization",
    "session",
)

AUTH_PATH_HINTS = (
    "auth",
    "oauth",
    "login",
    "logout",
    "token",
    "session",
    "clientid",
    "client-id",
    "currentuser",
    "current-user",
    "userinfo",
    "user-info",
    "isflogin",
)

PRIMARY_HOST_STOPWORDS = {
    "api",
    "www",
    "app",
    "prod",
    "staging",
    "dev",
    "test",
    "internal",
    "localhost",
}

THIRD_PARTY_HINTS = (
    "googleapis.com",
    "cloudfront.net",
    "stripe.com",
    "sentry.io",
    "auth0.com",
    "okta.com",
    "supabase.co",
    "amazonaws.com",
    "segment.com",
    "mixpanel.com",
    "intercom.io",
    "datadoghq.com",
    "newrelic.com",
)

NOISY_HOST_LABELS = {
    "react",
    "sreact",
    "fragment",
    "suspense",
    "metadata",
    "metadataoutlet",
    "prx",
    "pu",
    "cvvt",
}

TELEMETRY_HOST_HINTS = (
    "posthog",
    "analytics",
    "segment",
    "mixpanel",
    "contentsquare",
    "googletagmanager",
    "doubleclick",
    "google-analytics",
    "r.letterbook.ai",
)

TRACKING_COOKIE_HINTS = (
    "_ga",
    "_gid",
    "_gat",
    "_gcl",
    "_fbp",
    "_hj",
    "ph_",
    "posthog",
    "analytics",
    "segment",
    "mixpanel",
    "intercom",
)

MARKETING_COOKIE_HINTS = (
    "__hssc",
    "__hstc",
    "hubspot",
    "_fbp",
    "_gcl",
    "ads",
)

ROUTE_ROOT_HINTS = (
    "auth",
    "login",
    "register",
    "signup",
    "docs",
    "help",
    "support",
    "dashboard",
    "settings",
    "profile",
    "billing",
    "livechat",
)

IDENTITY_QUERY_HINTS = (
    "token",
    "client_id",
    "clientid",
    "email",
    "accountid",
    "account_id",
    "state",
    "code",
    "cas",
)

BOOTSTRAP_QUERY_HINTS = ("pid", "bs", "widget", "widgetid", "widget_id", "projectid", "project_id", "tenantid", "tenant_id")
TRACKING_QUERY_HINTS = ("utm_", "gclid", "fbclid", "msclkid", "ref", "source", "_ga")

STATIC_ASSET_EXTENSIONS = (
    ".js",
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".map",
)

FRONTEND_ROUTE_STOPWORDS = {
    "html",
    "body",
    "head",
    "div",
    "script",
    "style",
    "url",
    "text",
    "title",
    "root",
    "download",
    "message",
    "default",
    "return",
    "runtime",
    "requirements",
    "intlshape",
    "appendonsend",
}

TELEMETRY_PATH_HINTS = (
    "/record/",
    "/track/",
    "/engage/",
    "/pageview",
    "/v2/events",
    "/g/collect",
    "/rmkt/collect/",
    "/ccm/collect",
    "/pagead/",
    "/log",
)

API_PATH_MARKERS = (
    "/api/",
    "/api_v1/",
    "/api_v2/",
    "/api_v3/",
    "/graphql",
    "/auth/",
    "/trpc/",
    "/rpc/",
    "/v1/",
    "/v2/",
    "/v3/",
)


def _safe_text(value: object) -> str:
    """Return a safe string value."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    return str(value)


def _dedupe_preserve_order(values: list[str]) -> list[str]:
    """Deduplicate a list while preserving stable order."""
    seen: set[str] = set()
    deduped: list[str] = []

    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        deduped.append(value)

    return deduped


def _sorted_unique(values: set[str]) -> list[str]:
    """Return a sorted list from a set of strings."""
    return sorted(value for value in values if value)


def _as_headers(headers: object) -> dict[str, str]:
    """Normalize headers into a simple dictionary."""
    if isinstance(headers, dict):
        return {
            _safe_text(name): _safe_text(value)
            for name, value in headers.items()
            if _safe_text(name).strip()
        }
    return {}


def _find_header_value(headers: dict[str, str], header_name: str) -> str:
    """Return a header value using case-insensitive matching."""
    for name, value in headers.items():
        if name.lower() == header_name.lower():
            return value
    return ""


def _relevant_header_texts(headers: dict[str, str]) -> list[str]:
    """Collect header values that often contain routes, hosts, or useful references."""
    interesting_names = {
        "location",
        "link",
        "origin",
        "referer",
        "referrer",
        "x-original-url",
        "x-rewrite-url",
        "content-security-policy",
        "content-location",
    }
    texts: list[str] = []
    for name, value in headers.items():
        lowered = name.lower()
        if lowered in interesting_names and value:
            texts.append(value)
    return texts[:10]


def _normalize_status(status: object) -> str:
    """Normalize status values for comparison."""
    if isinstance(status, int):
        return str(status)
    if isinstance(status, str):
        return status.strip()
    return ""


def _as_string_list(value: object) -> list[str]:
    """Normalize an arbitrary value into a list of strings."""
    if not isinstance(value, list):
        return []
    return [_safe_text(item) for item in value if _safe_text(item)]


def _merge_list_field(target: dict[str, object], key: str, values: list[str]) -> None:
    """Merge values into a list field with stable deduplication."""
    current = _as_string_list(target.get(key, []))
    target[key] = _dedupe_preserve_order(current + values)


def _merge_mapping_list_field(target: dict[str, object], key: str, values: object) -> None:
    """Merge a dict[str, list[str]] field while preserving order."""
    current = target.get(key, {})
    current_map = current if isinstance(current, dict) else {}
    merged: dict[str, list[str]] = {
        _safe_text(name): _as_string_list(samples)
        for name, samples in current_map.items()
        if _safe_text(name)
    }

    if isinstance(values, dict):
        for name, samples in values.items():
            name_text = _safe_text(name)
            if not name_text:
                continue
            incoming = _as_string_list(samples)
            merged[name_text] = _dedupe_preserve_order(merged.get(name_text, []) + incoming)

    target[key] = merged


def _header_items(headers: dict[str, str]) -> list[tuple[str, str]]:
    """Return header items safely."""
    return [(_safe_text(name), _safe_text(value)) for name, value in headers.items()]


def _mask_secret(value: str, prefix: int = 6, suffix: int = 4) -> str:
    """Mask a secret-like value for safer output."""
    if len(value) <= prefix + suffix:
        return value
    return f"{value[:prefix]}...{value[-suffix:]}"


def _mask_auth_header_value(value: str) -> str:
    """Mask Authorization header values before including them in output."""
    stripped = value.strip()
    if not stripped:
        return ""

    parts = stripped.split(None, 1)
    if len(parts) == 2:
        scheme, token = parts
        return f"{scheme} {_mask_secret(token)}"
    return _mask_secret(stripped)


def _extract_urls(text: str) -> list[str]:
    """Extract absolute URLs from text."""
    if not text:
        return []
    return _dedupe_preserve_order(URL_PATTERN.findall(text))


def _extract_relative_url_hints(text: str) -> list[str]:
    """Extract relative URL hints from text."""
    if not text:
        return []

    matches = re.findall(r'["\']((?:/|\.\./)[A-Za-z0-9/_\-.?=&%]+)["\']', text)
    return _dedupe_preserve_order([match for match in matches if match.startswith("/")])


def _extract_hash_route_hints(text: str) -> list[str]:
    """Extract SPA hash-route hints such as #/auth/register."""
    if not text:
        return []

    hints: list[str] = []
    for match in re.finditer(r"#(/?[A-Za-z0-9][A-Za-z0-9/_\-.~%]{0,120})", text):
        candidate = match.group(1) or ""
        normalized = _normalize_path_hint(candidate if candidate.startswith("/") else f"/{candidate}")
        segments = [segment.lower() for segment in normalized.strip("/").split("/") if segment] if normalized else []
        if normalized and segments and not all(segment in FRONTEND_ROUTE_STOPWORDS for segment in segments):
            hints.append(f"#{normalized}")
    return _dedupe_preserve_order(hints)[:25]


def _trim_candidate_suffix(value: str) -> str:
    """Trim trailing punctuation commonly attached to inline paths or URLs."""
    trimmed = value.rstrip(".,;:)]}'\"")
    return trimmed


def _is_static_asset_path(path: str) -> bool:
    """Check whether a path is clearly a static asset rather than business logic."""
    lowered = path.lower().split("?", 1)[0]
    return any(lowered.endswith(extension) for extension in STATIC_ASSET_EXTENSIONS)


def _is_telemetry_like_path(path: str) -> bool:
    """Check whether a path looks like telemetry, replay, or tracking traffic."""
    lowered = path.lower()
    return any(hint in lowered for hint in TELEMETRY_PATH_HINTS)


def _looks_like_noisy_path_segment(segment: str) -> bool:
    """Detect opaque high-entropy path segments that are unlikely to be real routes."""
    if not segment or len(segment) < 12:
        return False
    if not re.fullmatch(r"[A-Za-z0-9_-]+", segment):
        return False

    has_upper = any(character.isupper() for character in segment)
    has_lower = any(character.islower() for character in segment)
    has_digit = any(character.isdigit() for character in segment)
    unique_ratio = len(set(segment)) / len(segment)

    if len(segment) >= 16 and has_upper and has_lower and has_digit and unique_ratio > 0.55:
        return True
    if len(segment) >= 24 and unique_ratio > 0.65:
        return True

    return False


def _has_human_readable_path_segment(segments: list[str]) -> bool:
    """Check whether at least one segment looks like a real route name."""
    for segment in segments:
        if re.search(r"[a-z]{3,}", segment):
            return True
        if "-" in segment and re.search(r"[a-z]{2,}", segment):
            return True
    return False


def _is_human_readable_root_segment(segment: str) -> bool:
    """Check whether the first path segment looks like a real route root."""
    return bool(re.search(r"[a-z]{3,}", segment) or ("-" in segment and re.search(r"[a-z]{2,}", segment)))


def _normalize_path_hint(candidate: str) -> str:
    """Normalize a path-like hint and drop noisy/static candidates."""
    text = _trim_candidate_suffix(candidate.strip())
    for _ in range(2):
        text = unquote(text)
    if not text or " " in text:
        return ""

    if not text.startswith(("/", "./", "../")):
        return ""
    while text.startswith("../"):
        text = text[2:]
    while text.startswith("./"):
        text = text[1:]
    if not text.startswith("/"):
        text = f"/{text.lstrip('/')}"

    parsed = urlparse(text)
    path = parsed.path.strip()
    if not path or path == "/":
        return ""
    if len(path) > 160:
        return ""
    if any(path.lower().endswith(extension) for extension in STATIC_ASSET_EXTENSIONS):
        return ""

    segments = [segment for segment in path.split("/") if segment]
    if not segments or len(segments) > 6:
        return ""
    if any(" " in segment for segment in segments):
        return ""
    if "." in segments[0] and segments[0] != ".well-known":
        return ""
    if len(segments) == 1 and len(segments[0]) > 32:
        return ""
    if any(len(segment) > 40 and re.fullmatch(r"[A-Za-z0-9_-]+", segment) for segment in segments):
        return ""
    if any(_looks_like_noisy_path_segment(segment) for segment in segments):
        return ""
    if len(segments) == 1 and not _is_api_like_path(path):
        segment = segments[0]
        if segment != segment.lower():
            return ""
        if any(character.isdigit() for character in segment) and not re.fullmatch(r"v\d+", segment):
            return ""
    if len(segments) > 1 and not _is_api_like_path(path) and not _is_human_readable_root_segment(segments[0]):
        return ""
    if not _is_api_like_path(path) and not _has_human_readable_path_segment(segments):
        return ""
    if not _is_api_like_path(path):
        first_segment = segments[0].lower()
        if first_segment in FRONTEND_ROUTE_STOPWORDS:
            return ""

    return path


def _is_api_like_path(path: str) -> bool:
    """Check whether a path looks API-oriented."""
    lowered = path.lower()
    if any(marker in lowered for marker in API_PATH_MARKERS):
        return True

    # Support API-style routes used by many SPAs and internal apps even when they
    # do not literally contain "/api/". Keep this conservative to avoid matching
    # obvious frontend pages.
    segments = [segment for segment in lowered.split("/") if segment]
    if not segments:
        return False

    first_segment = segments[0]
    if first_segment in {"n", "m"} and len(segments) >= 2 and segments[1] in {"internal", "rpc", "auth"}:
        return True

    backendish_terms = {"internal", "graphql", "oauth2", "oauth", "rpc", "trpc"}
    if any(term in segments for term in backendish_terms):
        return True

    if first_segment.startswith("api_v") or first_segment.startswith("api-"):
        return True

    return False


def _looks_like_auth_adjacent_path(path: str) -> bool:
    """Detect auth/session/bootstrap routes beyond explicit login endpoints."""
    lowered_path = path.lower()
    compact_path = lowered_path.replace("-", "").replace("_", "")

    if any(hint in lowered_path for hint in AUTH_PATH_HINTS):
        return True

    if any(hint in compact_path for hint in ("userinfo", "currentuser", "clientid", "isflogin")):
        return True

    return False


def _looks_like_auth_bootstrap_probe(path: str, status: str, response_body_text: str) -> bool:
    """Identify startup/session-state checks that often return 401 before login."""
    if status != "401":
        return False

    lowered_path = path.lower()
    lowered_body = response_body_text.lower()

    path_signals = (
        "userinfo",
        "user-info",
        "current",
        "profile",
        "subscription",
        "session",
        "login",
        "isflogin",
        "oauth",
        "clientid",
        "client-id",
    )
    body_signals = ("invalid token", "unauthorized", '"code":101', '"code": 101')

    return any(signal in lowered_path for signal in path_signals) and any(signal in lowered_body for signal in body_signals)


def _extract_route_like_hints(text: str) -> list[str]:
    """Extract route-like path references from text without pulling static assets."""
    if not text:
        return []

    filtered: list[str] = []
    for match in ROUTE_HINT_PATTERN.finditer(text):
        candidate = match.group(1)
        if not candidate or candidate.startswith(("http://", "https://")):
            continue
        normalized = _normalize_path_hint(candidate)
        if not normalized:
            continue
        lowered = normalized.lower()
        if lowered.startswith(("//", "/_next/", "/favicon", "/images/", "/assets/", "/static/")):
            continue
        filtered.append(normalized)

    return _dedupe_preserve_order(filtered)[:50]


def _extract_paths_from_urls(urls: list[str], primary_hosts: set[str]) -> list[str]:
    """Extract relevant path hints from absolute URLs."""
    paths: list[str] = []
    primary_roots = {_extract_host_root(host) for host in primary_hosts if host}

    for url in urls:
        parsed = urlparse(url)
        host = _normalize_host_for_compare(parsed.hostname or parsed.netloc)
        if not host:
            continue
        host_root = _extract_host_root(host)
        same_app = host_root in primary_roots
        if not same_app and not _is_external_host(host, primary_hosts):
            continue

        path_hint = _normalize_path_hint(parsed.path)
        if not path_hint:
            path_hint = ""
        if path_hint and (same_app or _is_api_like_path(path_hint)):
            paths.append(path_hint)
        if parsed.fragment:
            for hash_hint in _extract_hash_route_hints(f"#{parsed.fragment}"):
                stripped = hash_hint[1:]
                if stripped and (same_app or _is_api_like_path(stripped)):
                    paths.append(stripped)

        query_candidates = re.findall(r"(?:^|[=&])[^=&]+=(/[^&]+|https?%3A%2F%2F[^&]+)", parsed.query, re.IGNORECASE)
        for query_candidate in query_candidates:
            decoded_candidate = unquote(query_candidate)
            if decoded_candidate.startswith(("http://", "https://")):
                paths.extend(_extract_paths_from_urls([decoded_candidate], primary_hosts))
                continue
            normalized_query_path = _normalize_path_hint(decoded_candidate)
            if normalized_query_path and (same_app or _is_api_like_path(normalized_query_path)):
                paths.append(normalized_query_path)

    return _dedupe_preserve_order(paths)[:50]


def _chunk_name_to_route_hint(chunk_name: str) -> str:
    """Turn a lazy chunk filename into a lightweight route/module hint."""
    cleaned = _safe_text(chunk_name).strip().lower()
    if not cleaned.endswith(".js"):
        return ""
    stem = cleaned.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    for marker in (".chunk", "-chunk", ".async", ".lazy"):
        if marker in stem:
            stem = stem.split(marker, 1)[0]
    for prefix in ("route-", "routes-", "page-", "pages-", "lazy-"):
        if stem.startswith(prefix):
            stem = stem[len(prefix):]
    stem = stem.strip("-_.")
    if not stem or stem.isdigit():
        return ""
    if not any(hint in stem for hint in ROUTE_ROOT_HINTS):
        return ""
    return f"/{stem.replace('.', '/').replace('_', '/').replace('-', '/')}".replace("//", "/")


def _classify_parameter_name(name: str) -> tuple[str, str, bool]:
    """Classify interesting query/body parameters for analyst review."""
    lowered = name.lower().strip()
    if not lowered:
        return "unknown", "Unknown", False
    if lowered in {"countrycode", "country", "size", "page", "pagenum", "limit", "offset", "provider"}:
        return "unknown", "Unknown", False
    if lowered.startswith("utm_") or lowered in {"gclid", "fbclid", "msclkid"}:
        return "tracking", "Tracking", False
    if lowered in {"client_id", "access_token", "id_token", "refresh_token", "state", "nonce", "cas"}:
        return "identity_or_oauth", "Identity/OAuth", True
    if any(token in lowered for token in ("oauth", "token", "client_secret", "code_challenge", "code_verifier")):
        return "identity_or_oauth", "Identity/OAuth", True
    if lowered in {"pid", "bs", "appid", "sitekey"}:
        return "widget_or_bootstrap", "Widget/Bootstrap", True
    if any(token in lowered for token in ("widget", "tenant", "project", "persona", "bootstrap", "livechat")):
        return "widget_or_bootstrap", "Widget/Bootstrap", True
    if any(token in lowered for token in ("email", "accountid", "account_id", "customeremail", "supportemail", "subscriptionid", "businesswebsite")):
        return "account_identifier", "Account/Customer Identifier", True
    if lowered.startswith("client_betas"):
        return "feature_flag", "Feature Flag / Client Capability", False
    if lowered.startswith(TRACKING_QUERY_HINTS) or any(token in lowered for token in TRACKING_QUERY_HINTS):
        return "tracking", "Tracking", False
    if lowered == "key":
        return "api_key_material", "API Key Material", True
    if any(token in lowered for token in ("sig", "secret", "code", "key", "cas")):
        return "unknown_sensitive", "Unknown but Sensitive-Looking", True
    return "unknown", "Unknown", False


def _add_parameter_finding(
    findings: list[dict[str, object]],
    seen: set[tuple[str, str, str, str]],
    *,
    name: str,
    value: str,
    source: str,
    endpoint_path: str,
    endpoint_url: str,
) -> None:
    """Add a parameter finding when it looks useful enough to preserve."""
    classification, label, sensitive = _classify_parameter_name(name)
    if _is_telemetry_like_path(endpoint_path) and classification in {"widget_or_bootstrap", "unknown"}:
        return
    if classification == "tracking":
        return
    if classification == "unknown" and (not value or source == "query parameter"):
        return
    key = (classification, name, source, endpoint_path)
    if key in seen:
        return
    seen.add(key)
    findings.append(
        {
            "name": name,
            "value": value,
            "source": source,
            "classification": classification,
            "label": label,
            "sensitive": sensitive,
            "endpoint": endpoint_path,
            "url": endpoint_url,
        }
    )


def _classify_auth_artifact(
    label: str,
    found_in: str,
    value: str,
    endpoint_url: str = "",
    source_name: str = "",
) -> tuple[str, str]:
    """Classify auth artifacts into analyst-facing buckets."""
    lowered_label = label.lower()
    lowered_source = found_in.lower()
    lowered_value = value.lower()
    lowered_url = endpoint_url.lower()
    lowered_name = source_name.lower().strip()
    if lowered_value.startswith("pk_"):
        return "publishable_api_key", "Publishable API Key"
    if lowered_value.startswith(("sk_", "rk_")):
        return "secret_api_key", "Secret API Key"
    if "jwt" in lowered_label and any(token in lowered_url + " " + lowered_source for token in ("google/oauth2", "accounts.google.com", "request body")):
        return "third_party_identity_jwt", "Third-Party Identity JWT"
    if "jwt" in lowered_label and "cookie" in lowered_source:
        return "jwt_session_cookie", "JWT-Bearing Session Cookie"
    if "basic auth" in lowered_label and any(token in lowered_source for token in ("header", "authorization")):
        if any(token in lowered_source + " " + lowered_value + " " + lowered_url for token in ("telemetry", "replay", "analytics", "mixpanel", "/record/")):
            return "telemetry_basic_auth", "Telemetry/Replay Basic Auth"
        return "basic_auth", "Basic Auth"
    if lowered_name in {"state", "g_state"}:
        return "oauth_state", "OAuth State"
    if lowered_name in {"client_id", "cas", "nonce"} or any(token in lowered_label + " " + lowered_source for token in ("oauth", "client", "state")):
        return "oauth_bootstrap", "OAuth/Bootstrap Identifier"
    if lowered_name in {"bs", "pid", "appid"}:
        return "bootstrap_token", "OAuth/Bootstrap Auxiliary Value"
    if lowered_name == "sitekey":
        return "bootstrap_token", "Widget / Captcha Site Key"
    if lowered_name.startswith("client_betas"):
        return "feature_flag", "Feature Flag / Client Capability"
    if "session" in lowered_label or "cookie" in lowered_source:
        return "app_session", "App Session Artifact"
    if any(token in lowered_source for token in ("query", "param")) and any(token in lowered_label + " " + lowered_value for token in ("ga", "utm", "fbclid", "gclid")):
        return "analytics_token", "Analytics Token"
    return "secret_or_token", "Secret/Token"


def _looks_like_auth_cookie_name(name: str) -> bool:
    """Detect cookies that likely carry auth or session state."""
    lowered = name.lower().strip()
    if _looks_like_session_name(lowered):
        return True
    return lowered in {"_token", "token", "id_token", "access_token", "refresh_token"}


def _infer_first_party_hosts(entries: list[dict[str, object]]) -> tuple[set[str], set[str]]:
    """Infer primary app hosts and asset/CDN hosts from real traffic patterns."""
    host_scores: Counter[str] = Counter()
    request_counts: Counter[str] = Counter()

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        host = _sanitize_host(_safe_text(entry.get("host", "")))
        path = _safe_text(entry.get("path", ""))
        content_type = _safe_text(entry.get("content_type", "")).lower()
        if not host or _is_telemetry_host(host):
            continue
        request_counts[host] += 1
        if any(hint in host for hint in THIRD_PARTY_HINTS) or any(
            token in host for token in ("stripe.com", "google.com", "google-analytics.com", "hcaptcha.com", "px-cloud.net")
        ):
            continue
        if _is_api_like_path(path):
            host_scores[host] += 4
        if "application/json" in content_type:
            host_scores[host] += 2
        if "text/html" in content_type or path in {"/", "/vdesk"}:
            host_scores[host] += 2
        if _safe_text(entry.get("redirect_target", "")):
            host_scores[host] += 1

    if not host_scores:
        return set(), set()

    primary_app_hosts: set[str] = set()
    top_score = host_scores.most_common(1)[0][1]
    for host, score in host_scores.items():
        if score >= max(6, int(top_score * 0.4)):
            primary_app_hosts.add(host)

    asset_hosts: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        host = _sanitize_host(_safe_text(entry.get("host", "")))
        path = _safe_text(entry.get("path", ""))
        initiator_url = _safe_text(entry.get("initiator_url", ""))
        if not host or host in primary_app_hosts or _is_telemetry_host(host):
            continue
        if any(token in host for token in ("stripe.com", "google.com", "hcaptcha.com", "px-cloud.net")):
            continue
        if not (host.startswith(("cdn.", "assets.", "static.")) or _is_static_asset_path(path)):
            continue
        initiator_host = _sanitize_host(urlparse(initiator_url).hostname or "")
        if initiator_host in primary_app_hosts or request_counts[host] >= 5:
            asset_hosts.add(host)

    return primary_app_hosts, asset_hosts


def _is_frontend_route_candidate(path: str) -> bool:
    """Keep frontend route inventory focused on human-meaningful app pages."""
    normalized = _normalize_path_hint(path)
    if not normalized or _is_api_like_path(normalized) or _is_static_asset_path(normalized) or _is_telemetry_like_path(normalized):
        return False
    segments = [segment.lower() for segment in normalized.strip("/").split("/") if segment]
    if not segments:
        return False
    if len(segments) == 1 and segments[0] in FRONTEND_ROUTE_STOPWORDS:
        return False
    if any(segment in FRONTEND_ROUTE_STOPWORDS for segment in segments if len(segment) <= 4):
        return False
    if any(hint in normalized.lower() for hint in ("/docs", "/help", "/auth", "/account", "/member", "/report", "/inbox", "/outbound", "/automation", "/template", "/vdesk")):
        return True
    return len(segments) >= 1 and any(re.search(r"[a-z]{3,}", segment) for segment in segments)


def _extract_subdomain_candidates(text: str, primary_hosts: set[str]) -> list[str]:
    """Extract likely host references from text."""
    if not text:
        return []

    candidates: list[str] = []
    primary_roots = {_extract_host_root(host) for host in primary_hosts if host}
    for match in SUBDOMAIN_PATTERN.finditer(text):
        candidate = match.group(0)
        start_index = match.start()
        if start_index > 0 and text[start_index - 1] == "@":
            continue
        lowered = _normalize_host_for_compare(candidate)
        labels = [label for label in lowered.split(".") if label]
        if len(labels) < 2:
            continue
        if labels[-1] in {"json", "js", "css", "png", "jpg", "jpeg", "gif", "svg", "map", "woff", "woff2"}:
            continue
        if any(label in NOISY_HOST_LABELS for label in labels):
            continue
        if any(not re.fullmatch(r"[a-z0-9-]+", label) for label in labels):
            continue
        if any(not re.search(r"[a-z0-9]", label) for label in labels):
            continue
        if labels[0][0].isdigit():
            continue
        if not re.search(r"[a-z]", labels[0]):
            continue
        if labels[-1].isdigit():
            continue
        if lowered in {"localhost", "www.w3.org"}:
            candidates.append(lowered)
            continue
        if _is_reference_host(lowered):
            continue
        if lowered.endswith((".js", ".css", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".woff")):
            continue
        if _is_telemetry_host(lowered):
            continue
        root = _extract_host_root(lowered)
        if root in primary_roots or _is_external_host(lowered, primary_hosts):
            candidates.append(lowered)

    return _dedupe_preserve_order(candidates)


def _is_useful_interesting_url(url: str) -> bool:
    """Filter URLs down to those likely useful for attack-surface analysis."""
    lowered = url.lower()
    if not lowered:
        return False
    if any(token in lowered for token in ("`", ")}return", ");return", ";var", "/css_logical_properties.")):
        return False

    static_hints = ("/_next/static/", ".js?", ".css?", ".woff", ".svg", ".png", ".jpg", ".jpeg", ".gif")
    if any(hint in lowered for hint in static_hints):
        return False

    useful_hints = (
        "/api/",
        "/auth/",
        "/graphql",
        "oauth",
        "client_id=",
        "redirect_uri=",
        "code_challenge",
        "storage.googleapis",
        "amazonaws.com",
        "cloudfront.net",
        "blob.core",
        "supabase",
    )

    if any(hint in lowered for hint in useful_hints):
        return True

    if lowered.startswith("http://") or lowered.startswith("https://"):
        parsed = urlparse(url)
        return bool(parsed.netloc)

    return False


def _is_telemetry_host(host: str) -> bool:
    """Check whether a host is likely telemetry or analytics infrastructure."""
    lowered = _normalize_host_for_compare(host)
    return any(hint in lowered for hint in TELEMETRY_HOST_HINTS)


def _is_tracking_cookie_name(cookie_name: str) -> bool:
    """Check whether a cookie name looks like analytics or telemetry state."""
    lowered = cookie_name.lower()
    return any(hint in lowered for hint in TRACKING_COOKIE_HINTS)


def _is_marketing_cookie_name(cookie_name: str) -> bool:
    """Check whether a cookie name looks marketing-oriented."""
    lowered = cookie_name.lower()
    return any(hint in lowered for hint in MARKETING_COOKIE_HINTS)


def _sanitize_host(host: str) -> str:
    """Normalize host-like values and drop malformed remnants."""
    cleaned = _normalize_host_for_compare(host)
    if not cleaned:
        return ""
    if cleaned.endswith("."):
        cleaned = cleaned[:-1]
    return cleaned


def _classify_host_role(host: str, primary_app_hosts: set[str], asset_hosts: set[str] | None = None) -> str:
    """Classify hosts into analyst-facing roles."""
    normalized_host = _sanitize_host(host)
    if not normalized_host:
        return "unknown_external"

    normalized_primaries = {_sanitize_host(item) for item in primary_app_hosts if _sanitize_host(item)}
    normalized_assets = {_sanitize_host(item) for item in (asset_hosts or set()) if _sanitize_host(item)}
    primary_roots = {_extract_host_root(item) for item in normalized_primaries}
    host_root = _extract_host_root(normalized_host)
    labels = [label for label in normalized_host.split(".") if label]

    if normalized_host in normalized_primaries:
        return "first_party_app"

    if normalized_host in normalized_assets:
        return "first_party_asset_or_cdn"

    if labels[:1] and labels[0] in {"cdn", "assets", "static"} and host_root in primary_roots:
        return "first_party_asset_or_cdn"

    if _is_telemetry_host(normalized_host) or any(token in normalized_host for token in ("contentsquare", "mixpanel", "google-analytics")):
        return "third_party_telemetry"

    if any(token in normalized_host for token in ("doubleclick", "hubspot", "facebook", "googleadservices")):
        return "third_party_marketing"

    if normalized_host == "discord.gg":
        return "support_or_social"

    if any(token in normalized_host for token in ("accounts.google.com", "gstatic.com", "googleapis.com")):
        return "third_party_identity"

    if normalized_host == "csp.withgoogle.com" or any(token in normalized_host for token in ("hcaptcha.com", "px-cloud.net")):
        return "third_party_security"

    if any(token in normalized_host for token in ("stripe.com", "stripe.network", "stripecdn.com")):
        return "third_party_payments"

    if any(token in normalized_host for token in ("google.com", "play.google.com")):
        return "unknown_external"

    return "unknown_external"


def _is_probably_compressed(text: str) -> bool:
    """Detect high-entropy or compressed-looking payload blobs."""
    if not text or len(text) < 200:
        return False

    weird_ratio = sum(1 for char in text if not char.isprintable()) / len(text)
    unique_ratio = len(set(text)) / len(text)
    lowered = text[:500].lower()

    return weird_ratio > 0.05 or "gzip" in lowered or "base64" in lowered or unique_ratio > 0.35


def _is_storage_link(url: str) -> bool:
    """Check whether a URL looks like object storage or CDN infrastructure."""
    lowered = url.lower()
    return any(hint in lowered for hint in STORAGE_HINTS)


def _is_probably_opaque_secret(token: str) -> bool:
    """Filter obvious false positives from generic token detection."""
    if len(token) < 24:
        return False
    if token.isdigit():
        return False
    if JWT_PATTERN.fullmatch(token):
        return False
    lowered = token.lower()
    if lowered.startswith(("http", "www", "application", "mozilla", "content-type")):
        return False
    if re.fullmatch(r"[A-Fa-f0-9]{24,}", token):
        return False
    return True


def _is_high_confidence_jwt(token: str) -> bool:
    """Require JWT-like strings to look like real JWTs, not filenames or hosts."""
    if not JWT_PATTERN.fullmatch(token):
        return False

    parts = token.split(".")
    if len(parts) != 3:
        return False

    header_part, payload_part, signature_part = parts
    if len(signature_part) < 8:
        return False
    if len(header_part) < 8 or len(payload_part) < 8:
        return False

    for candidate in (header_part, payload_part):
        padded = candidate + "=" * (-len(candidate) % 4)
        try:
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            json.loads(decoded.decode("utf-8", errors="strict"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return False

    return True


def _find_high_confidence_jwts(text: str) -> list[str]:
    """Extract only high-confidence JWTs from text."""
    if not text:
        return []
    return _dedupe_preserve_order([match for match in JWT_PATTERN.findall(text) if _is_high_confidence_jwt(match)])


def _is_high_confidence_token(token: str) -> bool:
    """Require stronger evidence before treating a string as a token-like secret."""
    if len(token) < 20:
        return False
    if JWT_PATTERN.fullmatch(token):
        return True
    return bool(re.fullmatch(r"[A-Za-z0-9\-_]{24,}", token))


def _extract_api_key_like_values(text: str) -> list[str]:
    """Extract API-key-like values from text conservatively."""
    if not text:
        return []

    matches: list[str] = []

    for match in re.finditer(
        r"(?P<prefix>\b(?:sk|pk|rk)_[A-Za-z0-9_-]{8,}\b)|"
        r"(?P<name>\b(?:api[_-]?key|apikey|x-api-key|token|secret|access[_-]?key|client[_-]?secret)\b)\s*[:=]\s*[\"']?(?P<value>[A-Za-z0-9._-]{10,})",
        text,
        re.IGNORECASE,
    ):
        if match.group("prefix"):
            matches.append(match.group("prefix"))
        elif match.group("value"):
            matches.append(match.group("value"))

    return _dedupe_preserve_order(matches)


def _extract_named_secret_candidates(text: str) -> list[tuple[str, str]]:
    """Extract named secret-like values for better categorization."""
    if not text:
        return []

    matches: list[tuple[str, str]] = []
    for match in re.finditer(
        r"(?P<prefix>\b(?:sk|pk|rk)_[A-Za-z0-9_-]{8,}\b)|"
        r"(?P<name>\b(?:api[_-]?key|apikey|x-api-key|token|secret|access[_-]?key|client[_-]?secret)\b)\s*[:=]\s*[\"']?(?P<value>[A-Za-z0-9._-]{10,})",
        text,
        re.IGNORECASE,
    ):
        if match.group("prefix"):
            matches.append(("prefix", match.group("prefix")))
        elif match.group("name") and match.group("value"):
            matches.append((match.group("name").lower(), match.group("value")))

    deduped: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in matches:
        if item in seen:
            continue
        seen.add(item)
        deduped.append(item)
    return deduped


def _looks_like_session_name(name: str) -> bool:
    """Check whether a name suggests a session identifier."""
    return bool(SESSION_NAME_PATTERN.search(name.lower().strip()))


def _request_uses_auth(request_headers: dict[str, str], request_cookie_names: list[str]) -> bool:
    """Detect whether a request appears authenticated."""
    if _find_header_value(request_headers, "Authorization"):
        return True
    return any(_looks_like_auth_cookie_name(cookie_name) for cookie_name in request_cookie_names)


def _summarize_text_snippet(text: str, limit: int = 160) -> str:
    """Return a compact single-line preview of text."""
    collapsed = " ".join(text.split())
    if len(collapsed) <= limit:
        return collapsed
    return f"{collapsed[:limit].rstrip()}..."


def _extract_csrf_values_from_text(text: str) -> list[str]:
    """Extract likely CSRF token values from JSON-ish text."""
    if not text:
        return []

    values = [
        match.group(2)
        for match in re.finditer(
            r'(?:"|\')?(csrf|xsrf)[A-Za-z0-9_-]*(?:"|\')?\s*[:=]\s*(?:"|\')([A-Za-z0-9._-]{6,})(?:"|\')',
            text,
            re.IGNORECASE,
        )
        if match.group(2)
    ]
    return _dedupe_preserve_order(values)


def _extract_cookie_pairs(cookie_header: str) -> list[tuple[str, str]]:
    """Extract cookie name/value pairs from a Cookie header."""
    if not cookie_header:
        return []

    pairs: list[tuple[str, str]] = []
    for part in cookie_header.split(";"):
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        value = value.strip()
        if name:
            pairs.append((name, value))
    return pairs


def _extract_set_cookie_pairs(set_cookie_header: str) -> list[tuple[str, str]]:
    """Extract cookie name/value pairs from Set-Cookie headers."""
    if not set_cookie_header:
        return []

    pairs: list[tuple[str, str]] = []
    for cookie_line in set_cookie_header.splitlines():
        first_part = cookie_line.split(";", 1)[0].strip()
        if "=" not in first_part:
            continue
        name, value = first_part.split("=", 1)
        name = name.strip()
        value = value.strip()
        if name:
            pairs.append((name, value))
    return pairs


def _extract_operation_payload(body_text: str) -> tuple[str, str]:
    """Extract operationName and GraphQL query text from a body string."""
    if not body_text:
        return "", ""

    operation_name = ""
    query_text = body_text

    try:
        parsed = json.loads(body_text)
    except json.JSONDecodeError:
        parsed = None

    if isinstance(parsed, dict):
        operation_name = _safe_text(parsed.get("operationName", "")).strip()
        candidate_query = parsed.get("query", "")
        if isinstance(candidate_query, str) and candidate_query.strip():
            query_text = candidate_query

    if not operation_name:
        match = GRAPHQL_OPERATION_PATTERN.search(query_text)
        if match and match.group(2):
            operation_name = match.group(2)

    return operation_name, query_text


def _detect_graphql_type(query_text: str, body_keys: list[str]) -> str:
    """Infer GraphQL operation type."""
    lowered = query_text.lower()
    lowered_keys = {key.lower() for key in body_keys}

    if "subscription" in lowered or "subscription" in lowered_keys:
        return "subscription"
    if "mutation" in lowered or "mutation" in lowered_keys:
        return "mutation"
    if "query" in lowered or "query" in lowered_keys:
        return "query"
    return "unknown"


def _extract_graphql_field_hints(query_text: str) -> list[str]:
    """Extract lightweight GraphQL field hints from a query string."""
    if not query_text:
        return []

    reserved = {
        "query",
        "mutation",
        "subscription",
        "fragment",
        "on",
        "true",
        "false",
        "null",
        "variables",
        "operationname",
    }

    body = query_text
    root_match = GRAPHQL_ROOT_BLOCK_PATTERN.search(query_text)
    if root_match and root_match.group(1):
        body = root_match.group(1)

    hints: list[str] = []
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("..."):
            continue
        if ":" in stripped:
            stripped = stripped.split(":", 1)[1].strip()
        token_match = GRAPHQL_FIELD_TOKEN_PATTERN.match(stripped)
        if not token_match:
            continue
        field = token_match.group(1)
        if field.lower() in reserved or field.startswith("__"):
            continue
        hints.append(field)

    return _dedupe_preserve_order(hints[:25])


def _graphql_response_hints(response_body_keys: list[str], response_body_text: str) -> list[str]:
    """Extract lightweight GraphQL hints from the response body."""
    hints: list[str] = []
    for key in response_body_keys:
        lowered = key.lower()
        if lowered.startswith(("data", "errors", "extensions")):
            hints.append(key)

    if "errors" in response_body_text.lower():
        hints.append("errors")

    return _dedupe_preserve_order(hints[:25])


def _entry_looks_like_graphql(entry: dict[str, object]) -> bool:
    """Detect likely GraphQL traffic."""
    path = _safe_text(entry.get("path", "")).lower()
    if "/graphql" in path:
        return True

    body_keys = {key.lower() for key in _as_string_list(entry.get("request_body_keys", []))}
    return any(key in body_keys for key in {"query", "operationname", "variables"})


def _add_flag(flags: list[str], flag: str) -> list[str]:
    """Add a flag while keeping stable order."""
    return _dedupe_preserve_order(flags + [flag])


def _infer_categories(path: str, request_body_keys: list[str], response_body_keys: list[str]) -> list[str]:
    """Infer endpoint categories from path and JSON key hints."""
    lowered_path = path.lower()
    lowered_keys = " ".join((request_body_keys or []) + (response_body_keys or [])).lower()
    categories: list[str] = []

    def maybe_add(category: str, condition: bool) -> None:
        nonlocal categories
        if condition:
            categories = _add_flag(categories, category)

    maybe_add("admin", any(term in lowered_path for term in ("admin", "staff", "superuser", "manage")))
    maybe_add("internal", any(term in lowered_path for term in ("internal", "debug", "swagger", "openapi")))
    maybe_add("auth", _looks_like_auth_adjacent_path(path))
    maybe_add("user_data", any(term in lowered_path + " " + lowered_keys for term in ("user", "profile", "email", "account")))
    maybe_add("billing", any(term in lowered_path + " " + lowered_keys for term in ("billing", "payment", "invoice", "plan")))
    maybe_add("storage", any(term in lowered_path + " " + lowered_keys for term in ("upload", "download", "file", "object", "bucket")))
    maybe_add("search", any(term in lowered_path + " " + lowered_keys for term in ("search", "filter", "query")))
    maybe_add("export", any(term in lowered_path for term in ("export", "report", "download")))
    maybe_add("role_permission", any(term in lowered_path + " " + lowered_keys for term in ("role", "permission", "scope")))
    maybe_add("config_feature_flag", any(term in lowered_path + " " + lowered_keys for term in ("config", "feature", "flag", "setting")))

    return categories


def _representative_status(statuses_seen: list[str]) -> str:
    """Choose a representative status while preserving old scorer compatibility."""
    for preferred in ("401", "403"):
        if preferred in statuses_seen:
            return preferred
    return statuses_seen[0] if statuses_seen else ""


def _normalize_host_for_compare(host: str) -> str:
    """Normalize host-like values for comparisons."""
    lowered = host.lower().strip().strip("\\/")
    for separator in ("/", "\\", "?", "#"):
        if separator in lowered:
            lowered = lowered.split(separator, 1)[0]
    if lowered.startswith("[") and lowered.endswith("]"):
        lowered = lowered[1:-1]
    return lowered.split(":", 1)[0]


def _extract_host_root(host: str) -> str:
    """Extract a rough root domain for clustering."""
    normalized = _normalize_host_for_compare(host)
    if normalized.count(".") >= 2:
        return ".".join(normalized.split(".")[-2:])
    return normalized


def _is_reference_host(host: str) -> bool:
    """Return True for documentation or reference domains that should not inflate runtime host inventory."""
    lowered = _normalize_host_for_compare(host)
    reference_hosts = {
        "www.w3.org",
        "developer.mozilla.org",
        "github.com",
        "reactjs.org",
        "prosemirror.net",
        "momentjs.com",
        "npms.io",
        "fb.me",
        "j.mp",
        "ns.adobe.com",
    }
    return lowered in reference_hosts


def _is_external_host(candidate_host: str, primary_hosts: set[str]) -> bool:
    """Roughly classify hosts that look third-party or external."""
    lowered = _normalize_host_for_compare(candidate_host)
    if not lowered:
        return False

    normalized_primaries = {_normalize_host_for_compare(host) for host in primary_hosts if host}
    if lowered in normalized_primaries:
        return False
    if _is_reference_host(lowered):
        return False
    if any(hint in lowered for hint in THIRD_PARTY_HINTS):
        return True

    primary_roots = {_extract_host_root(host) for host in primary_hosts if host}
    candidate_root = _extract_host_root(lowered)
    if candidate_root in primary_roots:
        return False
    if candidate_root in PRIMARY_HOST_STOPWORDS or lowered in PRIMARY_HOST_STOPWORDS:
        return False

    return "." in lowered


def _is_high_value_config_endpoint(path: str, response_indicators: dict[str, object]) -> bool:
    """Detect bootstrap/config endpoints that leak useful tenant or token relationships."""
    lowered_path = path.lower()
    high_value_hints = _as_string_list(response_indicators.get("high_value_config_hints", []))
    bootstrap_hints = _as_string_list(response_indicators.get("bootstrap_hints", []))
    secret_hints = _as_string_list(response_indicators.get("secret_material_hints", []))
    config_score = int(response_indicators.get("high_value_config_score", 0) or 0)

    if config_score >= 3 and any(marker in lowered_path for marker in ("config", "conf", "bootstrap", "extern", "widget")):
        return True
    if len(high_value_hints) >= 2 and bootstrap_hints:
        return True
    if secret_hints and any(token in lowered_path for token in ("config", "conf", "bootstrap", "widget", "livechat")):
        return True
    return False


def _classify_cors_profile(host_role: str, allow_origin: str, allow_credentials: str) -> str:
    """Classify CORS findings into analyst-meaningful buckets."""
    origin = _safe_text(allow_origin).strip()
    credentials_allowed = _safe_text(allow_credentials).strip().lower() == "true"

    if origin == "*":
        return "wildcard_origin_cors"
    if host_role in {"third_party_telemetry", "third_party_marketing"}:
        return "third_party_telemetry_cors"
    if host_role == "first_party_asset_or_cdn":
        return "asset_cors"
    if host_role == "first_party_app" and credentials_allowed:
        return "first_party_credentialed_cors"
    if host_role == "first_party_app":
        return "first_party_non_credentialed_cors"
    return "external_cors"


def _extract_response_indicator_summary(response_body_keys: list[str], response_body_text: str) -> dict[str, object]:
    """Build compact response-side indicator summaries."""
    response_urls = _extract_urls(response_body_text)
    high_value_config_hints = _dedupe_preserve_order(
        [key for key in response_body_keys if HIGH_VALUE_CONFIG_KEY_PATTERN.search(key)]
    )[:15]
    bootstrap_hints = _dedupe_preserve_order(
        [key for key in response_body_keys if BOOTSTRAP_KEY_PATTERN.search(key)]
    )[:15]
    secret_material_hints = _dedupe_preserve_order(
        [key for key in response_body_keys if SECRETISH_KEY_PATTERN.search(key)]
    )[:15]
    config_score = 0
    if high_value_config_hints:
        config_score += 2
    if bootstrap_hints:
        config_score += 1
    if secret_material_hints:
        config_score += 1
    return {
        "response_url_count": len(response_urls),
        "storage_link_count": len([url for url in response_urls if _is_storage_link(url)]),
        "role_hints": _dedupe_preserve_order(
            [key for key in response_body_keys if ROLE_PERMISSION_PATTERN.search(key)]
        )[:15],
        "config_hints": _dedupe_preserve_order(
            [key for key in response_body_keys if ENV_CONFIG_PATTERN.search(key)]
        )[:15],
        "object_id_hints": _dedupe_preserve_order(OBJECT_ID_PATTERN.findall(response_body_text))[:15],
        "high_value_config_hints": high_value_config_hints,
        "bootstrap_hints": bootstrap_hints,
        "secret_material_hints": secret_material_hints,
        "high_value_config_score": config_score,
    }


def _limited_deduped(values: list[str], limit: int = 50) -> list[str]:
    """Deduplicate values and cap the result size."""
    return _dedupe_preserve_order(values)[:limit]


def _is_script_like_response(content_type: str, mime_type: str, response_body_text: str) -> bool:
    """Detect script-like responses worth mining for hidden references."""
    lowered_types = f"{content_type} {mime_type}".lower()
    if any(marker in lowered_types for marker in ("javascript", "ecmascript", "application/x-javascript")):
        return True
    if not response_body_text:
        return False
    route_hints = _extract_route_like_hints(response_body_text)
    lowered_text = response_body_text[:4000].lower()
    javascript_markers = ("function(", "=>", "__webpack", "use strict", "export ", "import ", "(()=>")
    return len(route_hints) >= 8 and any(marker in lowered_text for marker in javascript_markers)


def _mine_discovery_hints_from_text(
    text: str,
    primary_hosts: set[str],
    *,
    limit: int = 25,
) -> tuple[list[str], list[str], list[str]]:
    """Mine route, API-path, and host hints from arbitrary text."""
    if not text or _is_probably_compressed(text):
        return [], [], []

    route_hints = _extract_route_like_hints(text)
    api_like_paths = [path for path in route_hints if _is_api_like_path(path)]
    subdomains = _extract_subdomain_candidates(text, primary_hosts)

    return (
        _limited_deduped(route_hints, limit),
        _limited_deduped(api_like_paths, limit),
        _limited_deduped(subdomains, limit),
    )


def _graphql_signature(operation_name: str, operation_type: str, query_text: str) -> str:
    """Build a stable signature for GraphQL deduplication."""
    if operation_name:
        return f"{operation_type}:{operation_name.lower()}"
    normalized_query = re.sub(r"\s+", " ", query_text).strip().lower()
    return hashlib.sha1(normalized_query.encode("utf-8")).hexdigest()[:16]


def extract_auth_artifacts(entries: list[dict[str, object]]) -> dict[str, list[str]]:
    """Extract common authentication and session-related artifacts."""
    auth_headers: set[str] = set()
    bearer_tokens: set[str] = set()
    jwts: set[str] = set()
    cookies: set[str] = set()
    cookie_inventory: set[str] = set()
    csrf_tokens: set[str] = set()
    api_key_like_values: set[str] = set()
    session_identifiers: set[str] = set()
    session_token_like_values: set[str] = set()
    csrf_like_values: set[str] = set()
    generic_secret_like_values: set[str] = set()
    token_findings: list[dict[str, object]] = []
    seen_token_findings: set[tuple[str, str, str, str, str]] = set()
    cookie_findings: list[dict[str, object]] = []
    seen_cookie_findings: set[tuple[str, str, str, bool, bool, str]] = set()
    parameter_findings: list[dict[str, object]] = []
    seen_parameter_findings: set[tuple[str, str, str, str]] = set()
    entry_index: object = None

    def add_token_finding(
        label: str,
        value: str,
        found_in: str,
        endpoint_path: str,
        endpoint_url: str,
        source_name: str = "",
    ) -> None:
        cleaned_value = _safe_text(value).strip()
        if not cleaned_value:
            return
        key = (label, cleaned_value, found_in, endpoint_path, endpoint_url)
        if key in seen_token_findings:
            return
        seen_token_findings.add(key)
        artifact_type, artifact_label = _classify_auth_artifact(label, found_in, cleaned_value, endpoint_url, source_name)
        token_findings.append(
            {
                "label": label,
                "value": cleaned_value,
                "found_in": found_in,
                "endpoint": endpoint_path,
                "url": endpoint_url,
                "source_name": source_name,
                "artifact_type": artifact_type,
                "artifact_label": artifact_label,
                "entry_index": entry_index,
            }
        )

    def add_cookie_finding(
        name: str,
        *,
        domain: str = "",
        path: str = "",
        secure: bool = False,
        httponly: bool = False,
        samesite: str = "",
        source: str = "",
        value: str = "",
    ) -> None:
        cookie_name = _safe_text(name).strip()
        if not cookie_name:
            return
        finding_key = (cookie_name, domain, path, secure, httponly, samesite)
        if finding_key in seen_cookie_findings:
            return
        seen_cookie_findings.add(finding_key)
        cookie_findings.append(
            {
                "name": cookie_name,
                "domain": _safe_text(domain).strip(),
                "path": _safe_text(path).strip(),
                "secure": secure,
                "httponly": httponly,
                "samesite": _safe_text(samesite).strip(),
                "source": source,
                "value": _safe_text(value),
                "entry_index": entry_index,
            }
        )

    for entry in entries:
        if not isinstance(entry, dict):
            continue

        entry_index = entry.get("entry_index")
        host = _safe_text(entry.get("host", ""))
        endpoint_path = _safe_text(entry.get("path", ""))
        endpoint_url = _safe_text(entry.get("url", ""))
        request_headers = _as_headers(entry.get("request_headers", {}))
        response_headers = _as_headers(entry.get("response_headers", {}))
        request_body_text = _safe_text(entry.get("request_body_text", ""))
        response_body_text = _safe_text(entry.get("response_body_text", ""))
        request_body_keys = _as_string_list(entry.get("request_body_keys", []))
        response_body_keys = _as_string_list(entry.get("response_body_keys", []))
        request_cookie_names = _as_string_list(entry.get("request_cookie_names", []))
        request_cookie_details = entry.get("request_cookie_details", [])
        response_cookie_names = _as_string_list(entry.get("response_set_cookie_names", []))
        query_param_samples = entry.get("query_param_samples", {})
        response_cookie_details = entry.get("response_set_cookie_details", [])
        request_cookie_pairs = _extract_cookie_pairs(_find_header_value(request_headers, "Cookie"))
        response_cookie_pairs = _extract_set_cookie_pairs(_find_header_value(response_headers, "Set-Cookie"))
        telemetry_request_body = _is_telemetry_host(host) and _is_probably_compressed(request_body_text)
        telemetry_response_body = _is_telemetry_host(host) and _is_probably_compressed(response_body_text)

        if isinstance(query_param_samples, dict):
            for param_name, samples in query_param_samples.items():
                sample_values = _as_string_list(samples)
                sample_value = sample_values[0] if sample_values else ""
                classification, label, sensitive = _classify_parameter_name(_safe_text(param_name))
                _add_parameter_finding(
                    parameter_findings,
                    seen_parameter_findings,
                    name=_safe_text(param_name),
                    value=sample_value,
                    source="query parameter",
                    endpoint_path=endpoint_path,
                    endpoint_url=endpoint_url,
                )
                if sensitive and sample_value:
                    token_label = "STATE" if _safe_text(param_name).lower() == "state" else label.upper()
                    add_token_finding(token_label, sample_value, "Query parameter", endpoint_path, endpoint_url, _safe_text(param_name))

        authorization_value = _find_header_value(request_headers, "Authorization")
        if authorization_value:
            auth_headers.add(_mask_auth_header_value(authorization_value))
            if authorization_value.lower().startswith("bearer "):
                token = authorization_value[7:].strip()
                if token:
                    bearer_tokens.add(token)
                    add_token_finding("BEARER TOKEN", token, "Authorization header", endpoint_path, endpoint_url)
            elif authorization_value.lower().startswith("basic "):
                add_token_finding("BASIC AUTH", authorization_value, "Authorization header", endpoint_path, endpoint_url, "authorization")
            for match in _find_high_confidence_jwts(authorization_value):
                jwts.add(match)
                add_token_finding("JWT", match, "Authorization header", endpoint_path, endpoint_url, "authorization")

        for header_name, header_value in _header_items(request_headers):
            if CSRF_NAME_PATTERN.search(header_name) and header_value:
                csrf_tokens.add(header_value)
                csrf_like_values.add(header_value)

            if _looks_like_session_name(header_name):
                session_identifiers.add(header_name)

            if API_KEY_NAME_PATTERN.search(header_name):
                for value in _extract_api_key_like_values(header_value):
                    api_key_like_values.add(value)
                    generic_secret_like_values.add(value)
                    label = "API KEY" if "key" in header_name.lower() else "SECRET"
                    add_token_finding(label, value, f"{header_name} header", endpoint_path, endpoint_url, header_name)

            for match in _find_high_confidence_jwts(header_value):
                jwts.add(match)
                add_token_finding("JWT", match, f"{header_name} header", endpoint_path, endpoint_url, header_name)

            for value in _extract_api_key_like_values(header_value):
                api_key_like_values.add(value)
                generic_secret_like_values.add(value)
                label = "API KEY" if "key" in header_name.lower() else "SECRET"
                add_token_finding(label, value, f"{header_name} header", endpoint_path, endpoint_url, header_name)

        for header_name, header_value in _header_items(response_headers):
            if _looks_like_session_name(header_name):
                session_identifiers.add(header_name)

            for value in _extract_api_key_like_values(header_value):
                api_key_like_values.add(value)
                generic_secret_like_values.add(value)
                label = "API KEY" if "key" in header_name.lower() else "SECRET"
                add_token_finding(label, value, f"{header_name} header", endpoint_path, endpoint_url, header_name)

        for cookie_name in request_cookie_names + response_cookie_names:
            cookie_inventory.add(cookie_name)
            if _is_tracking_cookie_name(cookie_name):
                continue
            cookies.add(cookie_name)
            if CSRF_NAME_PATTERN.search(cookie_name):
                csrf_tokens.add(cookie_name)
            if _looks_like_session_name(cookie_name):
                session_identifiers.add(cookie_name)

        for cookie_name, cookie_value in request_cookie_pairs:
            cookie_inventory.add(cookie_name)
            add_cookie_finding(cookie_name, source="request_cookie_header", value=cookie_value)

        for cookie_detail in request_cookie_details if isinstance(request_cookie_details, list) else []:
            if not isinstance(cookie_detail, dict):
                continue
            add_cookie_finding(
                str(cookie_detail.get("name", "")),
                domain=str(cookie_detail.get("domain", "")),
                path=str(cookie_detail.get("path", "")),
                secure=bool(cookie_detail.get("secure", False)),
                httponly=bool(cookie_detail.get("httponly", False)),
                samesite=str(cookie_detail.get("samesite", "")),
                source="request_cookie",
                value=str(cookie_detail.get("value", "")),
            )

        for cookie_name, cookie_value in request_cookie_pairs + response_cookie_pairs:
            cookie_inventory.add(cookie_name)
            if _is_tracking_cookie_name(cookie_name):
                continue
            if _looks_like_session_name(cookie_name):
                session_identifiers.add(cookie_name)
                if _is_high_confidence_jwt(cookie_value):
                    jwts.add(cookie_value)
                    session_token_like_values.add(cookie_value)
                    add_token_finding("JWT", cookie_value, f"{cookie_name} cookie", endpoint_path, endpoint_url, cookie_name)
                elif _is_high_confidence_token(cookie_value):
                    session_token_like_values.add(cookie_value)
                    add_token_finding("SESSION TOKEN", cookie_value, f"{cookie_name} cookie", endpoint_path, endpoint_url, cookie_name)
            if cookie_name.lower() == "token":
                if _is_high_confidence_jwt(cookie_value):
                    jwts.add(cookie_value)
                    session_token_like_values.add(cookie_value)
                    add_token_finding("JWT", cookie_value, f"{cookie_name} cookie", endpoint_path, endpoint_url, cookie_name)
                elif _is_high_confidence_token(cookie_value):
                    session_token_like_values.add(cookie_value)
                    add_token_finding("SESSION TOKEN", cookie_value, f"{cookie_name} cookie", endpoint_path, endpoint_url, cookie_name)

        for cookie_detail in response_cookie_details if isinstance(response_cookie_details, list) else []:
            if not isinstance(cookie_detail, dict):
                continue
            add_cookie_finding(
                str(cookie_detail.get("name", "")),
                domain=str(cookie_detail.get("domain", "")),
                path=str(cookie_detail.get("path", "")),
                secure=bool(cookie_detail.get("secure", False)),
                httponly=bool(cookie_detail.get("httponly", False)),
                samesite=str(cookie_detail.get("samesite", "")),
                source="set-cookie",
                value=str(cookie_detail.get("value", "")),
            )

        for body_key in request_body_keys + response_body_keys:
            if CSRF_NAME_PATTERN.search(body_key):
                csrf_tokens.add(body_key)
            if any(token in body_key.lower() for token in ("state", "client_id", "clientid", "accountid", "account_id", "email", "token", "pid", "bs", "cas")):
                _add_parameter_finding(
                    parameter_findings,
                    seen_parameter_findings,
                    name=body_key,
                    value="",
                    source="body field",
                    endpoint_path=endpoint_path,
                    endpoint_url=endpoint_url,
                )

        body_texts: list[str] = []
        if not telemetry_request_body:
            body_texts.append(request_body_text)
        if not telemetry_response_body:
            body_texts.append(response_body_text)

        for text in body_texts:
            found_in = "Request body" if text == request_body_text else "Response body"
            source_name = "request_body" if text == request_body_text else "response_body"
            for match in _find_high_confidence_jwts(text):
                jwts.add(match)
                add_token_finding("JWT", match, found_in, endpoint_path, endpoint_url, source_name)
            for value in _extract_csrf_values_from_text(text):
                csrf_tokens.add(value)
                csrf_like_values.add(value)
            for secret_name, secret_value in _extract_named_secret_candidates(text):
                if _is_high_confidence_jwt(secret_value):
                    jwts.add(secret_value)
                    if "token" in secret_name:
                        session_token_like_values.add(secret_value)
                    add_token_finding("JWT", secret_value, found_in, endpoint_path, endpoint_url, secret_name)
                    continue
                if CSRF_NAME_PATTERN.search(secret_name):
                    csrf_like_values.add(secret_value)
                    continue
                if "token" in secret_name or "secret" in secret_name:
                    if _is_high_confidence_token(secret_value):
                        generic_secret_like_values.add(secret_value)
                        add_token_finding("SECRET", secret_value, found_in, endpoint_path, endpoint_url, secret_name)
                if "api" in secret_name or "key" in secret_name or secret_name == "prefix":
                    generic_secret_like_values.add(secret_value)
                    add_token_finding("API KEY", secret_value, found_in, endpoint_path, endpoint_url, secret_name)

        api_key_like_values.update(generic_secret_like_values)

    return {
        "auth_headers": _sorted_unique(auth_headers),
        "bearer_tokens": _sorted_unique(bearer_tokens),
        "jwts": _sorted_unique(jwts),
        "cookies": _sorted_unique(cookies),
        "cookie_inventory": _sorted_unique(cookie_inventory),
        "csrf_tokens": _sorted_unique(csrf_tokens),
        "api_key_like_values": _sorted_unique(api_key_like_values),
        "session_identifiers": _sorted_unique(session_identifiers),
        "session_token_like_values": _sorted_unique(session_token_like_values),
        "csrf_like_values": _sorted_unique(csrf_like_values),
        "generic_secret_like_values": _sorted_unique(generic_secret_like_values),
        "token_findings": token_findings,
        "cookie_findings": cookie_findings,
        "parameter_findings": parameter_findings,
    }


def extract_endpoints(entries: list[dict[str, object]]) -> list[dict[str, object]]:
    """Build a deduplicated endpoint inventory with aggregated context."""
    endpoints: dict[tuple[str, str, str], dict[str, object]] = {}

    for entry in entries:
        if not isinstance(entry, dict):
            continue

        method = _safe_text(entry.get("method", "")).upper()
        host = _safe_text(entry.get("host", ""))
        path = _safe_text(entry.get("path", ""))
        if _is_telemetry_host(host):
            continue
        key = (method, host, path)

        request_headers = _as_headers(entry.get("request_headers", {}))
        request_cookie_names = _as_string_list(entry.get("request_cookie_names", []))
        request_cookie_names.extend(
            [
                _safe_text(item.get("name", ""))
                for item in entry.get("request_cookie_details", [])
                if isinstance(item, dict) and _safe_text(item.get("name", ""))
            ]
        )
        request_cookie_names = _dedupe_preserve_order(
            [name for name in request_cookie_names if not _is_tracking_cookie_name(name)]
        )
        auth_present = _request_uses_auth(request_headers, request_cookie_names)
        status = _normalize_status(entry.get("status", ""))
        scheme = _safe_text(entry.get("scheme", ""))
        content_type = _safe_text(entry.get("content_type", ""))
        mime_type = _safe_text(entry.get("mime_type", ""))
        query_params = _as_string_list(entry.get("query_params", []))
        query_param_samples = entry.get("query_param_samples", {})
        request_body_keys = _as_string_list(entry.get("request_body_keys", []))
        response_body_keys = _as_string_list(entry.get("response_body_keys", []))
        response_cookie_names = _as_string_list(entry.get("response_set_cookie_names", []))
        response_cookie_names = [name for name in response_cookie_names if not _is_tracking_cookie_name(name)]
        redirect_target = _safe_text(entry.get("redirect_target", ""))
        started_at = _safe_text(entry.get("started_at", ""))
        response_body_text = _safe_text(entry.get("response_body_text", ""))
        response_headers = _as_headers(entry.get("response_headers", {}))
        entry_index_value = entry.get("entry_index", "")
        entry_index = int(entry_index_value) if isinstance(entry_index_value, int) else None
        initiator_url = _safe_text(entry.get("initiator_url", ""))
        initiator_chunk_name = _safe_text(entry.get("initiator_chunk_name", ""))
        lazy_route_hint = _safe_text(entry.get("lazy_route_hint", ""))

        if key not in endpoints:
            endpoints[key] = {
                "method": method,
                "host": host,
                "path": path,
                "sample_url": _safe_text(entry.get("url", "")),
                "schemes_seen": [],
                "statuses_seen": [],
                "content_types_seen": [],
                "mime_types_seen": [],
                "query_params": [],
                "query_param_samples": {},
                "request_body_keys": [],
                "response_body_keys": [],
                "request_cookie_names": [],
                "response_set_cookie_names": [],
                "redirects_seen": [],
                "seen_with_auth": False,
                "seen_without_auth": False,
                "seen_with_session_cookie": False,
                "entry_indexes": [],
                "first_seen_at": started_at,
                "last_seen_at": started_at,
                "flags": [],
                "categories": [],
                "response_indicators": {
                    "response_url_count": 0,
                    "storage_link_count": 0,
                    "role_hints": [],
                    "config_hints": [],
                    "object_id_hints": [],
                    "high_value_config_hints": [],
                    "bootstrap_hints": [],
                    "secret_material_hints": [],
                    "high_value_config_score": 0,
                },
                "provenance_hints": {
                    "initiated_by_scripts": [],
                    "initiated_by_chunks": [],
                    "script_host_roles": [],
                    "lazy_route_hints": [],
                },
                "status": "",
                "auth_present": False,
            }

        endpoint = endpoints[key]

        if not endpoint["sample_url"]:
            endpoint["sample_url"] = _safe_text(entry.get("url", ""))

        _merge_list_field(endpoint, "schemes_seen", [scheme])
        _merge_list_field(endpoint, "statuses_seen", [status])
        _merge_list_field(endpoint, "content_types_seen", [content_type])
        _merge_list_field(endpoint, "mime_types_seen", [mime_type])
        _merge_list_field(endpoint, "query_params", query_params)
        _merge_mapping_list_field(endpoint, "query_param_samples", query_param_samples)
        _merge_list_field(endpoint, "request_body_keys", request_body_keys)
        _merge_list_field(endpoint, "response_body_keys", response_body_keys)
        _merge_list_field(endpoint, "request_cookie_names", request_cookie_names)
        _merge_list_field(endpoint, "response_set_cookie_names", response_cookie_names)
        _merge_list_field(endpoint, "redirects_seen", [redirect_target])

        if entry_index is not None:
            existing_indexes = endpoint.get("entry_indexes", [])
            indexes = existing_indexes if isinstance(existing_indexes, list) else []
            if entry_index not in indexes:
                indexes.append(entry_index)
            endpoint["entry_indexes"] = indexes

        if auth_present:
            endpoint["seen_with_auth"] = True
            endpoint["auth_present"] = True
        elif not any(_looks_like_session_name(name) for name in request_cookie_names):
            endpoint["seen_without_auth"] = True

        if any(_looks_like_session_name(name) for name in request_cookie_names):
            endpoint["seen_with_session_cookie"] = True

        if started_at:
            first_seen = _safe_text(endpoint.get("first_seen_at", ""))
            last_seen = _safe_text(endpoint.get("last_seen_at", ""))
            if not first_seen or started_at < first_seen:
                endpoint["first_seen_at"] = started_at
            if not last_seen or started_at > last_seen:
                endpoint["last_seen_at"] = started_at

        provenance_hints = endpoint.get("provenance_hints", {})
        provenance_map = provenance_hints if isinstance(provenance_hints, dict) else {}
        script_urls = _as_string_list(provenance_map.get("initiated_by_scripts", []))
        if initiator_url and initiator_url not in script_urls:
            script_urls.append(initiator_url)
        provenance_map["initiated_by_scripts"] = script_urls

        chunk_names = _as_string_list(provenance_map.get("initiated_by_chunks", []))
        if initiator_chunk_name and initiator_chunk_name not in chunk_names:
            chunk_names.append(initiator_chunk_name)
        provenance_map["initiated_by_chunks"] = chunk_names

        route_hints = _as_string_list(provenance_map.get("lazy_route_hints", []))
        if lazy_route_hint and lazy_route_hint not in route_hints:
            route_hints.append(lazy_route_hint)
        provenance_map["lazy_route_hints"] = route_hints

        script_roles = _as_string_list(provenance_map.get("script_host_roles", []))
        if initiator_url:
            parsed_initiator = urlparse(initiator_url)
            initiator_host = _sanitize_host(parsed_initiator.hostname or parsed_initiator.netloc)
            if initiator_host:
                inferred_asset_hosts = {initiator_host} if initiator_host.startswith(("cdn.", "assets.", "static.")) else set()
                initiator_role = _classify_host_role(initiator_host, {host}, inferred_asset_hosts)
                if initiator_role and initiator_role not in script_roles:
                    script_roles.append(initiator_role)
        provenance_map["script_host_roles"] = script_roles
        endpoint["provenance_hints"] = provenance_map

        flags = _as_string_list(endpoint.get("flags", []))
        lower_path = path.lower()

        for marker in SENSITIVE_PATH_MARKERS:
            if marker.lower() in lower_path:
                flags = _add_flag(flags, f"path:{marker}")

        for version_match in VERSION_PATTERN.findall(lower_path):
            flags = _add_flag(flags, f"version:{version_match.lower()}")

        if status in {"401", "403", "429", "500", "502", "503"}:
            flags = _add_flag(flags, f"status:{status}")

        if auth_present:
            flags = _add_flag(flags, "auth_header")
        if redirect_target:
            flags = _add_flag(flags, "redirect")
        if method == "OPTIONS" or _find_header_value(response_headers, "Access-Control-Allow-Origin"):
            flags = _add_flag(flags, "cors")
        if any(hint in lower_path for hint in INTERESTING_PATH_HINTS):
            flags = _add_flag(flags, "config_like")
        if _looks_like_auth_bootstrap_probe(path, status, response_body_text):
            flags = _add_flag(flags, "auth_bootstrap_probe")

        endpoint["flags"] = flags
        endpoint["categories"] = _dedupe_preserve_order(
            _as_string_list(endpoint.get("categories", []))
            + _infer_categories(
                path,
                _as_string_list(endpoint.get("request_body_keys", [])),
                _as_string_list(endpoint.get("response_body_keys", [])),
            )
        )

        response_indicators = endpoint.get("response_indicators", {})
        indicator_map = response_indicators if isinstance(response_indicators, dict) else {}
        incoming_indicators = _extract_response_indicator_summary(response_body_keys, response_body_text)
        indicator_map["response_url_count"] = max(
            int(indicator_map.get("response_url_count", 0)),
            int(incoming_indicators["response_url_count"]),
        )
        indicator_map["storage_link_count"] = max(
            int(indicator_map.get("storage_link_count", 0)),
            int(incoming_indicators["storage_link_count"]),
        )
        indicator_map["role_hints"] = _dedupe_preserve_order(
            _as_string_list(indicator_map.get("role_hints", []))
            + _as_string_list(incoming_indicators["role_hints"])
        )
        indicator_map["config_hints"] = _dedupe_preserve_order(
            _as_string_list(indicator_map.get("config_hints", []))
            + _as_string_list(incoming_indicators["config_hints"])
        )
        indicator_map["object_id_hints"] = _dedupe_preserve_order(
            _as_string_list(indicator_map.get("object_id_hints", []))
            + _as_string_list(incoming_indicators["object_id_hints"])
        )
        indicator_map["high_value_config_hints"] = _dedupe_preserve_order(
            _as_string_list(indicator_map.get("high_value_config_hints", []))
            + _as_string_list(incoming_indicators["high_value_config_hints"])
        )
        indicator_map["bootstrap_hints"] = _dedupe_preserve_order(
            _as_string_list(indicator_map.get("bootstrap_hints", []))
            + _as_string_list(incoming_indicators["bootstrap_hints"])
        )
        indicator_map["secret_material_hints"] = _dedupe_preserve_order(
            _as_string_list(indicator_map.get("secret_material_hints", []))
            + _as_string_list(incoming_indicators["secret_material_hints"])
        )
        indicator_map["high_value_config_score"] = max(
            int(indicator_map.get("high_value_config_score", 0) or 0),
            int(incoming_indicators["high_value_config_score"]),
        )
        endpoint["response_indicators"] = indicator_map

        if _is_high_value_config_endpoint(path, indicator_map):
            endpoint["flags"] = _add_flag(_as_string_list(endpoint.get("flags", [])), "high_value_config")
            endpoint["categories"] = _add_flag(_as_string_list(endpoint.get("categories", [])), "config_bootstrap")

        statuses_seen = _as_string_list(endpoint.get("statuses_seen", []))
        endpoint["status"] = _representative_status(statuses_seen)

    return list(endpoints.values())


def extract_graphql(entries: list[dict[str, object]]) -> list[dict[str, object]]:
    """Extract GraphQL operations and hints from parsed entries."""
    graphql_records: dict[tuple[str, str, str, str], dict[str, object]] = {}

    for entry in entries:
        if not isinstance(entry, dict) or not _entry_looks_like_graphql(entry):
            continue

        host = _safe_text(entry.get("host", ""))
        path = _safe_text(entry.get("path", ""))
        sample_url = _safe_text(entry.get("url", ""))
        body_text = _safe_text(entry.get("request_body_text", ""))
        body_keys = _as_string_list(entry.get("request_body_keys", []))
        response_body_text = _safe_text(entry.get("response_body_text", ""))
        response_body_keys = _as_string_list(entry.get("response_body_keys", []))
        entry_index_value = entry.get("entry_index", "")
        entry_index = int(entry_index_value) if isinstance(entry_index_value, int) else None

        operation_name, query_text = _extract_operation_payload(body_text)
        operation_type = _detect_graphql_type(query_text, body_keys)
        field_hints = _extract_graphql_field_hints(query_text) + _graphql_response_hints(
            response_body_keys, response_body_text
        )
        introspection_detected = bool(
            INTROSPECTION_PATTERN.search(query_text)
            or INTROSPECTION_PATTERN.search(response_body_text)
            or any(key.startswith(("data.__schema", "data.__type")) for key in response_body_keys)
        )

        dedupe_key = (host, path, _graphql_signature(operation_name, operation_type, query_text), operation_type)
        if dedupe_key not in graphql_records:
            graphql_records[dedupe_key] = {
                "host": host,
                "path": path,
                "sample_url": sample_url,
                "operation_name": operation_name,
                "type": operation_type,
                "field_hints": _dedupe_preserve_order(field_hints),
                "introspection_detected": introspection_detected,
                "entry_indexes": [],
            }

        record = graphql_records[dedupe_key]
        if not record["sample_url"]:
            record["sample_url"] = sample_url
        record["field_hints"] = _dedupe_preserve_order(
            _as_string_list(record.get("field_hints", [])) + field_hints
        )
        record["introspection_detected"] = bool(record["introspection_detected"]) or introspection_detected

        if entry_index is not None:
            indexes = record.get("entry_indexes", [])
            current_indexes = indexes if isinstance(indexes, list) else []
            if entry_index not in current_indexes:
                current_indexes.append(entry_index)
            record["entry_indexes"] = current_indexes

    return list(graphql_records.values())


def extract_context_signals(entries: list[dict[str, object]]) -> dict[str, list[dict[str, object]] | list[str]]:
    """Extract broader recon context such as redirects, CORS, errors, and external links."""
    redirects: list[dict[str, object]] = []
    cors: list[dict[str, object]] = []
    errors: list[dict[str, object]] = []
    auth_bootstrap_probes: list[dict[str, object]] = []
    telemetry_endpoints: list[dict[str, object]] = []
    storage_links: list[str] = []
    third_party_hosts: list[str] = []
    reference_hosts: list[str] = []
    host_roles: list[dict[str, str]] = []
    config_like: list[dict[str, object]] = []
    interesting_urls: list[str] = []
    discovered_api_like_paths: list[str] = []
    discovered_subdomains: list[str] = []
    route_reference_hints: list[str] = []
    frontend_routes: list[str] = []
    hash_route_hints: list[str] = []
    script_reference_hints: list[dict[str, object]] = []
    script_provenance_hints: list[dict[str, object]] = []
    seen_redirects: set[tuple[str, str, str, str]] = set()
    seen_cors: set[tuple[str, str]] = set()
    seen_errors: set[tuple[str, str, str, str]] = set()
    seen_auth_bootstrap_probes: set[tuple[str, str, str]] = set()
    seen_telemetry_endpoints: set[tuple[str, str, str]] = set()
    seen_host_roles: set[tuple[str, str]] = set()
    seen_config_like: set[tuple[str, str, str]] = set()
    seen_script_references: set[tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = set()
    seen_script_provenance: set[tuple[str, str, str, str, str]] = set()

    primary_app_hosts, asset_hosts = _infer_first_party_hosts(entries)
    first_party_hosts = primary_app_hosts | asset_hosts

    for entry in entries:
        if not isinstance(entry, dict):
            continue

        method = _safe_text(entry.get("method", "")).upper()
        host = _sanitize_host(_safe_text(entry.get("host", "")))
        path = _safe_text(entry.get("path", ""))
        sample_url = _safe_text(entry.get("url", ""))
        evidence_index = entry.get("entry_index")
        status = _normalize_status(entry.get("status", ""))
        request_headers = _as_headers(entry.get("request_headers", {}))
        response_headers = _as_headers(entry.get("response_headers", {}))
        request_body_text = _safe_text(entry.get("request_body_text", ""))
        response_body_text = _safe_text(entry.get("response_body_text", ""))
        response_body_keys = _as_string_list(entry.get("response_body_keys", []))
        redirect_target = _safe_text(entry.get("redirect_target", ""))
        content_type = _safe_text(entry.get("content_type", ""))
        mime_type = _safe_text(entry.get("mime_type", ""))
        initiator_url = _safe_text(entry.get("initiator_url", ""))
        initiator_chunk_name = _safe_text(entry.get("initiator_chunk_name", ""))
        lazy_route_hint = _safe_text(entry.get("lazy_route_hint", ""))
        telemetry_host = _is_telemetry_host(host)
        host_role = _classify_host_role(host, primary_app_hosts, asset_hosts)
        host_role_key = (host, host_role)
        if host and host_role_key not in seen_host_roles:
            seen_host_roles.add(host_role_key)
            host_roles.append({"host": host, "role": host_role})

        if telemetry_host or host_role in {"third_party_telemetry", "third_party_marketing"}:
            telemetry_key = (method, host, path)
            if telemetry_key not in seen_telemetry_endpoints:
                seen_telemetry_endpoints.add(telemetry_key)
                telemetry_endpoints.append(
                    {
                        "method": method,
                        "host": host,
                        "path": path,
                        "sample_url": sample_url,
                        "role": host_role,
                        "entry_index": evidence_index,
                    }
                )

        parsed_sample = urlparse(sample_url)
        if parsed_sample.fragment:
            for route in _extract_hash_route_hints(f"#{parsed_sample.fragment}"):
                hash_route_hints.append(route)
                if not _is_api_like_path(route[1:]):
                    if _is_frontend_route_candidate(route[1:]):
                        frontend_routes.append(route)

        request_path_hint = _normalize_path_hint(path)
        if request_path_hint and _is_frontend_route_candidate(request_path_hint):
            frontend_routes.append(request_path_hint)

        if redirect_target:
            redirect_key = (method, host, path, redirect_target)
            if redirect_key not in seen_redirects:
                seen_redirects.add(redirect_key)
                redirects.append(
                    {
                        "status": status,
                        "method": method,
                        "host": host,
                        "path": path,
                        "sample_url": sample_url,
                        "redirect_target": redirect_target,
                        "entry_index": evidence_index,
                    }
                )
            if _is_useful_interesting_url(redirect_target):
                interesting_urls.append(redirect_target)
            redirect_paths = _extract_paths_from_urls([redirect_target], first_party_hosts)
            route_reference_hints.extend(redirect_paths)
            discovered_api_like_paths.extend([path_hint for path_hint in redirect_paths if _is_api_like_path(path_hint)])
            frontend_routes.extend([path_hint for path_hint in redirect_paths if _is_frontend_route_candidate(path_hint)])
            discovered_subdomains.extend(_extract_subdomain_candidates(redirect_target, first_party_hosts))
            hash_route_hints.extend(_extract_hash_route_hints(redirect_target))

        cors_headers = {
            "allow_origin": _find_header_value(response_headers, "Access-Control-Allow-Origin"),
            "allow_credentials": _find_header_value(response_headers, "Access-Control-Allow-Credentials"),
            "expose_headers": _find_header_value(response_headers, "Access-Control-Expose-Headers"),
        }
        if method == "OPTIONS" or any(cors_headers.values()):
            cors_key = (host, path)
            if cors_key not in seen_cors:
                seen_cors.add(cors_key)
                cors_profile = _classify_cors_profile(
                    host_role,
                    cors_headers["allow_origin"],
                    cors_headers["allow_credentials"],
                )
                cors.append(
                    {
                        "method": method,
                        "host": host,
                        "path": path,
                        "sample_url": sample_url,
                        "host_role": host_role,
                        "cors_profile": cors_profile,
                        "allow_origin": cors_headers["allow_origin"],
                        "allow_credentials": cors_headers["allow_credentials"],
                        "expose_headers": cors_headers["expose_headers"],
                        "entry_index": evidence_index,
                    }
                )

        if initiator_url or initiator_chunk_name or lazy_route_hint:
            provenance_key = (method, host, path, initiator_url, initiator_chunk_name)
            if provenance_key not in seen_script_provenance:
                seen_script_provenance.add(provenance_key)
                parsed_initiator = urlparse(initiator_url) if initiator_url else urlparse("")
                initiator_host = _sanitize_host(parsed_initiator.hostname or parsed_initiator.netloc)
                script_provenance_hints.append(
                    {
                        "method": method,
                        "host": host,
                        "path": path,
                        "sample_url": sample_url,
                        "initiated_by_script": initiator_url,
                        "initiated_by_chunk": initiator_chunk_name,
                        "script_host_role": _classify_host_role(initiator_host, primary_app_hosts, asset_hosts) if initiator_host else "",
                        "lazy_route_hint": lazy_route_hint,
                        "entry_index": evidence_index,
                    }
                )

        if status and status[0] in {"4", "5"}:
            error_key = (status, method, host, path)
            if error_key not in seen_errors:
                seen_errors.add(error_key)
                errors.append(
                    {
                        "status": status,
                        "method": method,
                        "host": host,
                        "path": path,
                        "sample_url": sample_url,
                        "content_type": content_type,
                        "response_body_keys": response_body_keys[:20],
                        "error_snippet": _summarize_text_snippet(response_body_text),
                        "entry_index": evidence_index,
                        "stack_trace_hint": "traceback" in response_body_text.lower()
                        or "exception" in response_body_text.lower(),
                        "rate_limit_headers": {
                            "retry_after": _find_header_value(response_headers, "Retry-After"),
                            "x_rate_limit_remaining": _find_header_value(response_headers, "X-RateLimit-Remaining"),
                            "x_rate_limit_limit": _find_header_value(response_headers, "X-RateLimit-Limit"),
                        },
                    }
                )
            if _looks_like_auth_bootstrap_probe(path, status, response_body_text):
                bootstrap_key = (method, host, path)
                if bootstrap_key not in seen_auth_bootstrap_probes:
                    seen_auth_bootstrap_probes.add(bootstrap_key)
                    auth_bootstrap_probes.append(
                        {
                            "status": status,
                            "method": method,
                            "host": host,
                            "path": path,
                            "sample_url": sample_url,
                            "response": _summarize_text_snippet(response_body_text),
                            "note": "Unauthenticated bootstrap/session-state probe observed during app startup flow",
                            "entry_index": evidence_index,
                        }
                    )

        extracted_urls: list[str] = []
        extracted_paths: list[str] = []

        request_texts: list[str] = []
        response_texts: list[str] = []
        if not (telemetry_host and _is_probably_compressed(request_body_text)):
            request_texts.append(request_body_text)
        if not (telemetry_host and _is_probably_compressed(response_body_text)):
            response_texts.append(response_body_text)

        for text in request_texts + response_texts:
            extracted_urls.extend(_extract_urls(text))
            extracted_urls.extend(_extract_relative_url_hints(text))
            hash_route_hints.extend(_extract_hash_route_hints(text))

        header_texts = _relevant_header_texts(request_headers) + _relevant_header_texts(response_headers)
        for text in header_texts:
            extracted_urls.extend(_extract_urls(text))
            extracted_urls.extend(_extract_relative_url_hints(text))
            hash_route_hints.extend(_extract_hash_route_hints(text))

        location_header = _find_header_value(response_headers, "Location")
        if location_header:
            extracted_urls.append(location_header)

        extracted_paths.extend(_extract_paths_from_urls(extracted_urls, first_party_hosts))

        for text in request_texts + response_texts + header_texts:
            mined_routes, mined_api_paths, mined_hosts = _mine_discovery_hints_from_text(text, first_party_hosts)
            extracted_paths.extend(mined_routes)
            discovered_api_like_paths.extend(mined_api_paths)
            discovered_subdomains.extend(mined_hosts)
            frontend_routes.extend([route for route in mined_routes if _is_frontend_route_candidate(route)])

        for found_url in _limited_deduped(extracted_urls):
            if _is_useful_interesting_url(found_url):
                interesting_urls.append(found_url)
            if _is_storage_link(found_url):
                storage_links.append(found_url)

            parsed = urlparse(found_url)
            parsed_host = parsed.hostname or parsed.netloc
            if parsed_host:
                sanitized_found_host = _sanitize_host(parsed_host)
                if _is_reference_host(sanitized_found_host):
                    reference_hosts.append(sanitized_found_host)
                elif _is_external_host(parsed_host, first_party_hosts):
                    third_party_hosts.append(sanitized_found_host)
                discovered_subdomains.extend(_extract_subdomain_candidates(parsed_host, first_party_hosts))

        if _is_reference_host(host):
            reference_hosts.append(host)
        elif _is_external_host(host, first_party_hosts):
            third_party_hosts.append(host)

        for route_hint in _limited_deduped(extracted_paths):
            route_reference_hints.append(route_hint)
            if _is_api_like_path(route_hint):
                discovered_api_like_paths.append(route_hint)
            elif _is_frontend_route_candidate(route_hint):
                frontend_routes.append(route_hint)

        if not telemetry_host and _is_script_like_response(content_type, mime_type, response_body_text):
            script_paths, script_api_paths, script_hosts = _mine_discovery_hints_from_text(
                response_body_text,
                first_party_hosts,
                limit=15,
            )
            if script_paths or script_api_paths or script_hosts:
                script_key = (
                    sample_url,
                    tuple(script_paths),
                    tuple(script_api_paths),
                    tuple(script_hosts),
                )
                if script_key not in seen_script_references:
                    seen_script_references.add(script_key)
                    script_reference_hints.append(
                        {
                            "sample_url": sample_url,
                            "discovered_paths": script_paths,
                            "discovered_api_paths": script_api_paths,
                            "discovered_hosts": script_hosts,
                            "entry_index": evidence_index,
                        }
                    )
                route_reference_hints.extend(script_paths)
                discovered_api_like_paths.extend(script_api_paths)
                frontend_routes.extend([route for route in script_paths if _is_frontend_route_candidate(route)])
                discovered_subdomains.extend(script_hosts)

        chunk_route_hint = _chunk_name_to_route_hint(initiator_chunk_name)
        if chunk_route_hint:
            frontend_routes.append(chunk_route_hint)
        if lazy_route_hint:
            lazy_route_path = _normalize_path_hint(f"/{lazy_route_hint.strip('/#')}")
            if lazy_route_path and not _is_api_like_path(lazy_route_path):
                frontend_routes.append(lazy_route_path)

        lower_path = path.lower()
        if not telemetry_host and (any(hint in lower_path for hint in INTERESTING_PATH_HINTS) or any(
            ENV_CONFIG_PATTERN.search(key) for key in response_body_keys
        )):
            config_key = (method, host, path)
            if config_key not in seen_config_like:
                seen_config_like.add(config_key)
                config_like.append(
                    {
                        "method": method,
                        "host": host,
                        "path": path,
                        "sample_url": sample_url,
                        "status": status,
                        "content_type": content_type,
                        "response_body_keys": response_body_keys[:20],
                        "entry_index": evidence_index,
                    }
                )

    return {
        "redirects": redirects,
        "cors": cors,
        "errors": errors,
        "auth_bootstrap_probes": auth_bootstrap_probes,
        "telemetry_endpoints": telemetry_endpoints,
        "storage_links": _dedupe_preserve_order(storage_links),
        "third_party_hosts": _dedupe_preserve_order(third_party_hosts),
        "reference_hosts": _dedupe_preserve_order(reference_hosts),
        "host_roles": host_roles,
        "config_like": config_like,
        "interesting_urls": _limited_deduped(interesting_urls, 50),
        "discovered_api_like_paths": _limited_deduped(discovered_api_like_paths, 50),
        "discovered_subdomains": _limited_deduped(discovered_subdomains, 50),
        "route_reference_hints": _limited_deduped(route_reference_hints, 50),
        "frontend_routes": _limited_deduped(frontend_routes, 50),
        "hash_route_hints": _limited_deduped(hash_route_hints, 25),
        "script_reference_hints": script_reference_hints[:10],
        "script_provenance_hints": script_provenance_hints[:25],
    }
