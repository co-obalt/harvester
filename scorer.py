"""Score extracted HAR findings into security-priority tiers."""

from __future__ import annotations


TIER1_PATH_MARKERS = ("/admin", "/internal", "/debug", "/swagger", "/openapi", "/graphql")
TIER1_CATEGORIES = {"admin", "internal", "role_permission", "auth", "config_bootstrap"}
TIER1_STATUS_CODES = {"401", "403"}
TIER1_FLAGS = {"version:v1", "version:v2", "version:v3"}

TIER2_STATUS_CODES = {"429", "500", "502", "503"}
TIER2_CATEGORIES = {"storage", "search", "export", "user_data", "billing", "config_feature_flag"}
TIER2_FLAGS = {"cors", "config_like", "high_value_config"}

API_PATH_HINTS = ("/api/", "/api_v1/", "/api_v2/", "/api_v3/", "/graphql", "/trpc/", "/rpc/", "/v1/", "/v2/", "/v3/")


def _normalize_status(status: object) -> str:
    """Return a comparable string form of an HTTP status code."""
    if isinstance(status, int):
        return str(status)
    if isinstance(status, str):
        return status.strip()
    return ""


def _as_string_list(value: object) -> list[str]:
    """Return a normalized list of strings."""
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if str(item)]


def _as_dict(value: object) -> dict[str, object]:
    """Return a dictionary or an empty mapping."""
    if isinstance(value, dict):
        return value
    return {}


def _endpoint_flags(endpoint: dict[str, object]) -> set[str]:
    """Return endpoint flags as a lowercase set."""
    return {flag.lower() for flag in _as_string_list(endpoint.get("flags", []))}


def _endpoint_categories(endpoint: dict[str, object]) -> set[str]:
    """Return endpoint categories as a lowercase set."""
    return {category.lower() for category in _as_string_list(endpoint.get("categories", []))}


def _endpoint_statuses(endpoint: dict[str, object]) -> set[str]:
    """Return all statuses seen for an endpoint."""
    statuses = {_normalize_status(endpoint.get("status", ""))}
    statuses.update(_normalize_status(status) for status in _as_string_list(endpoint.get("statuses_seen", [])))
    statuses.discard("")
    return statuses


def _response_indicator_lists(endpoint: dict[str, object]) -> tuple[list[str], list[str], list[str], list[str], list[str]]:
    """Return response-side indicator lists."""
    indicators = _as_dict(endpoint.get("response_indicators", {}))
    role_hints = _as_string_list(indicators.get("role_hints", []))
    config_hints = _as_string_list(indicators.get("config_hints", []))
    object_id_hints = _as_string_list(indicators.get("object_id_hints", []))
    high_value_config_hints = _as_string_list(indicators.get("high_value_config_hints", []))
    bootstrap_hints = _as_string_list(indicators.get("bootstrap_hints", []))
    return role_hints, config_hints, object_id_hints, high_value_config_hints, bootstrap_hints


def _high_value_config_score(endpoint: dict[str, object]) -> int:
    indicators = _as_dict(endpoint.get("response_indicators", {}))
    raw = indicators.get("high_value_config_score", 0)
    if isinstance(raw, int):
        return raw
    return int(raw) if str(raw).isdigit() else 0


def _content_types(endpoint: dict[str, object]) -> set[str]:
    """Return normalized content types seen for an endpoint."""
    return {content_type.lower() for content_type in _as_string_list(endpoint.get("content_types_seen", []))}


def _endpoint_key(endpoint: dict[str, object]) -> tuple[str, str, str]:
    """Build a stable endpoint key for context correlation."""
    return (
        str(endpoint.get("method", "")).upper(),
        str(endpoint.get("host", "")),
        str(endpoint.get("path", "")),
    )


def _context_entry_key(entry: dict[str, object]) -> tuple[str, str, str]:
    """Build an endpoint key from a context-signals entry."""
    return (
        str(entry.get("method", "")).upper(),
        str(entry.get("host", "")),
        str(entry.get("path", "")),
    )


def _build_context_lookup(context_signals: dict[str, object]) -> dict[str, set[tuple[str, str, str]]]:
    """Build quick lookup sets from context signals for endpoint scoring."""
    lookup: dict[str, set[tuple[str, str, str]]] = {
        "redirects": set(),
        "cors": set(),
        "errors": set(),
        "config_like": set(),
        "auth_bootstrap_probes": set(),
    }

    for key in lookup:
        entries = context_signals.get(key, [])
        if not isinstance(entries, list):
            continue

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            lookup[key].add(_context_entry_key(entry))

    return lookup


def _has_tier1_path_marker(path: str) -> bool:
    """Check whether a path has a Tier 1 marker."""
    lowered_path = path.lower()
    return any(marker in lowered_path for marker in TIER1_PATH_MARKERS)


def _looks_like_api_path(path: str) -> bool:
    """Keep scorer aligned with extractor/output for API-style routes."""
    lowered_path = path.lower()
    if any(marker in lowered_path for marker in API_PATH_HINTS):
        return True
    segments = [segment for segment in lowered_path.split("/") if segment]
    if not segments:
        return False
    if segments[0].startswith("api_v"):
        return True
    return segments[0] in {"n", "m"} and len(segments) >= 2 and segments[1] in {"internal", "rpc", "auth"}


def _is_page_data_route(endpoint: dict[str, object]) -> bool:
    """Detect authenticated page-data fetches that should not become Tier 1 by default."""
    path = str(endpoint.get("path", "")).lower()
    if _looks_like_api_path(path):
        return False

    content_types = _content_types(endpoint)
    if "text/x-component" not in content_types:
        return False

    query_params = {param.lower() for param in _as_string_list(endpoint.get("query_params", []))}
    return "_rsc" in query_params


def _is_high_value_api_route(endpoint: dict[str, object]) -> bool:
    """Detect clearly high-value API-style routes."""
    path = str(endpoint.get("path", "")).lower()
    if "high_value_config" in _endpoint_flags(endpoint):
        return True
    if "/graphql" in path:
        return True
    if "/api/auth/" in path or "oauth" in path:
        return True
    if _has_tier1_path_marker(path):
        return True
    return False


def _has_auth_path_signal(path: str) -> bool:
    """Detect high-value auth/session endpoint paths."""
    lowered_path = path.lower()
    return "/auth/" in lowered_path or "session" in lowered_path or "token" in lowered_path


def _has_authenticated_behavior(endpoint: dict[str, object]) -> bool:
    """Check whether an endpoint shows authenticated behavior."""
    return bool(endpoint.get("seen_with_auth", False)) or bool(endpoint.get("seen_with_session_cookie", False))


def _has_strong_secondary_signal(endpoint: dict[str, object]) -> bool:
    """Check for an additional strong signal alongside authenticated behavior."""
    path = str(endpoint.get("path", ""))
    categories = _endpoint_categories(endpoint)
    role_hints, config_hints, object_id_hints, high_value_config_hints, bootstrap_hints = _response_indicator_lists(endpoint)

    if _is_high_value_api_route(endpoint):
        return True

    if _has_auth_path_signal(path):
        return True

    if categories.intersection(TIER1_CATEGORIES):
        return True

    if role_hints or config_hints or object_id_hints or high_value_config_hints or bootstrap_hints:
        return True

    return False


def _matches_tier1(
    endpoint: dict[str, object],
    context_lookup: dict[str, set[tuple[str, str, str]]],
) -> bool:
    """Check whether an endpoint belongs in Tier 1."""
    path = str(endpoint.get("path", ""))
    flags = _endpoint_flags(endpoint)
    categories = _endpoint_categories(endpoint)
    statuses = _endpoint_statuses(endpoint)
    endpoint_key = _endpoint_key(endpoint)
    role_hints, config_hints, object_id_hints, high_value_config_hints, bootstrap_hints = _response_indicator_lists(endpoint)

    if _is_page_data_route(endpoint):
        return False

    if _is_high_value_api_route(endpoint):
        return True

    if _high_value_config_score(endpoint) >= 3:
        return True

    if _has_auth_path_signal(path) and _has_authenticated_behavior(endpoint):
        return True

    if categories.intersection(TIER1_CATEGORIES):
        return True

    if statuses.intersection(TIER1_STATUS_CODES):
        return True

    if flags.intersection(TIER1_FLAGS):
        return True

    if endpoint_key in context_lookup.get("errors", set()) and statuses.intersection(TIER1_STATUS_CODES):
        return True

    if _has_authenticated_behavior(endpoint) and (
        role_hints or config_hints or object_id_hints or high_value_config_hints or bootstrap_hints
    ) and (_has_tier1_path_marker(path) or categories.intersection(TIER1_CATEGORIES)):
        return True

    if _has_authenticated_behavior(endpoint) and _has_strong_secondary_signal(endpoint):
        return True

    return False


def _matches_tier2(
    endpoint: dict[str, object],
    context_lookup: dict[str, set[tuple[str, str, str]]],
) -> bool:
    """Check whether an endpoint belongs in Tier 2."""
    flags = _endpoint_flags(endpoint)
    categories = _endpoint_categories(endpoint)
    statuses = _endpoint_statuses(endpoint)
    query_params = _as_string_list(endpoint.get("query_params", []))
    redirects_seen = _as_string_list(endpoint.get("redirects_seen", []))
    indicators = _as_dict(endpoint.get("response_indicators", {}))
    role_hints, config_hints, _, high_value_config_hints, bootstrap_hints = _response_indicator_lists(endpoint)
    endpoint_key = _endpoint_key(endpoint)
    content_types = _content_types(endpoint)

    if statuses.intersection(TIER2_STATUS_CODES):
        return True

    if categories.intersection(TIER2_CATEGORIES):
        return True

    if redirects_seen or endpoint_key in context_lookup.get("redirects", set()):
        return True

    if flags.intersection(TIER2_FLAGS):
        return True

    if endpoint_key in context_lookup.get("cors", set()):
        return True

    if endpoint_key in context_lookup.get("config_like", set()):
        return True

    if endpoint_key in context_lookup.get("auth_bootstrap_probes", set()):
        return True

    if endpoint_key in context_lookup.get("errors", set()) and statuses.intersection(TIER2_STATUS_CODES):
        return True

    if int(indicators.get("response_url_count", 0) or 0) > 0:
        return True

    if int(indicators.get("storage_link_count", 0) or 0) > 0:
        return True

    if len(query_params) >= 2:
        return True

    if role_hints or config_hints:
        return True

    if high_value_config_hints or bootstrap_hints or _high_value_config_score(endpoint) >= 2:
        return True

    if _is_page_data_route(endpoint):
        return True

    if "text/x-component" in content_types and bool(endpoint.get("seen_with_auth", False)):
        return True

    return False


def _build_summary(
    endpoints: list[dict[str, object]],
    tier1: list[dict[str, object]],
    tier2: list[dict[str, object]],
    tier3: list[dict[str, object]],
    graphql_ops: list[dict[str, object]],
) -> dict[str, int]:
    """Build basic score summary counts."""
    return {
        "total_endpoints": len(endpoints),
        "total_tier1": len(tier1),
        "total_tier2": len(tier2),
        "total_tier3": len(tier3),
        "total_graphql_ops": len(graphql_ops),
    }


def score_and_tier(
    endpoints: list[dict[str, object]],
    auth_artifacts: dict[str, object],
    graphql_ops: list[dict[str, object]],
    context_signals: dict[str, object],
) -> dict[str, object]:
    """Sort endpoints into Tier 1, Tier 2, and Tier 3 priority groups."""
    tier1: list[dict[str, object]] = []
    tier2: list[dict[str, object]] = []
    tier3: list[dict[str, object]] = []
    context_lookup = _build_context_lookup(context_signals)

    for endpoint in endpoints:
        if not isinstance(endpoint, dict):
            continue

        if _matches_tier1(endpoint, context_lookup):
            tier1.append(endpoint)
        elif _matches_tier2(endpoint, context_lookup):
            tier2.append(endpoint)
        else:
            tier3.append(endpoint)

    summary = _build_summary(endpoints, tier1, tier2, tier3, graphql_ops)

    return {
        "tier1": tier1,
        "tier2": tier2,
        "tier3": tier3,
        "auth_artifacts": auth_artifacts,
        "graphql_ops": graphql_ops,
        "context_signals": context_signals,
        "summary": summary,
    }
