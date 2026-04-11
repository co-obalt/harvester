"""Write scored HAR recon results to JSON files."""

from __future__ import annotations

import json
from pathlib import Path


def _as_list(value: object) -> list[object]:
    """Return a list or an empty list."""
    if isinstance(value, list):
        return value
    return []


def _as_dict(value: object) -> dict[str, object]:
    """Return a dict or an empty mapping."""
    if isinstance(value, dict):
        return value
    return {}


def _count_unique_auth_artifacts(auth_artifacts: object) -> int:
    """Count unique token and cookie-style artifacts across key categories."""
    artifact_map = _as_dict(auth_artifacts)
    combined: set[str] = set()

    for key in (
        "bearer_tokens",
        "jwts",
        "cookies",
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
    """Flatten unique entry indexes from endpoint objects safely."""
    seen: set[int] = set()
    flattened: list[int] = []

    for endpoint in _as_list(endpoints):
        if not isinstance(endpoint, dict):
            continue

        for entry_index in _as_list(endpoint.get("entry_indexes", [])):
            if not isinstance(entry_index, int):
                continue
            if entry_index in seen:
                continue
            seen.add(entry_index)
            flattened.append(entry_index)

    return flattened


def _build_summary(scored_data: dict[str, object]) -> dict[str, int]:
    """Build output summary counts."""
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


def _build_file_payload(
    summary: dict[str, int],
    sections: dict[str, object],
) -> dict[str, object]:
    """Build a consistent JSON payload for output files."""
    return {
        "summary": summary,
        **sections,
    }


def _compact_response_indicators(value: object) -> dict[str, object]:
    """Keep only compact non-empty response indicators."""
    indicators = _as_dict(value)
    compact: dict[str, object] = {}

    for key in ("response_url_count", "storage_link_count"):
        raw = indicators.get(key, 0)
        count = int(raw) if isinstance(raw, int) or str(raw).isdigit() else 0
        if count > 0:
            compact[key] = count

    for key in ("role_hints", "config_hints", "object_id_hints"):
        values = [str(item) for item in _as_list(indicators.get(key, [])) if str(item)]
        if values:
            compact[key] = values[:10]

    return compact


def _compact_endpoint(endpoint: object) -> dict[str, object]:
    """Reduce endpoint objects to the most useful analyst-facing fields."""
    endpoint_map = _as_dict(endpoint)
    compact = {
        "method": str(endpoint_map.get("method", "")),
        "host": str(endpoint_map.get("host", "")),
        "path": str(endpoint_map.get("path", "")),
        "sample_url": str(endpoint_map.get("sample_url", "")),
        "statuses_seen": [str(item) for item in _as_list(endpoint_map.get("statuses_seen", [])) if str(item)],
        "content_types_seen": [
            str(item) for item in _as_list(endpoint_map.get("content_types_seen", [])) if str(item)
        ],
        "categories": [str(item) for item in _as_list(endpoint_map.get("categories", [])) if str(item)],
        "flags": [str(item) for item in _as_list(endpoint_map.get("flags", [])) if str(item)],
    }

    query_params = [str(item) for item in _as_list(endpoint_map.get("query_params", [])) if str(item)]
    if query_params:
        compact["query_params"] = query_params

    redirects_seen = [str(item) for item in _as_list(endpoint_map.get("redirects_seen", [])) if str(item)]
    if redirects_seen:
        compact["redirects_seen"] = redirects_seen

    response_indicators = _compact_response_indicators(endpoint_map.get("response_indicators", {}))
    if response_indicators:
        compact["response_indicators"] = response_indicators

    if endpoint_map.get("seen_with_auth", False):
        compact["seen_with_auth"] = True
    if endpoint_map.get("seen_with_session_cookie", False):
        compact["seen_with_session_cookie"] = True

    return compact


def _compact_endpoint_list(endpoints: object) -> list[dict[str, object]]:
    """Compact a list of endpoints for output."""
    return [_compact_endpoint(endpoint) for endpoint in _as_list(endpoints) if isinstance(endpoint, dict)]


def _compact_graphql_ops(graphql_ops: object) -> list[dict[str, object]]:
    """Reduce GraphQL operations to the most useful fields."""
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
        field_hints = [str(item) for item in _as_list(op.get("field_hints", [])) if str(item)]
        if field_hints:
            compact["field_hints"] = field_hints[:15]
        if op.get("introspection_detected", False):
            compact["introspection_detected"] = True
        compact_ops.append(compact)

    return compact_ops


def _filter_auth_endpoints(endpoints: object) -> list[dict[str, object]]:
    """Return compact auth-focused endpoints."""
    selected: list[dict[str, object]] = []
    for endpoint in _as_list(endpoints):
        endpoint_map = _as_dict(endpoint)
        path = str(endpoint_map.get("path", "")).lower()
        categories = {str(item).lower() for item in _as_list(endpoint_map.get("categories", []))}
        if "/api/auth/" in path or "auth" in categories:
            selected.append(_compact_endpoint(endpoint_map))
    return selected


def _filter_graphql_endpoints(endpoints: object) -> list[dict[str, object]]:
    """Return compact GraphQL endpoints."""
    selected: list[dict[str, object]] = []
    for endpoint in _as_list(endpoints):
        endpoint_map = _as_dict(endpoint)
        path = str(endpoint_map.get("path", "")).lower()
        if "/graphql" in path:
            selected.append(_compact_endpoint(endpoint_map))
    return selected


def _filter_api_endpoints(endpoints: object) -> list[dict[str, object]]:
    """Return compact API endpoints excluding auth and GraphQL-specific buckets."""
    selected: list[dict[str, object]] = []
    for endpoint in _as_list(endpoints):
        endpoint_map = _as_dict(endpoint)
        path = str(endpoint_map.get("path", "")).lower()
        if "/api/" not in path:
            continue
        if "/api/auth/" in path or "/graphql" in path:
            continue
        selected.append(_compact_endpoint(endpoint_map))
    return selected


def _filter_authenticated_page_routes(endpoints: object) -> list[dict[str, object]]:
    """Return authenticated page-data routes separately from core APIs."""
    selected: list[dict[str, object]] = []
    for endpoint in _as_list(endpoints):
        endpoint_map = _as_dict(endpoint)
        path = str(endpoint_map.get("path", "")).lower()
        content_types = {
            str(item).lower() for item in _as_list(endpoint_map.get("content_types_seen", [])) if str(item)
        }
        query_params = {str(item).lower() for item in _as_list(endpoint_map.get("query_params", [])) if str(item)}
        if "/api/" in path or "/graphql" in path:
            continue
        if "text/x-component" in content_types and "_rsc" in query_params:
            selected.append(_compact_endpoint(endpoint_map))
    return selected


def _compact_high_value_artifacts(auth_artifacts: object) -> dict[str, object]:
    """Keep the auth artifacts bucket readable and compact."""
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
        values = [str(item) for item in _as_list(artifacts.get(source_key, [])) if str(item)]
        if values:
            compact[output_key] = values

    legacy_api_key_values = [
        str(item) for item in _as_list(artifacts.get("api_key_like_values", [])) if str(item)
    ]
    overlap = set(compact.get("jwts", [])) | set(compact.get("session_token_like_values", [])) | set(
        compact.get("csrf_like_values", [])
    )
    generic_secret_values = [
        value for value in compact.get("generic_secret_like_values", legacy_api_key_values) if value not in overlap
    ]
    if generic_secret_values:
        compact["generic_secret_like_values"] = [_mask_output_secret(value) for value in generic_secret_values]
    elif "generic_secret_like_values" in compact:
        del compact["generic_secret_like_values"]

    for key in ("bearer_tokens", "jwts", "session_token_like_values", "csrf_like_values"):
        if key in compact:
            compact[key] = [_mask_output_secret(value) for value in compact[key]]

    return compact


def _mask_output_secret(value: str) -> str:
    """Mask long secret-like values for compact analyst-facing output."""
    if len(value) <= 24:
        return value
    return f"{value[:10]}...{value[-6:]}"


def _compact_context_signals(context_signals: object) -> dict[str, object]:
    """Trim context signals to high-value, low-noise sections."""
    signals = _as_dict(context_signals)
    compact: dict[str, object] = {}

    for key in ("redirects", "errors", "config_like"):
        values = _as_list(signals.get(key, []))
        if values:
            compact[key] = values

    for key in (
        "third_party_hosts",
        "storage_links",
        "interesting_urls",
        "discovered_api_like_paths",
        "discovered_subdomains",
        "route_reference_hints",
    ):
        values = [str(item) for item in _as_list(signals.get(key, [])) if str(item)]
        if values:
            compact[key] = values[:50]

    script_hints: list[dict[str, object]] = []
    for item in _as_list(signals.get("script_reference_hints", []))[:25]:
        hint = _as_dict(item)
        compact_hint = {
            "sample_url": str(hint.get("sample_url", "")),
            "discovered_paths": [str(value) for value in _as_list(hint.get("discovered_paths", [])) if str(value)][:15],
            "discovered_api_paths": [
                str(value) for value in _as_list(hint.get("discovered_api_paths", [])) if str(value)
            ][:15],
            "discovered_hosts": [str(value) for value in _as_list(hint.get("discovered_hosts", [])) if str(value)][:15],
        }
        if compact_hint["sample_url"] or compact_hint["discovered_paths"] or compact_hint["discovered_api_paths"] or compact_hint["discovered_hosts"]:
            script_hints.append(compact_hint)
    if script_hints:
        compact["script_reference_hints"] = script_hints

    cors_entries = [entry for entry in _as_list(signals.get("cors", [])) if isinstance(entry, dict)]
    if cors_entries:
        compact["cors"] = cors_entries[:25]

    return compact


def _write_json_file(file_path: Path, data: object) -> None:
    """Write pretty-printed JSON to disk."""
    file_path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def write_output(scored_data: dict[str, object], output_dir: Path) -> dict[str, object]:
    """Write scored results into the output directory and return a summary."""
    output_dir.mkdir(parents=True, exist_ok=True)

    tier1 = _as_list(scored_data.get("tier1", []))
    tier2 = _as_list(scored_data.get("tier2", []))
    tier3 = _as_list(scored_data.get("tier3", []))
    auth_artifacts = _as_dict(scored_data.get("auth_artifacts", {}))
    graphql_ops = _as_list(scored_data.get("graphql_ops", []))
    context_signals = _as_dict(scored_data.get("context_signals", {}))
    summary = _build_summary(scored_data)
    tier3_entry_indexes = _flatten_unique_entry_indexes(tier3)
    compact_tier1 = _compact_endpoint_list(tier1)
    compact_tier2 = _compact_endpoint_list(tier2)
    compact_tier3 = _compact_endpoint_list(tier3)
    compact_graphql = _compact_graphql_ops(graphql_ops)
    compact_context = _compact_context_signals(context_signals)

    core_attack_surface_path = output_dir / "core_attack_surface.json"
    context_signals_path = output_dir / "context_signals.json"
    evidence_index_path = output_dir / "evidence_index.json"

    _write_json_file(
        core_attack_surface_path,
        _build_file_payload(
            summary,
            {
                "auth_endpoints": _filter_auth_endpoints(tier1),
                "graphql_endpoints": _filter_graphql_endpoints(tier1),
                "api_endpoints": _filter_api_endpoints(tier1),
                "authenticated_page_routes": _filter_authenticated_page_routes(tier1 + tier2),
                "high_value_artifacts": _compact_high_value_artifacts(auth_artifacts),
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
    _write_json_file(
        context_signals_path,
        _build_file_payload(
            summary,
            {
                "tier2": compact_tier2,
                "context_signals": compact_context,
            },
        ),
    )
    _write_json_file(
        evidence_index_path,
        _build_file_payload(
            summary,
            {
                "tier3": compact_tier3,
                "tier3_entry_indexes": tier3_entry_indexes,
            },
        ),
    )

    return {
        "core_attack_surface": str(core_attack_surface_path.resolve()),
        "context_signals": str(context_signals_path.resolve()),
        "evidence_index": str(evidence_index_path.resolve()),
        **summary,
    }
