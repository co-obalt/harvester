"""Lightweight self-check for HARVESTR output/report consistency."""

from __future__ import annotations

from pathlib import Path

from extractor import extract_auth_artifacts, extract_context_signals, extract_endpoints, extract_graphql
from output import write_output
from parser import parse_har_file
from scorer import score_and_tier


def _mock_validation_entries() -> list[dict[str, object]]:
    return [
        {
            "entry_index": 0,
            "started_at": "2026-04-12T00:00:00Z",
            "method": "POST",
            "url": "https://app.example.com/api_v2/gpt/livechat/extern/conf?client_id=widget-client&state=opaque-state&pid=persona-42",
            "status": 200,
            "scheme": "https",
            "netloc": "app.example.com",
            "host": "app.example.com",
            "port": 443,
            "path": "/api_v2/gpt/livechat/extern/conf",
            "query_params": ["client_id", "state", "pid"],
            "query_param_samples": {"client_id": ["widget-client"], "state": ["opaque-state"], "pid": ["persona-42"]},
            "request_headers": {"Authorization": "Bearer token"},
            "response_headers": {
                "Access-Control-Allow-Origin": "https://app.example.com",
                "Access-Control-Allow-Credentials": "true",
            },
            "request_body_text": "",
            "response_body_text": '{"accessToken":"abc","personaId":"p1","projectId":"pr1","tenantId":"t1","signature":"sig"}',
            "request_body_keys": [],
            "request_body_param_samples": {},
            "response_body_keys": ["accessToken", "personaId", "projectId", "tenantId", "signature"],
            "request_cookie_names": ["sessionid"],
            "response_set_cookie_names": [],
            "response_set_cookie_details": [],
            "request_body_size": 0,
            "response_body_size": 100,
            "redirect_target": "",
            "content_type": "application/json",
            "mime_type": "application/json",
            "initiator_type": "script",
            "initiator_url": "https://cdn.example.com/static/js/livechat.chunk.js",
            "initiator_script_name": "livechat.chunk.js",
            "initiator_chunk_name": "livechat.chunk.js",
            "lazy_route_hint": "livechat",
        },
        {
            "entry_index": 1,
            "started_at": "2026-04-12T00:00:01Z",
            "method": "POST",
            "url": "https://app.example.com/#/auth/register",
            "status": 200,
            "scheme": "https",
            "netloc": "app.example.com",
            "host": "app.example.com",
            "port": 443,
            "path": "/pageview",
            "query_params": ["email", "bs"],
            "query_param_samples": {"email": ["analyst@example.com"], "bs": ["bootstrap-seed"]},
            "request_headers": {"Referer": "https://app.example.com/docs"},
            "response_headers": {"Access-Control-Allow-Origin": "*"},
            "request_body_text": "{\"page\":\"#/auth/register\",\"context\":{\"docs\":\"/help/docs\"}}",
            "response_body_text": "",
            "request_body_keys": [],
            "request_body_param_samples": {},
            "response_body_keys": [],
            "request_cookie_names": [],
            "response_set_cookie_names": [],
            "response_set_cookie_details": [],
            "request_body_size": 0,
            "response_body_size": 0,
            "redirect_target": "",
            "content_type": "application/json",
            "mime_type": "application/json",
            "initiator_type": "script",
            "initiator_url": "https://cdn.example.com/static/js/auth-register.chunk.js",
            "initiator_script_name": "auth-register.chunk.js",
            "initiator_chunk_name": "auth-register.chunk.js",
            "lazy_route_hint": "auth/register",
        },
    ]


def main() -> int:
    repo_root = Path(__file__).resolve().parent
    har_path = repo_root / "_smoke_test.har"
    output_dir = repo_root / "output_self_check"

    entries = parse_har_file(har_path)
    scored_data = score_and_tier(
        extract_endpoints(entries),
        extract_auth_artifacts(entries),
        extract_graphql(entries),
        extract_context_signals(entries),
    )
    summary = write_output(scored_data, output_dir, write_json=True)

    assert summary["total_endpoints"] > 0
    assert Path(summary["subdomains"]).exists()
    assert Path(summary["endpoints"]).exists()
    assert Path(summary["core_attack_surface"]).exists()
    assert Path(summary["core_attack_surface"]).parent.name == "raw"

    core_attack_surface = (output_dir / "raw" / "core_attack_surface.json").read_text(encoding="utf-8")
    assert '"api_endpoints"' in core_attack_surface
    assert '"auth_endpoints"' in core_attack_surface

    mocked_entries = _mock_validation_entries()
    mocked_endpoints = extract_endpoints(mocked_entries)
    mocked_context = extract_context_signals(mocked_entries)
    mocked_scored = score_and_tier(
        mocked_endpoints,
        extract_auth_artifacts(mocked_entries),
        extract_graphql(mocked_entries),
        mocked_context,
    )

    livechat_endpoint = next(
        endpoint for endpoint in mocked_endpoints if endpoint["path"] == "/api_v2/gpt/livechat/extern/conf"
    )
    assert "high_value_config" in livechat_endpoint["flags"]
    assert livechat_endpoint["response_indicators"]["high_value_config_score"] >= 3
    assert livechat_endpoint["provenance_hints"]["initiated_by_chunks"] == ["livechat.chunk.js"]
    assert any(endpoint["path"] == "/api_v2/gpt/livechat/extern/conf" for endpoint in mocked_scored["tier1"])
    assert any(finding["name"] == "client_id" for finding in extract_auth_artifacts(mocked_entries)["parameter_findings"])

    cors_profiles = {entry["path"]: entry["cors_profile"] for entry in mocked_context["cors"]}
    assert cors_profiles["/api_v2/gpt/livechat/extern/conf"] == "first_party_credentialed_cors"
    assert cors_profiles["/pageview"] == "wildcard_origin_cors"
    assert mocked_context["script_provenance_hints"]
    assert "#/auth/register" in mocked_context["hash_route_hints"]
    assert "/docs" in mocked_context["frontend_routes"] or "/help/docs" in mocked_context["frontend_routes"]
    mocked_output = write_output(mocked_scored, output_dir / "mocked", write_json=False)
    discovery_txt = Path(mocked_output["discovery"]).read_text(encoding="utf-8")
    tokens_txt = Path(mocked_output["tokens"]).read_text(encoding="utf-8")
    assert "#/auth/register" in discovery_txt
    assert "opaque-state" in tokens_txt or "widget-client" in tokens_txt

    print("HARVESTR self-check passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
