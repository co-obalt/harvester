"""Lightweight self-check for HARVESTR output/report consistency."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode

from capture_view import build_capture_view
from cookie_audit import audit_session_cookies
from extractor import extract_auth_artifacts, extract_context_signals, extract_endpoints, extract_graphql
from output import write_output
from parser import parse_har_document, parse_har_file
from scorer import score_and_tier
from security_review import build_security_review


def _check_flow_metadata() -> None:
    origin = "https://app.example.test"
    first = 'query Profile { profile(filter: "private-marker") { ...Fields } } fragment Fields on User { name }'
    second = first.replace("private-marker", "other-value")
    document = f"{first}\n query Invoices {{ invoices {{ number }} }}"
    persisted_hash = "a" * 64

    def entry(path, payload=None, response=None):
        request = {"url": origin + path, "method": "GET"}
        if payload is not None:
            request.update(method="POST", postData={"mimeType": "application/json", "text": json.dumps(payload)})
        content = {} if response is None else {"text": json.dumps(response), "mimeType": "application/json"}
        return {"request": request, "response": {"status": 200, "content": content}}

    batch = [{"query": document, "operationName": "Profile"}, {"query": document, "operationName": "Invoices"}]
    archive = {"log": {"entries": [
        entry("/graphql?" + urlencode({"operationName": "Profile", "query": document}), response={"data": {"profile": {"name": "private-marker"}}}),
        entry("/graphql", {"query": second}),
        entry("/graphql", batch, [{"data": {"profile": {"name": "A"}}}, {"data": {"invoices": [{"number": 1}]}}]),
        entry("/graphql", batch, {"errors": []}),
        entry("/graphql", {"extensions": {"persistedQuery": {"sha256Hash": persisted_hash}}}),
        entry("/graphql", {"query": document}),
        entry("/search", {"query": "regular search terms"}),
        entry("/graphql", {"query": first.replace("{ name }", "{ name locale }")}),
        entry("/graphql", {"query": "query profile { profile { name } }"}),
    ]}}
    model = build_capture_view(archive, [])
    flows = [request["flow"] for request in model["requests"]]
    operations = [flow["operations"] for flow in flows]
    assert operations[0][0]["key"] == "name:Profile"
    assert operations[0][0]["shape"] == operations[1][0]["shape"] == operations[2][0]["shape"]
    assert operations[0][0]["shape"] != operations[7][0]["shape"]
    assert operations[8][0]["key"] == "name:profile"
    assert [op["label"] for op in operations[2]] == ["Profile", "Invoices"]
    assert "data.profile.name" in operations[2][0]["response_fields"]
    assert any("invoices" in name for name in operations[2][1]["response_fields"])
    assert not any("invoices" in name for name in operations[2][0]["response_fields"])
    assert all(op["response_fields"] is None for op in operations[3])
    assert operations[4][0]["key"].startswith("persisted:")
    assert operations[5][0]["key"] is None and operations[6] == []
    assert "private-marker" not in json.dumps(flows) and persisted_hash not in json.dumps(flows)
    reports = next(report["items"] for report in model["reports"] if report["id"] == "graphql")
    assert next(report["refs"] for report in reports if report["title"] == "Invoices") == [2, 3]


def _check_cookie_audit(scored_data: dict[str, object]) -> None:
    redaction_marker = "audit-fixture-sensitive-value"
    url = f"https://test.example:8443/account/{redaction_marker}?secret={redaction_marker}"
    header_sets = [
        [
            ("Set-Cookie", f"sessionid={redaction_marker}; Path=/; HttpOnly"),
            ("set-cookie", f"JSESSIONID={redaction_marker}; Path=/; sEcUrE"),
            ("Set-Cookie", f"preference={redaction_marker}; Path=/"),
        ],
        [("Set-Cookie", "sessionid=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT")],
        [("Set-Cookie", "sessionid=deleted; Max-Age=0")],
        [("Set-Cookie", f"PHPSESSID={redaction_marker}; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=600")],
        [("Set-Cookie", "sessionid=a, other=b; Secure")],
        [("Set-Cookie", f"AccountIdentity={redaction_marker}; Path=/")],
        [("Set-Cookie", "sessionid=; Path=/")],
        [("Set-Cookie", f"refresh_token={redaction_marker}; HttpOnly; SameSite=nOnE")],
        [("Set-Cookie", f"access_token={redaction_marker}; Secure; HttpOnly; SameSite=None")],
        [],
    ]
    entries = [
        {
            "startedDateTime": "2026-04-11T12:00:00Z",
            "request": {"method": "GET", "url": url, "headers": [{"name": "Cookie", "value": "sessionid=abc"}]},
            "response": {
                "status": 200,
                "headers": [{"name": name, "value": value} for name, value in headers],
                "cookies": [{"name": "sessionid", "value": "abc", "secure": False}],
            },
        }
        for headers in header_sets
    ]
    with TemporaryDirectory() as directory:
        har_path = Path(directory) / "cookies.har"
        har_path.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
        normalized = parse_har_file(har_path)
        audit = audit_session_cookies(normalized, ["AccountIdentity"])
        assert audit["status"] == "checked"
        assert audit["session_cookies_checked"] == 6
        assert audit["set_cookie_headers_skipped"] == 1
        findings = audit["findings"]
        assert [
            (item["cookie_name"], item["evidence"]["entry_index"], item["rule_id"]) for item in findings
        ] == [
            ("sessionid", 0, "session-cookie-missing-secure"),
            ("JSESSIONID", 0, "session-cookie-missing-httponly"),
            ("PHPSESSID", 3, "session-cookie-missing-secure"),
            ("PHPSESSID", 3, "session-cookie-missing-httponly"),
            ("AccountIdentity", 5, "session-cookie-missing-secure"),
            ("AccountIdentity", 5, "session-cookie-missing-httponly"),
            ("refresh_token", 7, "session-cookie-missing-secure"),
        ]
        assert findings[0]["evidence"]["origin"] == "https://test.example:8443"
        assert findings[4]["session_identification"] == "configured_name"
        assert findings[-1]["evidence"]["same_site"] == "None"
        assert len(audit_session_cookies(normalized, [])["findings"]) == 5
        assert audit_session_cookies(normalized[-1:], [])["status"] == "no_set_cookie_evidence"
        assert audit_session_cookies(normalized[1:3], [])["status"] == "no_session_cookies_observed"

        summary = write_output(scored_data, Path(directory), write_json=True, cookie_audit=audit)
        text_report = Path(summary["cookie_audit"]).read_text(encoding="utf-8")
        json_report = Path(summary["cookie_audit_json"]).read_text(encoding="utf-8")
        assert "HAR entry 0 (zero-based)" in text_report
        assert "Session cookie missing HttpOnly" in text_report
        assert "SameSite=None without Secure" in text_report
        assert json.loads(json_report) == audit
        assert redaction_marker not in text_report and redaction_marker not in json_report


def _check_extension_initiator() -> None:
    extension = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/script.js"
    entries = parse_har_document({"log": {"entries": [{
        "request": {"url": "https://service.example/api/records"},
        "response": {"status": 200},
        "serverIPAddress": "192.0.2.18",
        "_initiator": {"type": "script", "stack": {"callFrames": [], "parent": {"callFrames": [{"url": extension}]}}},
    }]}})
    assert entries[0]["initiator_source"] == "initiator"
    assert entries[0]["initiator_url"] == extension
    assert entries[0]["server_ip"] == "192.0.2.18"


def _check_security_review(scored_data: dict[str, object]) -> None:
    marker = "fictional-credential-92"

    def request(url: str, headers: list[dict], response: dict | None = None) -> dict:
        return {"request": {"url": url, "method": "GET", "headers": headers}, "response": response or {"status": 200}}

    authorization = [{"name": "Authorization", "value": f"Bearer {marker}"}]
    binary = bytes([0x30, 62, 0x02, 60]) + bytes(60)
    key = base64.b64encode(binary).decode("ascii")
    pem = f"-----BEGIN PRIVATE KEY-----\n{key}\n-----END PRIVATE KEY-----"
    entries = parse_har_document({"log": {"entries": [
        request("http://configured.example/account", authorization + [{"name": "Cookie", "value": f"app_session={marker}"}]),
        request("https://configured.example/read?access_token=" + marker + "&api_key=" + marker, authorization),
        request("https://configured.example/redacted?access_token=%5Bredacted%5D", []),
        request("https://configured.example/config", [], {"status": 200, "content": {"text": json.dumps({"key": pem})}}),
        request("http://localhost/api", authorization),
        request("http://configured.example/no-response", authorization, {"status": 0}),
        request("https://configured.example/login", [], {"status": 200, "headers": [
            {"name": "Set-Cookie", "value": f"app_session={marker}; HttpOnly"},
        ]}),
        request("http://configured.example/session", [{"name": "Cookie", "value": f"sessionid={marker}"}]),
        request("https://configured.example/example", [], {"status": 200, "content": {
            "text": "-----BEGIN PRIVATE KEY-----\n[redacted]\n-----END PRIVATE KEY-----",
        }}),
        None,
        request("https://configured.example/read?access_token=" + marker, [], {"status": "403"}),
    ]}})
    audit = audit_session_cookies(entries, ["app_session"])
    report = build_security_review(entries, audit, ["app_session"])
    assert report["major_count"] == 5
    assert report["review_count"] == 2
    assert [(item["entry_index"], item["rule_id"]) for item in report["findings"]] == [
        (0, "authorization-over-cleartext"), (0, "session-cookie-over-cleartext"),
        (1, "credential-in-url-query"), (3, "private-key-material-in-response"), (10, "credential-in-url-query"),
        (6, "session-cookie-missing-secure"), (7, "session-cookie-over-cleartext"),
    ]
    with TemporaryDirectory() as directory:
        summary = write_output(scored_data, Path(directory), write_json=True, security_review=report, export_evidence=True)
        text_report = Path(summary["security_findings"]).read_text(encoding="utf-8")
        json_report = Path(summary["security_findings_json"]).read_text(encoding="utf-8")
        assert "HAR entry #3 (zero-based)" in text_report
        assert marker not in text_report and marker not in json_report
        assert key not in text_report and key not in json_report
        assert "Occurrences: 2" in text_report
        packet_text = Path(summary["evidence_packet"]).read_text(encoding="utf-8")
        packet = json.loads(packet_text)
        repeated = next(group for group in packet["groups"] if group["rule_id"] == "credential-in-url-query")
        assert packet["group_count"] == 6 and packet["occurrence_count"] == 7
        assert [item["har_entry_index"] for item in repeated["occurrences"]] == [1, 10]
        assert [item["http_status"] for item in repeated["occurrences"]] == [200, 403]
        for private in (marker, key, "configured.example", "/read", "access_token", "app_session"):
            assert private not in packet_text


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
    _check_cookie_audit(scored_data)
    _check_extension_initiator()
    _check_security_review(scored_data)
    _check_flow_metadata()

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
