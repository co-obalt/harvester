"""Build the browser workspace model from a normalized HAR and its analysis."""

from __future__ import annotations

import json
from collections import defaultdict
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from analysis import analyze_entries
from cookie_audit import audit_session_cookies
from evidence import CONTROL, display_path as _path
from flow_metadata import flow_metadata
from parser import EXTENSION_SCHEMES, NETWORK_SCHEMES, parse_har_document
from security_review import build_security_review


ROLE_NAMES = {
    "first_party_app": "App host",
    "first_party_asset_or_cdn": "Asset host",
    "third_party_telemetry": "Telemetry",
    "third_party_marketing": "Marketing",
    "third_party_payment": "Payments",
    "third_party_payments": "Payments",
    "third_party_service": "External service",
    "docs_or_reference": "Reference",
}
SERVICE_CATALOG = json.loads((Path(__file__).resolve().parent / "gui/service-catalog.json").read_text(encoding="utf-8"))


def _text(value: object, limit: int = 180) -> str:
    return CONTROL.sub("", str(value or ""))[:limit]


def _address(value: object) -> tuple[str, str]:
    """Return network or extension origin and display path without credentials or query values."""
    try:
        url = urlsplit(str(value or ""))
        host = url.hostname
        port = url.port
    except ValueError:
        return "", ""
    if not host or url.scheme not in NETWORK_SCHEMES | EXTENSION_SCHEMES:
        return "", ""
    authority = f"[{host}]" if ":" in host else host
    if port and (url.scheme, port) not in (("http", 80), ("https", 443), ("ws", 80), ("wss", 443)):
        authority = f"{authority}:{port}"
    return _text(f"{url.scheme}://{authority}", 300), _path(url.path)


def _reference(value: object, base: str = "") -> str:
    try:
        absolute = urljoin(base, str(value)) if base and value else value
    except ValueError:
        return ""
    origin, path = _address(absolute)
    return origin + path if origin else ""


def _ip(value: object) -> str:
    try:
        return str(ip_address(str(value or "")))
    except ValueError:
        return ""


def _origin_kind(origin: str, host: str = "") -> str:
    scheme = origin.partition(":")[0]
    if scheme in EXTENSION_SCHEMES:
        return "extension"
    if scheme in NETWORK_SCHEMES:
        return "ip" if _ip(host) else "network"
    return "unknown"


def _service(host: str, path: str) -> dict | None:
    host = host.lower().rstrip(".")
    for item in SERVICE_CATALOG:
        domain = next((domain for domain in item["domains"] if host == domain or
                       (item.get("include_subdomains") and host.endswith("." + domain))), "")
        if not domain:
            continue
        observed = next((route["purpose"] for route in item["routes"] if path in route.get("paths", ()) or
                         (route.get("prefix") and path.startswith(route["prefix"]))), "")
        return {key: item[key] for key in ("name", "category", "icon", "purpose", "docs")} | {
            "matched_domain": domain,
            "route_purpose": observed,
        }
    return None


def _resource_kind(entry: dict, graphql: bool) -> str:
    mime = (entry["mime_type"] or entry["content_type"]).lower().split(";", 1)[0]
    kind = entry["resource_type"].lower()
    path = entry["path"].lower()
    if graphql:
        return "GraphQL"
    if kind == "document" or mime in {"text/html", "application/xhtml+xml"} and kind not in {"fetch", "xhr"}:
        return "Documents"
    if kind == "script" or "javascript" in mime or path.endswith((".js", ".mjs")):
        return "Scripts"
    if kind in {"fetch", "xhr", "websocket", "eventsource"} or "json" in mime or path.startswith(("/api/", "/api_", "/wp-json/")):
        return "API & data"
    if kind in {"font", "image", "stylesheet", "media"} or mime.startswith(("image/", "font/", "audio/", "video/")) or mime == "text/css":
        return "Assets"
    return "Other traffic"


def _page_sources(document: dict) -> dict[str, str]:
    pages = document["log"].get("pages")
    if not isinstance(pages, list):
        return {}
    return {
        item["id"]: f"Page {index}"
        for index, item in enumerate(pages, 1)
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }


def _request_model(entries: list[dict], context: dict, security: dict, pages: dict) -> list[dict]:
    roles = {item["host"]: item["role"] for item in context["host_roles"]}
    audit_entries = {item["entry_index"] for item in security["findings"]}
    major_entries = {item["entry_index"] for item in security["findings"] if item["priority"] == "major"}
    requests = []
    for entry in entries:
        index = entry["entry_index"]
        origin, path = _address(entry["url"])
        origin_kind = _origin_kind(origin, entry["host"])
        role = roles.get(entry["host"], "")
        party = "first" if role.startswith("first_party") else "third" if role.startswith("third_party") else "other"
        service = _service(entry["host"], path) if origin_kind == "network" else None
        if service:
            party = "third"
        role_name = ROLE_NAMES.get(role, role.replace("_", " ").capitalize()) or "Unclassified host"
        if origin_kind == "extension":
            role_name, party = "Browser extension", "other"
        elif service:
            role_name = service["category"]
        source_origin, source_path = _address(entry["initiator_url"])
        page = pages.get(entry["page_ref"], "")
        if source_origin:
            source = {
                "id": source_origin + source_path,
                "label": source_path,
                "detail": source_origin,
                "kind": "Initiator" if entry["initiator_source"] == "initiator" else "Referrer",
                "origin_kind": _origin_kind(source_origin),
            }
        elif page:
            source = {"id": page, "label": page, "detail": "HAR page reference", "kind": "HAR page"}
        else:
            source = {"id": "unattributed", "label": "No initiator recorded", "detail": "Request observed", "kind": "Unattributed"}
        status = _text(entry["status"], 3)
        flow = flow_metadata(entry)
        requests.append({
            "index": index,
            "method": _text(entry["method"], 16).upper() or "—",
            "origin": origin or "Unknown origin",
            "path": path or _path(entry["path"]),
            "host": _text(entry["host"], 255),
            "role": role_name,
            "party": party,
            "origin_kind": origin_kind,
            "scheme": entry["scheme"],
            "server_ip": _ip(entry["server_ip"]) if origin_kind in ("network", "ip") else "",
            "resource_type": _text(entry["resource_type"], 50),
            "service": service,
            "kind": _resource_kind(entry, bool(flow["operations"])),
            "flow": flow,
            "status": status,
            "source": source,
            "mime": _text(entry["mime_type"] or entry["content_type"]).split(";", 1)[0],
            "request_headers": [_text(name) for name in entry["request_headers"]],
            "response_headers": [_text(name) for name in entry["response_headers"]],
            "query_names": [_text(name) for name in entry["query_params"]],
            "request_fields": [_text(name) for name in entry["request_body_keys"]],
            "response_fields": [_text(name) for name in entry["response_body_keys"]],
            "cookie_names": sorted({_text(name) for name in entry["request_cookie_names"] + entry["response_set_cookie_names"]}),
            "redirect": _reference(entry["redirect_target"], entry["url"]),
            "started_at": _text(entry["started_at"], 50),
            "audit": index in audit_entries,
            "major": index in major_entries,
        })
    return requests


def _reports(scored: dict, requests: list[dict], entries: list[dict], security: dict) -> list[dict]:
    context = scored["context_signals"]
    auth = scored["auth_artifacts"]
    by_url = defaultdict(list)
    by_host = defaultdict(list)
    by_route = defaultdict(list)
    by_cookie = defaultdict(list)
    for request, entry in zip(requests, entries):
        index = request["index"]
        by_url[entry["url"]].append(index)
        by_host[entry["host"]].append(index)
        by_route[entry["host"], entry["path"], request["method"]].append(index)
        for name in request["cookie_names"]:
            by_cookie[name].append(index)

    def refs(item: dict) -> list[int]:
        index = item.get("entry_index")
        if isinstance(index, int):
            return [index]
        return (
            item.get("entry_indexes")
            or by_route.get((item.get("host"), item.get("path"), item.get("method")), [])
            or by_url.get(item.get("sample_url") or item.get("url"), [])
        )

    def row(title: object, summary: object = "", indexes: list[int] | tuple = (), *,
            code: str = "", **details: object) -> dict:
        return {
            "title": _text(title, 390),
            "summary": _text(summary),
            "refs": list(indexes),
            "code": code,
            "details": [[key.replace("_", " ").capitalize(), _text(value, 450)] for key, value in details.items() if value != ""],
        }

    def request_label(item: dict) -> str:
        return f"{item.get('method', '')} {_path(item.get('path'))}".strip()

    def names(values: list[str]) -> str:
        return ", ".join(_text(value) for value in values)

    finding_groups = defaultdict(list)
    for group in security["groups"]:
        metadata = {key: group[key] for key in ("key", "rule_id", "priority", "origin", "method", "path", "same_site")}
        for index in group["occurrence_indexes"]:
            item = security["findings"][index]
            report = row(item["title"], item["subject"], [item["entry_index"]],
                         code=item["rule_id"], priority=item["priority"].capitalize(),
                         confidence=item["confidence"].capitalize(), origin=item["origin"],
                         same_site=item["same_site"], evidence=item["observation"], fix=item["remediation"])
            report["finding_group"] = metadata
            report["evidence_ref"] = {key: item[key] for key in ("entry_index", "status", "confidence")}
            finding_groups[item["priority"]].append(report)
    endpoints, data = [], []
    for priority in range(1, 4):
        for item in scored[f"tier{priority}"]:
            endpoints.append(row(request_label(item), item["host"], refs(item),
                review_priority=f"Tier {priority}", status=names(item["statuses_seen"]),
                observations=names(item["flags"]), query_names=names(item["query_params"])))
            indicators = item["response_indicators"]
            hints = {key: names(value) for key, value in indicators.items()
                     if key.endswith("_hints") and key != "object_id_hints" and value}
            if hints:
                data.append(row(request_label(item), "Response field observations", refs(item), **hints))

    access = [row(item["artifact_label"], item["source_name"] or item["found_in"], refs(item),
                  source=item["found_in"]) for item in auth["token_findings"]]
    access.extend(row(item["name"], "Cookie", refs(item) or by_cookie[item["name"]], domain=item["domain"],
                      secure="Yes" if item["secure"] else "No / unavailable",
                      http_only="Yes" if item["httponly"] else "No / unavailable",
                      same_site=item["samesite"], source=item["source"]) for item in auth["cookie_findings"])
    access.extend(row(item["name"], item["label"], refs(item), source=item["source"])
                  for item in auth["parameter_findings"])
    cookie_names = {item["name"] for item in auth["cookie_findings"]}
    access.extend(row(name, "Cookie name", by_cookie[name]) for name in auth["cookie_inventory"] if name not in cookie_names)
    for key, label in (
        ("auth_headers", "Authorization headers"), ("bearer_tokens", "Bearer tokens"), ("jwts", "JWTs"),
        ("csrf_tokens", "CSRF names"), ("csrf_like_values", "CSRF-like values"),
        ("api_key_like_values", "API key-like values"), ("session_identifiers", "Session identifiers"),
        ("session_token_like_values", "Session token-like values"), ("generic_secret_like_values", "Secret-like values"),
    ):
        if auth[key]:
            access.append(row(label, f"{len(auth[key])} distinct values"))

    cors = [row(request_label(item), item["host"], refs(item),
                profile=item["cors_profile"].replace("_", " "),
                allow_origin=item["allow_origin"] if item["allow_origin"] in ("*", "null") else _address(item["allow_origin"])[0],
                credentials=item["allow_credentials"] if item["allow_credentials"] in ("true", "false") else "")
            for item in context["cors"]]
    graphql_operations = {}
    for request in requests:
        for operation in request["flow"]["operations"]:
            key = (request["origin"], request["method"], request["path"], operation["key"])
            group = graphql_operations.setdefault(key, {"operation": operation, "indexes": set(), "fields": set(), "introspection": False})
            group["indexes"].add(request["index"])
            group["fields"].update(operation["response_fields"] or ())
            group["introspection"] |= operation["introspection"]
    graphql = [row(group["operation"]["label"], f"{method} {path}", sorted(group["indexes"]), origin=origin,
                   operation_type=group["operation"]["operation_type"], response_fields=names(sorted(group["fields"])),
                   introspection="Observed" if group["introspection"] else "")
               for (origin, method, path, _), group in graphql_operations.items()]
    responses = [row(request_label(item), f"HTTP {item['status']}", refs(item),
                     host=item["host"], response_fields=names(item["response_body_keys"]),
                     stack_trace_hint="Observed" if item["stack_trace_hint"] else "") for item in context["errors"]]
    responses.extend(row(request_label(item), f"Redirect · HTTP {item['status']}", refs(item),
                         destination=_reference(item["redirect_target"], item["sample_url"])) for item in context["redirects"])
    responses.extend(row(request_label(item), "Startup/session response", refs(item), note=item["note"])
                     for item in context["auth_bootstrap_probes"])

    hosts = [row(item["host"], ROLE_NAMES.get(item["role"], item["role"].replace("_", " ").capitalize()),
                 by_host[item["host"]]) for item in context["host_roles"]]
    for key, label in (("third_party_hosts", "External host"), ("reference_hosts", "Reference host"),
                       ("discovered_subdomains", "Subdomain reference")):
        hosts.extend(row(host, label, by_host[host]) for host in context[key])
    hosts.extend(row(request_label(item), "Telemetry traffic", refs(item), host=item["host"])
                 for item in context["telemetry_endpoints"])

    discovery = []
    for key, label in (("frontend_routes", "Frontend route"), ("hash_route_hints", "Hash route reference"),
                       ("discovered_api_like_paths", "API path reference"), ("route_reference_hints", "Route reference")):
        discovery.extend(row(("#" if path.startswith("#") else "") + _path(path.lstrip("#")), label)
                         for path in context[key])
    for key, label in (("interesting_urls", "URL reference"), ("storage_links", "Storage link")):
        discovery.extend(row(_reference(url), label, by_url.get(url, [])) for url in context[key] if _reference(url))
    discovery.extend(row(_reference(item["sample_url"]), "Script references", refs(item),
                         routes=names([_path(path) for path in item["discovered_paths"]]),
                         api_paths=names([_path(path) for path in item["discovered_api_paths"]]),
                         hosts=names(item["discovered_hosts"])) for item in context["script_reference_hints"])
    discovery.extend(row(request_label(item), "Initiator reference", refs(item),
                         source=_reference(item["initiated_by_script"]),
                         route_hint=_path(item["lazy_route_hint"]) if item["lazy_route_hint"] else "")
                     for item in context["script_provenance_hints"])
    data.extend(row(request_label(item), "Config / bootstrap response", refs(item),
                    fields=names(item["response_body_keys"])) for item in context["config_like"])

    sections = [
        ("major", "Major findings", finding_groups["major"]), ("audit", "Review findings", finding_groups["review"]),
        ("endpoints", "Endpoints", endpoints),
        ("access", "Auth & cookies", access), ("cors", "CORS", cors),
        ("graphql", "GraphQL", graphql), ("responses", "Errors & redirects", responses),
        ("hosts", "Hosts & services", hosts), ("discovery", "Routes & scripts", discovery),
        ("data", "Response data", data),
    ]
    return [{"id": key, "label": label, "items": items} for key, label, items in sections]


def build_capture_view(document: object, session_names: list[str]) -> dict:
    if not isinstance(document, dict) or not isinstance(document.get("log"), dict):
        raise ValueError("Expected a HAR file with a log object.")
    if not isinstance(document["log"].get("entries"), list):
        raise ValueError("Expected a HAR file with a log.entries array.")
    entries = parse_har_document(document)
    scored = analyze_entries(entries)
    audit = audit_session_cookies(entries, session_names)
    security = build_security_review(entries, audit, session_names)
    requests = _request_model(entries, scored["context_signals"], security, _page_sources(document))
    return {
        "requests": requests,
        "reports": _reports(scored, requests, entries, security),
        "coverage": {
            "cookie_status": audit["status"],
            "session_cookies_checked": audit["session_cookies_checked"],
            "set_cookie_records": audit["set_cookie_headers_inspected"],
            "entries_checked": security["entries_checked"],
            "entry_index_limit": security["entry_index_limit"],
        },
    }
