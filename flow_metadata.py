"""Extract comparable request facts without sending request bodies to the GUI."""

from __future__ import annotations

import hashlib
import json
import re

from evidence import CONTROL, display_path
from parser import _extract_json_key_paths


NAME = re.compile(r"[_A-Za-z][_0-9A-Za-z]*\Z")
GRAPHQL_PATH = re.compile(r"/(?:graphql|gql)(?:[/.]|$)", re.IGNORECASE)
OPERATION_TYPES = {"query", "mutation", "subscription"}
TOKEN = re.compile(
    r'(?P<ignore>[\s,\ufeff]+|\#[^\r\n]*)|'
    r'(?P<literal>"""(?:\\"""|[\s\S])*?"""|"(?:\\.|[^"\\\r\n])*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|'
    r'(?P<token>[_A-Za-z][_0-9A-Za-z]*|\.\.\.|[!$&():=@\[\]{|}])|(?P<invalid>.)'
)
DELIMITERS = {"(": ")", "[": "]", "{": "}"}
MAX_DOCUMENT_LENGTH = 256 * 1024
MAX_SHAPE_FIELDS = 512


def _json(text: object) -> object:
    if not isinstance(text, str) or not text.strip():
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _tokens(document: object) -> list[str]:
    if not isinstance(document, str) or len(document) > MAX_DOCUMENT_LENGTH:
        return []
    tokens = []
    for match in TOKEN.finditer(document):
        if match.lastgroup == "invalid":
            return []
        if match.lastgroup == "literal":
            tokens.append("#string" if match[0].startswith('"') else "#number")
        elif match.lastgroup == "token":
            tokens.append(match[0])
    return tokens


def _selection_end(tokens: list[str], start: int) -> int | None:
    stack = []
    for index in range(start, len(tokens)):
        token = tokens[index]
        if token in DELIMITERS:
            stack.append(DELIMITERS[token])
        elif token in DELIMITERS.values():
            if not stack or stack.pop() != token:
                return None
            if token == "}" and not stack:
                # Variable defaults can contain objects. Only a top-level selection ends a definition.
                return index + 1
    return None


def _definitions(document: object) -> list[tuple[str, str, list[str]]]:
    tokens = _tokens(document)
    definitions = []
    start = 0
    while start < len(tokens):
        token = tokens[start]
        if token not in OPERATION_TYPES | {"fragment", "{"}:
            return []
        name = tokens[start + 1] if token != "{" and start + 1 < len(tokens) else ""
        name = name if NAME.fullmatch(name) else ""
        end = _selection_end(tokens, start)
        if not end:
            return []
        definitions.append(("query" if token == "{" else token, name, tokens[start:end]))
        start = end
    return definitions


def _digest(tokens: list[str]) -> str:
    return hashlib.sha256(" ".join(tokens).encode("utf-8")).hexdigest()


def _selection_tokens(selected: list[str], fragments: dict[str, list[str]]) -> list[str]:
    used = set()
    pending = [selected]
    while pending:
        tokens = pending.pop()
        for first, name in zip(tokens, tokens[1:]):
            if first == "..." and name in fragments and name not in used:
                used.add(name)
                pending.append(fragments[name])
    return selected + [part for name in sorted(used) for part in fragments[name]]


def _describe(payload: dict, position: int) -> dict:
    definitions = _definitions(payload.get("query"))
    operations = [(kind, name, tokens) for kind, name, tokens in definitions if kind != "fragment"]
    declared = payload.get("operationName")
    declared = declared if isinstance(declared, str) and NAME.fullmatch(declared) and len(declared) <= 150 else ""
    matches = [item for item in operations if item[1] == declared] if declared else operations
    kind, name, selected = matches[0] if len(matches) == 1 else ("", "", [])
    fragments = {name: tokens for kind, name, tokens in definitions if kind == "fragment"}
    selection = _selection_tokens(selected, fragments)
    digest = _digest(selection) if selection else None
    introspection = any(token in ("__schema", "__type") for token in selection)
    details = {"operation_type": kind, "shape": digest, "position": position, "introspection": introspection}
    name = declared or name
    if name and len(name) <= 150:
        return {"key": "name:" + name, "label": name, **details}
    if digest:
        return {"key": "anonymous:" + digest, "label": f"Anonymous {kind} {digest[:8]}", **details}
    extensions = payload.get("extensions")
    persisted = extensions.get("persistedQuery") if isinstance(extensions, dict) else None
    hash_value = persisted.get("sha256Hash") if isinstance(persisted, dict) else None
    if isinstance(hash_value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", hash_value):
        digest = _digest([hash_value.lower()])
        return {"key": "persisted:" + digest, "label": f"Persisted operation {digest[:8]}", **details}
    return {"key": None, "label": "Operation unavailable", **details}


def _is_graphql_payload(payload: object) -> bool:
    if not isinstance(payload, dict):
        return False
    extensions = payload.get("extensions")
    if isinstance(extensions, dict) and isinstance(extensions.get("persistedQuery"), dict):
        return True
    query = payload.get("query")
    return isinstance(query, str) and (query.lstrip().startswith("{") or bool(_definitions(query)))


def _graphql_payloads(entry: dict) -> tuple[list, bool]:
    method = entry["method"].upper()
    if method not in ("GET", "POST"):
        return [], False
    hinted = bool(GRAPHQL_PATH.search(entry["path"]))
    if method == "GET":
        params = entry["query_param_samples"]
        payload = {key: params[key][0] for key in ("query", "operationName", "extensions") if params.get(key)}
        if "extensions" in payload:
            payload["extensions"] = _json(payload["extensions"])
        return ([payload], False) if hinted or _is_graphql_payload(payload) else ([], False)

    body = entry["request_body_text"]
    content_type = next((value.split(";", 1)[0].lower() for name, value in entry["request_headers"].items()
                         if name.lower() == "content-type"), "")
    if content_type == "application/graphql":
        return [{"query": body}], False
    parsed = _json(body) if body.lstrip().startswith(("{", "[")) else None
    if isinstance(parsed, list) and parsed and (hinted or any(map(_is_graphql_payload, parsed))):
        return parsed, True
    if isinstance(parsed, dict) and (hinted or _is_graphql_payload(parsed)):
        return [parsed], False
    if hinted:
        return [{"query": body}] if not isinstance(parsed, dict) else [parsed], False
    return [], False


def _field_names(fields: list[str]) -> list[str]:
    return sorted({CONTROL.sub("", name)[:180] for name in fields if name})[:MAX_SHAPE_FIELDS]


def _response_shape(entry: dict) -> list[str] | None:
    fields = entry["response_body_keys"]
    if fields:
        return _field_names(fields)
    text = entry["response_body_text"]
    if not text.strip():
        return None
    parsed = _json(text)
    return [] if parsed is not None or text.strip() == "null" else None


def _cookies(entry: dict) -> list[dict] | None:
    cookies = []
    for item in entry["response_set_cookie_details"]:
        if item.get("folded") or not item.get("name"):
            continue
        domain = CONTROL.sub("", str(item.get("domain", "")))[:255].lower().lstrip(".")
        same_site = str(item.get("samesite", "")).lower()
        cookies.append({
            "name": CONTROL.sub("", item["name"])[:150], "domain": domain,
            "path": display_path(item["path"]) if item.get("path") else "",
            "secure": bool(item.get("secure")), "http_only": bool(item.get("httponly")),
            "same_site": same_site if same_site in ("strict", "lax", "none") else "",
        })
    return cookies or None


def flow_metadata(entry: dict) -> dict:
    payloads, batch = _graphql_payloads(entry)
    response_shape = _response_shape(entry)
    operations = []
    if payloads:
        responses = _json(entry["response_body_text"]) if batch else None
        aligned = isinstance(responses, list) and len(responses) == len(payloads)
        for position, payload in enumerate(payloads):
            operation = _describe(payload if isinstance(payload, dict) else {}, position)
            if batch:
                operation["response_fields"] = (
                    _field_names(_extract_json_key_paths(json.dumps(responses[position])))
                    if aligned else None
                )
            else:
                operation["response_fields"] = response_shape
            operations.append(operation)
    return {"operations": operations, "response_fields": response_shape, "cookies": _cookies(entry)}
