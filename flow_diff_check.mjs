import assert from "node:assert/strict";
import {buildFlowDiff, expandFlowRequests} from "./gui/flow-diff.js";
import {makeGraph} from "./gui/graph-model.js";

const cookie = (secure, name = "session") => ({name, domain: "", path: "/", secure, http_only: true, same_site: "lax"});
const operation = (name, position = 0, fields = ["data"], shape = "selection") => ({
  key: name ? "name:" + name : null, label: name || "Operation unavailable", position,
  operation_type: name ? "query" : "", response_fields: fields, shape: name ? shape : null,
});
const request = (captureId, index, operations, options = {}) => ({
  captureId, index, id: `${captureId}:${index}`, captureLabel: captureId,
  method: "POST", kind: operations.length ? "GraphQL" : "API & data", origin: "https://fixture.example", path: "/graphql",
  status: "200", source: {id: "unattributed", kind: "Unattributed", label: "Unknown", detail: ""},
  flow: {operations, response_fields: options.fields ?? null, cookies: options.cookies ?? null},
  ...options.request,
});

const before = [request("before", 4, [operation("Profile"), operation("Announcements", 1)], {cookies: [cookie(false)]})];
const after = [request("after", 8, [operation("Profile", 0, ["data", "data.email"], "new-selection"), operation("Invoices", 1)],
  {cookies: [cookie(true)]})];
const byLabel = rows => new Map([...rows.values()].map(row => [row.operation?.label || row.request.path, row]));
const diff = buildFlowDiff(before, after);
const named = byLabel(diff);
assert.equal(named.get("Invoices").status, "added");
assert.equal(named.get("Announcements").status, "before-only");
assert.equal(named.get("Profile").status, "changed");
assert.deepEqual(named.get("Profile").changes.map(change => change.label),
  ["JSON response fields", "GraphQL document shape", "session cookie flags (host-only, /)"]);
assert.equal(named.get("Profile").before[0].id, "before:4");
assert.equal(named.get("Profile").after[0].id, "after:8");
assert.equal(named.get("Invoices").after[0].id, "after:8");

const graph = makeGraph(expandFlowRequests([...before, ...after]), new Map(), {flowDiff: diff});
const resources = [...graph.nodes.values()].filter(node => node.type === "resource");
assert.equal(resources.length, 3);
assert.deepEqual(resources.find(node => node.short === "Profile").requests.map(item => item.id), ["before:4", "after:8"]);
assert.equal(new Set(resources.flatMap(node => node.requests.map(item => item.id))).size, 2);

const partial = byLabel(buildFlowDiff(before, [request("after", 9, [operation(null)])]));
assert.equal(partial.get("Profile").status, "unavailable");
assert.equal(partial.get("Profile").possibleAfter[0].id, "after:9");

const missing = byLabel(buildFlowDiff(before, [request("after", 9, [operation("Profile", 0, null)])]));
assert.equal(missing.get("Profile").status, "unchanged");
assert.ok(missing.get("Profile").gaps.some(gap => gap.startsWith("JSON response fields")));
assert.ok(missing.get("Profile").gaps.some(gap => gap.startsWith("session cookie flags")));

const api = path => ({request: {path}});
const unknown = {...api("/unknown"), request: {path: "/unknown", status: "0"}};
const http = byLabel(buildFlowDiff([request("before", 0, [], {...api("/api"), fields: []}), request("before", 1, [], unknown)],
  [request("after", 0, [], {...api("/api"), fields: ["result"]}), request("after", 1, [], unknown)]));
assert.deepEqual(http.get("/api").changes[0].before, ["No JSON field names"]);
assert.equal(http.get("/unknown").status, "unavailable");
console.log("HARVESTR Flow Diff checks passed.");
