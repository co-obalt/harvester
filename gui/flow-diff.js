import {routeKey} from "./workspace-model.js";

export const FLOW_STATES = {
  added: "Added", changed: "Changed", "before-only": "Only before",
  unavailable: "Evidence unavailable", unchanged: "Unchanged",
};

export function expandFlowRequests(requests) {
  return requests.flatMap(request => request.flow?.operations.length ?
    request.flow.operations.map(operation => ({
      ...request, flowOperation: operation, visualId: `${request.id}:operation:${operation.position}`,
    })) : [request]);
}

export function flowKey(request) {
  return JSON.stringify([routeKey(request), request.flowOperation ? "graphql" : "http", request.flowOperation?.key]);
}

function distinct(values) {
  return [...new Set(values)].sort();
}

function cookieKey(cookie) {
  return JSON.stringify([cookie.name, cookie.domain, cookie.path]);
}

function cookieFlags(cookie) {
  return `Secure ${cookie.secure ? "on" : "off"} · HttpOnly ${cookie.http_only ? "on" : "off"} · SameSite ${cookie.same_site || "unspecified"}`;
}

function cookiesByScope(requests) {
  const scoped = new Map();
  for (const request of requests) {
    for (const cookie of request.flow?.cookies || []) {
      const key = cookieKey(cookie);
      if (!scoped.has(key)) scoped.set(key, []);
      scoped.get(key).push(cookieFlags(cookie));
    }
  }
  return scoped;
}

function compareObserved(row) {
  let comparable = 0;
  function compare(label, read, format = value => value) {
    const sides = [row.before, row.after].map(requests => requests.map(read));
    if (sides.some(side => side.includes(null))) {
      row.gaps.push(label + " needs evidence for every occurrence on both sides.");
      return;
    }
    comparable++;
    const [before, after] = sides.map(distinct);
    if (JSON.stringify(before) !== JSON.stringify(after)) {
      row.changes.push({label, before: before.map(format), after: after.map(format)});
    }
  }

  compare("HTTP status", request => /^[1-5]\d\d$/.test(request.status) ? request.status : null, value => "HTTP " + value);
  compare("JSON response fields", request => {
    const fields = request.flowOperation ? request.flowOperation.response_fields : request.flow?.response_fields;
    return Array.isArray(fields) ? JSON.stringify(fields) : null;
  }, value => JSON.parse(value).join(", ") || "No JSON field names");

  if (row.operation) {
    compare("GraphQL operation type", request => request.flowOperation.operation_type || null);
    compare("GraphQL document shape", request => request.flowOperation.shape || null, value => "Document fingerprint " + value.slice(0, 12));
  }

  const beforeCookies = cookiesByScope(row.before);
  const afterCookies = cookiesByScope(row.after);
  for (const key of new Set([...beforeCookies.keys(), ...afterCookies.keys()])) {
    const [name, domain, path] = JSON.parse(key);
    const scope = [domain || "host-only", path || "default path"].join(", ");
    const label = `${name} cookie flags (${scope})`;
    if (!beforeCookies.has(key) || !afterCookies.has(key)) {
      row.gaps.push(`${label} require an observed Set-Cookie record on both sides.`);
      continue;
    }
    const before = distinct(beforeCookies.get(key));
    const after = distinct(afterCookies.get(key));
    comparable++;
    if (JSON.stringify(before) !== JSON.stringify(after)) row.changes.push({label, before, after});
  }
  return comparable;
}

export function buildFlowDiff(beforeRequests, afterRequests) {
  const rows = new Map();
  const graphql = new Map();
  for (const [side, requests] of [["before", beforeRequests], ["after", afterRequests]]) {
    for (const request of expandFlowRequests(requests)) {
      const key = flowKey(request);
      if (!rows.has(key)) rows.set(key, {
        key, request, operation: request.flowOperation, before: [], after: [],
        possibleBefore: [], possibleAfter: [], changes: [], gaps: [], status: "unchanged",
      });
      rows.get(key)[side].push(request);
      if (!request.flowOperation) continue;
      const route = routeKey(request);
      if (!graphql.has(route)) graphql.set(route, {before: [], after: []});
      graphql.get(route)[side].push(request);
    }
  }

  for (const row of rows.values()) {
    const key = row.operation?.key;
    if (row.operation && !key) {
      row.status = "unavailable";
      row.gaps.push("The HAR does not identify the GraphQL operation. It may be one of the named operations recorded at this endpoint.");
    } else if (row.before.length && row.after.length) {
      const comparable = compareObserved(row);
      if (row.changes.length) row.status = "changed";
      else if (!comparable) row.status = "unavailable";
    } else {
      const side = row.before.length ? "after" : "before";
      const otherOperations = row.operation ? graphql.get(routeKey(row.request))[side] : [];
      const possible = otherOperations.filter(request => {
        const otherKey = request.flowOperation.key;
        if (!otherKey) return true;
        const identity = key.split(":")[0];
        return identity !== otherKey.split(":")[0] && (identity === "persisted" || otherKey.startsWith("persisted:"));
      });
      if (possible.length) {
        row.status = "unavailable";
        row[side === "before" ? "possibleBefore" : "possibleAfter"] = possible;
        row.gaps.push("The other capture has GraphQL traffic at this endpoint with a different or missing operation identifier.");
      } else {
        row.status = row.after.length ? "added" : "before-only";
      }
    }
  }
  return rows;
}
