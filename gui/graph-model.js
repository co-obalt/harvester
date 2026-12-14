import {FLOW_STATES, flowKey} from "./flow-diff.js";

const RESOURCE = {
  "Documents": ["page", "▤", "page"], "Scripts": ["script", "{ }", "script"], "API & data": ["api", "↔", "api"],
  "GraphQL": ["api", "◇", "graphql"], "Assets": ["asset", "▧", "asset"], "Other traffic": ["asset", "·", "unknown"],
};
const RELATIONS = {
  Host: ["Host serves resource", "host"], Initiator: ["Recorded initiator", "api"],
  Referrer: ["Referrer", "page", true], "HAR page": ["HAR page reference", "page", true],
  Unattributed: ["No initiator recorded", "asset", true], Redirect: ["Recorded redirect", "external"],
  Finding: ["Finding evidence", "audit"], Report: ["Related report", "report", true],
  "Server IP": ["Recorded server IP", "ip"],
};
const ORIGIN_SPOTS = [
  [1, -.25], [-1, -.26], [.77, .83], [-.79, .82], [.64, -.94], [-.6, -.94],
  [1.34, .62], [-1.35, .62], [.02, 1.21], [0, -1.2],
];

function shortPath(path) {
  if (path.length < 29) return path;
  const last = path.split("/").filter(Boolean).at(-1) || path;
  return last.length < 26 ? "…/" + last : last.slice(0, 23) + "…";
}

export function makeGraph(requests, linkedReports, {overview, multipleCaptures, reportLinks, flowDiff}) {
  const nodes = new Map();
  const links = new Map();
  const resources = new Map();
  const routes = new Map();
  const hosts = new Map();

  function add(id, spec, request, item) {
    if (!nodes.has(id)) nodes.set(id, {id, ...spec, requests: new Map(), items: new Set()});
    const node = nodes.get(id);
    node.requests.set(request.id, request);
    if (item) node.items.add(item);
    return node;
  }

  function join(from, to, type, request) {
    if (from === to) return;
    const id = JSON.stringify([from, to, type]);
    if (!links.has(id)) links.set(id, {id, from, to, type, refs: new Map()});
    links.get(id).refs.set(request.id, request);
  }

  for (const request of requests) {
    const {origin, path, method, kind, role, party, service, origin_kind: originKind} = request;
    const hostKey = "host:" + origin;
    const route = JSON.stringify([request.captureId, origin + path]);
    const [tone, mark, icon] = RESOURCE[kind] || RESOURCE["Other traffic"];
    const key = flowKey(request);
    const diff = flowDiff?.get(key);
    const operation = request.flowOperation?.label;
    const resourceKey = overview ? JSON.stringify([origin, kind]) : diff ? key : JSON.stringify([key, kind]);
    const hostLabel = origin.replace(/^\w+(?:-\w+)*:\/\//, "");
    const hostTone = originKind === "extension" ? "extension" : originKind === "ip" ? "ip" : party === "third" ? "external" : "host";
    const hostIcon = originKind === "extension" || originKind === "ip" ? originKind : service?.icon || "server";
    const host = add(hostKey, {
      cluster: origin, label: hostLabel, short: hostLabel.replace(/^www\./, ""), detail: service?.name || role,
      tone: hostTone, mark: hostIcon === "ip" ? "IP" : "", icon: hostIcon, type: "host",
    }, request);
    hosts.set(origin, host);
    add(resourceKey, {
      cluster: origin, label: overview ? kind : operation ? `${operation} · ${method} ${path}` : `${method} ${path}`,
      short: overview ? kind : operation || shortPath(path),
      detail: diff ? FLOW_STATES[diff.status] : overview ? origin : kind,
      tone: originKind === "extension" ? "extension" : tone, mark, icon, type: "resource",
      diffKey: diff?.key, diffState: diff?.status,
    }, request);
    resources.set(request.visualId || request.id, resourceKey);
    const existing = routes.get(route);
    if (!existing || kind === "Documents" || (kind === "Scripts" && nodes.get(existing).tone !== "page")) {
      routes.set(route, resourceKey);
    }
    join(hostKey, resourceKey, "Host", request);
    if (request.server_ip && request.host !== request.server_ip) {
      const ipKey = "ip:" + JSON.stringify([origin, request.server_ip]);
      add(ipKey, {
        cluster: origin, label: request.server_ip, detail: "Recorded server IP",
        tone: "ip", mark: "IP", icon: "ip", type: "ip",
      }, request);
      join(hostKey, ipKey, "Server IP", request);
    }
  }

  for (const request of requests) {
    const {source, origin} = request;
    const resource = resources.get(request.visualId || request.id);
    const capturedSource = source.id.includes("{id}") ? null : routes.get(JSON.stringify([request.captureId, source.id]));
    const sourceOrigin = source.kind === "Initiator" || source.kind === "Referrer" ? source.detail : origin;
    const cluster = hosts.has(sourceOrigin) ? sourceOrigin : origin;
    const sourceId = capturedSource || "source:" + JSON.stringify([
      cluster, source.kind === "HAR page" ? request.captureId : "",
      overview && source.kind !== "HAR page" && source.kind !== "Unattributed" ? sourceOrigin : source.id,
    ]);
    if (!capturedSource) {
      const label = multipleCaptures && source.kind === "HAR page" ?
        source.label + " · " + request.captureLabel : source.label;
      add(sourceId, {
        cluster, label, short: shortPath(label), detail: source.kind + " · " + source.detail,
        tone: source.origin_kind === "extension" ? "extension" : source.kind === "Unattributed" ? "asset" : "page",
        mark: source.origin_kind === "extension" ? "" : source.kind === "Unattributed" ? "?" : "▤",
        icon: source.origin_kind === "extension" ? "extension" : source.kind === "Unattributed" ? "unknown" : "page",
        type: "source", sourceKind: source.kind,
      }, request);
    }
    join(sourceId, resource, source.kind, request);

    if (request.redirect) {
      const observed = !request.redirect.includes("{id}") && routes.get(JSON.stringify([request.captureId, request.redirect]));
      const redirect = observed || "redirect:" + request.redirect;
      if (!nodes.has(redirect) || nodes.get(redirect).type === "source") {
        add(redirect, {
          cluster: origin, label: request.redirect, short: shortPath(request.redirect),
          detail: "Redirect destination", tone: "external", mark: "↪", icon: "redirect", type: "source", sourceKind: "Redirect",
        }, request);
      }
      join(resource, redirect, "Redirect", request);
    }

    for (const {section, item, id} of linkedReports.get(request.id) || []) {
      const finding = section.id === "major" || section.id === "audit";
      if (!finding && !reportLinks) continue;
      const itemKey = finding ? "finding:" + (item.finding_group?.key || id) : "report:" + JSON.stringify([origin, section.id]);
      add(itemKey, {
        cluster: origin, label: finding ? item.title : section.label,
        short: finding ? (item.title.includes("SameSite=None") ? "SameSite=None" : item.title.replace(/^Session cookie /, "")) : section.label,
        detail: finding ? item.summary : "Related analysis",
        tone: finding ? "audit" : "report", mark: finding ? "!" : "≡", icon: finding ? "finding" : "report",
        type: finding ? "finding" : "report",
        findingKey: item.finding_group?.key,
      }, request, item);
      join(resource, itemKey, finding ? "Finding" : "Report", request);
    }
  }

  for (const node of nodes.values()) {
    node.requests = [...node.requests.values()];
    node.items = node.items.size ? [...node.items] : null;
    if (node.type === "finding" && node.items.length > 1) node.short += " ×" + node.items.length;
  }
  return {nodes, links, hosts};
}

export function positionGraph({nodes, hosts}) {
  const clusters = new Map([...hosts].map(([origin, host]) => [origin, {host, members: []}]));
  for (const node of nodes.values()) {
    const cluster = clusters.get(node.cluster);
    if (node.type !== "host") cluster.members.push(node);
  }
  const ordered = [...clusters.values()].sort((a, b) => {
    const score = cluster => (cluster.host.tone === "external" ? -10000 : 0) +
      cluster.host.requests.filter(request => request.kind === "Documents").length * 100 +
      cluster.host.requests.length;
    const difference = score(b) - score(a);
    return difference || a.host.label.localeCompare(b.host.label);
  });
  const placed = [];
  const typeOrder = {source: 0, resource: 1, ip: 2, finding: 3, report: 4};
  for (const [index, cluster] of ordered.entries()) {
    const members = cluster.members.sort((a, b) =>
      typeOrder[a.type] - typeOrder[b.type] || a.tone.localeCompare(b.tone) || a.label.localeCompare(b.label));
    const rings = [];
    let remaining = members.length;
    let memberRadius = Math.min(465, 72 + Math.sqrt(members.length) * 37);
    while (remaining > 0) {
      const capacity = Math.max(3, Math.floor(2 * Math.PI * memberRadius / 127));
      const count = Math.min(remaining, capacity);
      rings.push({distance: memberRadius, count});
      remaining -= count;
      memberRadius += 114;
    }
    const space = (rings.at(-1)?.distance ?? 54) + 56;
    const [factorX, factorY] = ORIGIN_SPOTS[(index - 1) % ORIGIN_SPOTS.length] || [0, 0];
    const spread = index ? Math.floor((index - 1) / ORIGIN_SPOTS.length) + 1 : 0;
    const central = placed[0]?.space || space;
    let x = index ? factorX * (central + space + 37) * spread : 0;
    let y = index ? factorY * (central + space + 18) * spread : 0;
    for (;;) {
      const overlap = placed.some(position => Math.hypot(x - position.x, (y - position.y) * 1.28) < position.space + space);
      if (!overlap) break;
      x *= 1.12;
      y *= 1.12;
    }
    Object.assign(cluster.host, {x, y});
    placed.push({x, y, space});

    const toward = index ? Math.atan2(-y, -x) : -Math.PI * .7;
    let member = 0;
    for (const [ring, {distance, count}] of rings.entries()) {
      for (let spot = 0; spot < count; spot++) {
        const angle = count === 1 ? toward + (index ? Math.PI * .32 : 0) :
          toward + 2 * Math.PI * ((spot + (ring % 2) / 2) / count);
        const node = members[member++];
        node.x = x + Math.cos(angle) * distance;
        node.y = y + Math.sin(angle) * distance * (rings.length > 1 ? .9 : .83);
      }
    }
  }
}

export function relation(type) {
  return RELATIONS[type] || RELATIONS.Unattributed;
}
