import {element, renderGraph} from "./graph.js";
import {explainConnection, explainNode, explainReport, explainRequest} from "./explanations.js";
import {buildWorkspace, LENSES, matchesLens, routeKey} from "./workspace-model.js";

const ui = Object.fromEntries([...document.querySelectorAll("[id]")].map(node => [node.id, node]));
const number = new Intl.NumberFormat();
const overviewThreshold = 65;
const state = {captures: [], scope: "", lens: "all", query: "", kind: "", overview: false, pinned: false};
let graph = null;
let workspace = buildWorkspace([]);
let nextCapture = 0;
let inspectorTrigger = null;
let filterFrame = 0;

function button(label, handler, className = "button") {
  const node = element("button", className, label);
  node.type = "button";
  node.addEventListener("click", handler);
  return node;
}

function countLabel(count, noun) {
  return number.format(count) + " " + noun + (count === 1 ? "" : "s");
}

function notice(message = "", error = false) {
  ui.notice.hidden = !message;
  ui.notice.classList.toggle("error", error);
  ui.notice.textContent = message;
}

function copyButton(label, value) {
  const control = button("", async () => {
    let copied = false;
    try {
      await navigator.clipboard.writeText(value);
      copied = true;
    } catch {
      const field = element("textarea", "clipboard-buffer");
      field.value = value;
      ui.inspector.append(field);
      field.select();
      try {
        copied = document.execCommand("copy");
      } catch {
        copied = false;
      } finally {
        field.remove();
        control.focus({preventScroll: true});
      }
    }
    ui["copy-status"].textContent = copied ? label + " copied." : "Copy failed. You can select the displayed text.";
    control.title = copied ? "Copied" : "Copy unavailable";
    control.classList.toggle("copied", copied);
    setTimeout(() => {
      control.title = "Copy " + label;
      control.classList.remove("copied");
    }, 1300);
  }, "copy-button");
  control.title = "Copy " + label;
  control.setAttribute("aria-label", control.title);
  return control;
}

function explanation(paragraphs) {
  const section = element("section", "explanation");
  section.append(element("h4", "", "Explanation"), ...paragraphs.map(text => element("p", "", text)));
  return section;
}

function heading(title, paragraphs, values, visibleValues = values) {
  const line = element("div", "evidence-heading");
  const context = [title, "Explanation", ...paragraphs, "", ...values
    .filter(([, value]) => value !== "").map(([label, value]) => label + ": " + value)].join("\n");
  line.append(element("h3", "", title), copyButton("inspector context", context));
  return [line, explanation(paragraphs), facts(visibleValues)];
}

function facts(values) {
  const list = element("dl", "facts");
  for (const [label, value] of values) {
    if (!value) continue;
    const line = element("div");
    const definition = element("dd");
    definition.textContent = value;
    line.append(element("dt", "", label), definition);
    list.append(line);
  }
  return list;
}

function result(title, subtitle, handler) {
  const node = button("", handler, "result");
  node.append(element("strong", "", title));
  if (subtitle) node.append(element("small", "", subtitle));
  return node;
}

function requestRow(request, back = null) {
  return result(`${request.method} ${request.path}`, `${request.captureLabel} · #${request.index} · ${request.origin} · ${request.status || "Status unavailable"}`,
    () => showRequest(request, back));
}

function closeInspector(restoreFocus = true) {
  if (ui.inspector.hidden) return;
  ui.inspector.hidden = true;
  ui.reports.setAttribute("aria-expanded", "false");
  if (restoreFocus) (inspectorTrigger?.isConnected ? inspectorTrigger : ui.viewport).focus({preventScroll: true});
  inspectorTrigger = null;
}

function openInspector(title, section, focus = true) {
  ui.inspector.hidden = false;
  ui["inspector-title"].textContent = title;
  ui.evidence.replaceChildren(...section);
  ui.evidence.scrollTop = 0;
  if (focus) {
    const heading = ui["inspector-title"];
    heading.tabIndex = -1;
    heading.focus({preventScroll: true});
  }
}

function routeComparison(request) {
  if (state.captures.length < 2) return null;
  const coverage = workspace.routeCoverage.get(routeKey(request));
  const section = element("section", "inspector-section");
  section.append(element("h4", "", "Capture coverage"),
    element("p", "muted", "Matched by method, origin, and displayed path. This shows which recordings include the route."));
  const list = element("dl", "coverage-table");
  for (const capture of state.captures) {
    const observed = coverage.get(capture.id);
    const row = element("div");
    const text = observed ?
      `${observed.requests.length} observed · HTTP ${[...observed.statuses].join(", ")}` : "Not observed";
    row.append(element("dt", "", capture.label), element("dd", "", text));
    list.append(row);
  }
  section.append(list);
  const related = [...coverage.values()].flatMap(capture => capture.requests).filter(item => item.id !== request.id);
  if (related.length) {
    const details = element("details", "connection-list");
    const requests = element("div");
    function render(page = 0) {
      requests.replaceChildren(...inspectorRows(related, item => requestRow(item, () => showRequest(request)), page, render));
    }
    render();
    details.append(element("summary", "", "Other requests for this route"), requests);
    section.append(details);
  }
  return section;
}

function connectionList(connections, back) {
  if (!connections.length) return null;
  const details = element("details", "inspector-section connection-list");
  const list = element("div");
  function render(page = 0) {
    list.replaceChildren(...inspectorRows(connections, edge => result(edge.label, edge.detail, () => {
      graph?.focusEdge(edge.id);
      showEdge(edge, back);
    }), page, render));
  }
  details.append(element("summary", "", `Connections (${number.format(connections.length)})`), list);
  render();
  return details;
}

function showRequest(request, back, connections = []) {
  const evidence = [];
  if (back) evidence.push(button("← Back to selection", back, "button back"));
  const values = [
      ["Capture", request.captureLabel], ["HAR entry (zero-based)", String(request.index)],
      ["Method", request.method], ["Path", request.path], ["Origin", request.origin],
      ["HTTP status", request.status || "Unavailable"], ["Resource", request.kind],
      ["Started", request.started_at], ["Content type", request.mime],
      ["Browser resource type", request.resource_type], ["Server IP", request.server_ip],
      ["Service", request.service?.name || ""], ["Domain match", request.service?.matched_domain || ""],
      ["Service documentation", request.service?.docs || ""],
      [request.source.kind, `${request.source.label} · ${request.source.detail}`],
      ["Redirect destination", request.redirect], ["Request header names", request.request_headers.join(", ")],
      ["Response header names", request.response_headers.join(", ")],
      ["Query parameter names", request.query_names.join(", ")], ["Request fields", request.request_fields.join(", ")],
      ["Response fields", request.response_fields.join(", ")], ["Cookie names", request.cookie_names.join(", ")],
  ];
  const essentials = 6;
  evidence.push(...heading(`${request.method} ${request.path}`, explainRequest(request), values, values.slice(0, essentials)));
  const neighbors = connectionList(connections, () => showRequest(request, back, connections));
  const comparison = routeComparison(request);
  if (comparison) evidence.push(comparison);
  if (neighbors) evidence.push(neighbors);
  evidence.push(element("h4", "", "Request properties"), facts(values.slice(essentials)));
  const observations = workspace.linkedReports.get(request.id) || [];
  if (observations.length) {
    evidence.push(element("h4", "", "Linked analysis"));
    evidence.push(...observations.map(({section, item}) =>
      result(item.title, section.label, () => showReport(item, () => showRequest(request, back, connections)))));
  }
  openInspector("Request evidence", evidence);
}

function inspectorRows(items, render, page, goTo) {
  const size = 30;
  const first = page * size;
  const rows = items.slice(first, first + size).map(render);
  if (items.length > size) {
    const controls = element("div", "inspector-pages");
    const previous = button("Previous", () => goTo(page - 1));
    const next = button("Next", () => goTo(page + 1));
    previous.disabled = page === 0;
    next.disabled = first + size >= items.length;
    controls.append(previous, next);
    rows.push(element("p", "muted", `${first + 1}–${Math.min(first + size, items.length)} of ${number.format(items.length)}`), controls);
  }
  return rows;
}

function showGroup(group, connections = [], page = 0) {
  const back = () => showGroup(group, connections, page);
  const goTo = next => showGroup(group, connections, next);
  const rows = group.items ?
    inspectorRows(group.items, item => result(item.title, item.summary, () => showReport(item, back)), page, goTo) :
    inspectorRows(group.requests, request => requestRow(request, back), page, goTo);
  const first = group.requests[0];
  const service = group.type === "host" ? first?.service : null;
  const fields = [["Label", group.label], ["Origin", group.cluster], ["Type", service?.category || group.detail],
    ["Service", service?.name || ""], ["Domain match", service?.matched_domain || ""],
    ["Service documentation", service?.docs || ""], ["Server IP", group.type === "ip" ? group.label : first?.server_ip || ""],
    ["Observed in", [...new Set(group.requests.map(request => request.captureLabel))].join(", ")],
    ["Recorded requests", String(group.requests.length)]];
  const neighbors = connectionList(connections, back);
  openInspector("Node details", [...heading(group.label, explainNode(group, connections), fields),
    ...(neighbors ? [neighbors] : []), element("h4", "", group.items ? "Observations" : "Related HAR requests"), ...rows]);
}

function showEdge(edge, back = null, page = 0) {
  const fields = [["From", edge.from], ["To", edge.to], ["Connection type", edge.label],
    ["Observed in", [...new Set(edge.requests.map(request => request.captureLabel))].join(", ")]];
  const rows = inspectorRows(edge.requests, request => requestRow(request, () => showEdge(edge, back, page)),
    page, next => showEdge(edge, back, next));
  const breadcrumbs = back ? [button("← Back to selection", back, "button back")] : [];
  openInspector("Connection details", [...breadcrumbs, ...heading(edge.label,
    [explainConnection(edge.type, edge.from, edge.to)], fields),
    element("h4", "", "Related HAR requests"), ...rows]);
}

function showReport(item, back = null, page = 0, connections = []) {
  const returnToReport = () => showReport(item, back, page, connections);
  const references = item.refs.map(index => workspace.entries.get(index)).filter(Boolean);
  const section = [];
  if (back) section.push(button("← Back to selection", back, "button back"));
  section.push(...heading(item.title, explainReport(item, references), [
    ["Capture", item.captureLabel], ["Summary", item.summary], ...item.details,
  ]));
  const relatedGroup = findingGroupInScope(item.finding_group?.key);
  if (relatedGroup?.items.length > 1) {
    section.push(button("View finding group", () => showFindingGroup(relatedGroup, returnToReport)));
  }
  const neighbors = connectionList(connections, returnToReport);
  if (neighbors) section.push(neighbors);
  section.push(element("p", "muted", references.length ? "Related HAR requests" : "No direct request reference in the analysis."));
  section.push(...inspectorRows(references, request => requestRow(request, returnToReport), page,
    next => showReport(item, back, next)));
  openInspector("Analysis details", section);
}

function findingGroupInScope(key) {
  const group = workspace.findingGroups.get(key);
  return group ? {...group, items: group.items.filter(item => inScope(item.captureId))} : null;
}

function findingGroupsInScope(priority) {
  return [...workspace.findingGroups.values()].filter(group => !priority || group.priority === priority)
    .map(group => findingGroupInScope(group.key))
    .filter(group => group.items.length)
    .sort((left, right) => Number(right.priority === "major") - Number(left.priority === "major") ||
      right.items.length - left.items.length);
}

function showFindingGroup(group, back = null, page = 0, connections = []) {
  const reopen = () => showFindingGroup(group, back, page, connections);
  const coverage = new Set(group.items.map(item => item.captureId));
  const summary = [
    explainReport(group.items[0], [])[0],
    "Grouped by rule, priority, origin, method, display path, and subject. Open any occurrence to see its original HAR entry.",
  ];
  const fields = [["Priority", group.priority], ["Origin", group.origin], ["Method", group.method], ["Path", group.path],
    ["Subject", group.subject], ["Occurrences", String(group.items.length)], ["Captures", String(coverage.size)]];
  const children = back ? [button("← Back to results", back, "button back")] : [];
  children.push(...heading(group.title, summary, fields),
    button("Export this group", () => showEvidenceExport([group], reopen, coverage)));
  const neighbors = connectionList(connections, reopen);
  if (neighbors) children.push(neighbors);
  children.push(element("h4", "inspector-section", "Occurrences"));
  children.push(...inspectorRows(group.items, item => {
    const row = element("div", "occurrence-row");
    const request = workspace.entries.get(item.refs[0]);
    const reference = item.evidence_ref;
    if (request) {
      const status = reference.status ? "HTTP " + reference.status : "Status unavailable";
      row.append(result("HAR entry #" + reference.entry_index, item.captureLabel + " · " + status,
        () => showRequest(request, reopen)));
    }
    row.append(button("Finding details", () => showReport(item, reopen)));
    return row;
  }, page, next => showFindingGroup(group, back, next, connections)));
  openInspector("Finding group", children);
}

function downloadEvidence(packet) {
  const blob = new Blob([JSON.stringify(packet, null, 2) + "\n"], {type: "application/json"});
  const link = element("a");
  link.href = URL.createObjectURL(blob);
  link.download = "harvestr-evidence-packet.json";
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
}

async function showEvidenceExport(groups, back, onlyCaptures = null) {
  const captures = state.captures.filter(capture => inScope(capture.id) && (!onlyCaptures || onlyCaptures.has(capture.id)));
  const payload = {
    captures: captures.map(({id, model}) => ({
      id, entries_checked: model.coverage.entries_checked, entry_index_limit: model.coverage.entry_index_limit,
      cookie_status: model.coverage.cookie_status,
    })),
    groups: groups.map(group => ({
      rule_id: group.rule_id, priority: group.priority, origin: group.origin, method: group.method,
      path: group.path, same_site: group.same_site,
      occurrences: group.items.map(item => ({...item.evidence_ref, capture_id: item.captureId})),
    })),
  };
  const panel = element("section", "export-preview");
  panel.append(element("p", "muted", "Preparing redacted evidence…"));
  openInspector("Redacted evidence export", [button("← Back to findings", back, "button back"), panel]);
  try {
    const response = await fetch("/api/evidence", {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload),
    });
    const packet = await response.json();
    if (!response.ok) throw new Error(packet.error || "Could not prepare export.");
    if (!panel.isConnected) return;
    const details = element("details", "inspector-section connection-list");
    const aliases = element("dl", "coverage-table");
    for (const [index, capture] of captures.entries()) {
      const row = element("div");
      row.append(element("dt", "", packet.captures[index].capture), element("dd", "", capture.label));
      aliases.append(row);
    }
    details.append(element("summary", "", "Local capture aliases"), aliases);
    panel.replaceChildren(element("p", "", [countLabel(packet.group_count, "group"),
      countLabel(packet.occurrence_count, "occurrence"), countLabel(packet.captures.length, "capture")].join(" · ")),
      element("p", "muted", "The JSON keeps rule text, entry numbers, HTTP methods and statuses. It uses aliases for capture names, hosts, and routes and omits bodies and credentials."),
      button("Download JSON", () => downloadEvidence(packet), "button primary"),
      details);
  } catch (error) {
    panel.replaceChildren(element("p", "muted", error.message || "Could not prepare export."));
  }
}

function reportList(title, items, row, summary = "", allowRepeated = false) {
  const list = element("div", "inspector-list");
  const input = element("input");
  input.type = "search";
  input.placeholder = "Filter " + title.toLowerCase();
  input.setAttribute("aria-label", input.placeholder);
  const search = element("label", "search");
  search.append(element("span", "", "⌕"), input);
  const repeated = element("input");
  repeated.type = "checkbox";
  const repeatLabel = element("label", "check");
  repeatLabel.append(repeated, "Repeated findings only");

  function render(page = 0) {
    const needle = input.value.trim().toLowerCase();
    const filtered = items.filter(item => (!needle || item.search.includes(needle)) &&
      (!repeated.checked || item.value.items.length > 1));
    const rows = inspectorRows(filtered, item => row(item.value), page, render);
    list.replaceChildren(...(rows.length ? rows : [element("p", "muted", "No matching records.")]));
  }

  input.addEventListener("input", () => render());
  repeated.addEventListener("change", () => render());
  openInspector(title, [
    button("← All reports", showReports, "button back"),
    ...(summary ? [element("p", "muted", summary)] : []), search,
    ...(allowRepeated ? [repeatLabel] : []), list,
  ]);
  render();
}

function browseRequests() {
  const items = scopeEntries().map(value => ({
    value, search: [value.method, value.origin, value.path, value.status, value.kind, value.captureLabel].join(" ").toLowerCase(),
  }));
  reportList("Requests", items, request => requestRow(request, browseRequests));
}

function browseSection(section) {
  const notes = {
    no_session_cookies_observed: "No matching session-cookie issuance was observed.",
    no_set_cookie_evidence: "Set-Cookie evidence unavailable in this capture.",
  };
  const captures = state.captures.filter(capture => inScope(capture.id));
  const items = section.items.filter(item => inScope(item.captureId)).map(value => ({
    value, search: [value.title, value.summary, value.captureLabel, ...value.details.flat()].join(" ").toLowerCase(),
  }));
  const coverage = captures.map(capture => {
    const audit = capture.model.coverage;
    return capture.label + " · " + (audit.cookie_status === "checked" ?
      audit.session_cookies_checked + " session-cookie issuances checked" : notes[audit.cookie_status]);
  }).join(" · ");
  if (section.id === "major" || section.id === "audit") {
    const groups = findingGroupsInScope(section.id === "major" ? "major" : "review");
    const groupedItems = groups.map(value => ({
      value, search: [value.title, value.subject, value.origin, value.method, value.path,
        ...new Set(value.items.map(item => item.captureLabel))].join(" ").toLowerCase(),
    }));
    reportList(section.label, groupedItems, group => result(group.title,
      group.method + " " + group.path + " · " + countLabel(group.items.length, "occurrence"),
      () => showFindingGroup(group, () => browseSection(section))), section.id === "audit" ? coverage :
      "Start here for credential exposure, cleartext authentication, and private key evidence.", true);
    return;
  }
  reportList(section.label, items, item => result(item.title, [item.captureLabel, item.summary].filter(Boolean).join(" · "),
    () => showReport(item, () => browseSection(section))));
}

function showReports() {
  ui.reports.setAttribute("aria-expanded", "true");
  const groups = findingGroupsInScope();
  const auditSections = new Map([["major", "major"], ["audit", "review"]]);
  openInspector("Reports", [
    result("Export redacted evidence", countLabel(groups.length, "group") + " in capture scope",
      () => showEvidenceExport(groups, showReports)),
    result("Capture coverage", number.format(state.captures.length) + " loaded", showCaptures),
    result("Requests", number.format(scopeEntries().length) + " captured", browseRequests),
    ...workspace.reports.map(section => {
      const records = section.items.filter(item => inScope(item.captureId)).length;
      const priority = auditSections.get(section.id);
      const count = priority ? countLabel(groups.filter(group => group.priority === priority).length, "group") + " · " +
        countLabel(records, "occurrence") : countLabel(records, "observation");
      return result(section.label, count, () => browseSection(section));
    }),
  ]);
}

function showCaptures() {
  const sections = [button("← All reports", showReports, "button back"),
    ...heading("Capture coverage", [
      "Each HAR records one set of browser activity. Use Capture scope to view one recording or combine them.",
      "A route seen in one capture only means it was absent from the other recordings. Access rules require separate evidence.",
    ], [["Captures loaded", String(state.captures.length)]])];
  for (const capture of state.captures) {
    const card = element("section", "capture-card");
    const input = element("input");
    input.value = capture.label;
    input.maxLength = 100;
    input.setAttribute("aria-label", "Label for " + capture.name);
    input.addEventListener("change", () => {
      const label = input.value.trim();
      if (!label || label === capture.label) {
        input.value = capture.label;
        return;
      }
      capture.label = label;
      refreshWorkspace();
    });
    card.append(element("h4", "", capture.name),
      element("p", "muted", number.format(capture.model.requests.length) + " requests"), input,
      button("Show on map", () => setCaptureScope(capture.id)));
    if (state.captures.length > 1) card.append(button("Remove", () => {
      state.captures = state.captures.filter(item => item.id !== capture.id);
      if (state.scope === capture.id) state.scope = "";
      refreshWorkspace();
      showCaptures();
    }));
    sections.push(card);
  }
  openInspector("Capture coverage", sections);
}

function inScope(id) {
  return !state.scope || state.scope === id;
}

function scopeEntries() {
  return [...workspace.entries.values()].filter(request => inScope(request.captureId));
}

function filterRequests() {
  return scopeEntries().filter(request => (!state.kind || request.kind === state.kind) &&
    matchesLens(request, state.lens, workspace.routeCoverage) &&
    [request.method, request.origin, request.path, request.status, request.source.label, request.source.detail,
      request.kind, request.role, request.service?.name, request.server_ip, request.captureLabel]
      .join(" ").toLowerCase().includes(state.query));
}

function renderMap() {
  graph?.destroy();
  graph = null;
  const requests = filterRequests();
  const lens = ui.lens.selectedOptions[0].text;
  ui["view-subtitle"].textContent = number.format(requests.length) + " requests · " +
    (state.lens === "all" ? (state.overview ? "Grouped by origin and type" : "Observed routes") : lens);
  ui["view-subtitle"].title = LENSES[state.lens];
  if (!requests.length) {
    ui.viewport.replaceChildren(element("p", "empty", "No captured requests match these filters."));
    ui["zoom-level"].textContent = "—";
    return;
  }
  graph = renderGraph(ui.viewport, requests, workspace.linkedReports, {
    overview: state.overview,
    multipleCaptures: state.captures.length > 1 && !state.scope,
    reportLinks: ui["include-analysis"].checked,
    minimap: ui.minimap,
    onZoom: zoom => { ui["zoom-level"].textContent = Math.round(zoom * 100) + "%"; },
    onSelect: (node, trigger, connections) => {
      inspectorTrigger = trigger;
      ui.reports.setAttribute("aria-expanded", "false");
      if (node.type === "resource" && node.requests.length === 1) showRequest(node.requests[0], null, connections);
      else if (node.type === "finding" && node.findingKey) showFindingGroup(findingGroupInScope(node.findingKey), null, 0, connections);
      else showGroup(node, connections);
    },
    onEdge: edge => {
      inspectorTrigger = ui.viewport;
      ui.reports.setAttribute("aria-expanded", "false");
      showEdge(edge);
    },
    onClear: () => { if (!state.pinned) closeInspector(false); },
  });
}

function setCaptureScope(scope) {
  state.scope = scope;
  updateScope();
  renderMap();
  if (state.pinned) showReports();
  else closeInspector(false);
}

function updateScope() {
  const captures = state.captures.filter(capture => inScope(capture.id));
  const requests = scopeEntries();
  const options = [new Option("All captures", ""), ...state.captures.map(capture => new Option(capture.label, capture.id))];
  ui["capture-scope"].replaceChildren(...options);
  ui["capture-scope"].value = state.scope;
  ui["capture-filter"].hidden = state.captures.length < 2;
  ui["single-capture-lens"].disabled = state.captures.length < 2;
  if (state.captures.length < 2 && state.lens === "unique") {
    state.lens = "all";
    ui.lens.value = "all";
  }
  ui["capture-name"].textContent = captures.length === 1 ? captures[0].label + " · Local analysis" :
    (captures.length ? number.format(captures.length) + " captures · Local analysis" : "");
  const counts = [
    ["Requests", requests.length],
    ["Origins", new Set(requests.map(request => request.origin)).size],
    ["External services", new Set(requests.filter(request => request.party === "third").map(request => request.origin)).size],
    ["Major findings", workspace.reports.find(section => section.id === "major")?.items.filter(item => inScope(item.captureId)).length || 0],
    ["Review findings", workspace.reports.find(section => section.id === "audit")?.items.filter(item => inScope(item.captureId)).length || 0],
  ];
  ui.metrics.replaceChildren(...counts.map(([label, count]) => {
    const metric = element("div", "metric");
    metric.append(element("dt", "", label), element("dd", "", number.format(count)));
    return metric;
  }));
  const kinds = [...new Set(requests.map(request => request.kind))].sort();
  if (!kinds.includes(state.kind)) state.kind = "";
  ui.kind.replaceChildren(new Option("All traffic", ""), ...kinds.map(kind => new Option(kind, kind)));
  ui.kind.value = state.kind;
}

function refreshWorkspace() {
  workspace = buildWorkspace(state.captures);
  updateScope();
  renderMap();
}

async function readCapture(file) {
  const response = await fetch(file ? "/api/capture" : "/api/demo", file ? {
    method: "POST", headers: {"Content-Type": "application/json"}, body: file,
  } : {});
  const model = await response.json();
  if (!response.ok) throw new Error(model.error || "Could not load capture.");
  return model;
}

async function fetchCaptures(files = []) {
  ui.open.disabled = true;
  ui.demo.disabled = true;
  ui.workspace.setAttribute("aria-busy", "true");
  const failures = [];
  let imported = 0;
  let replaced = false;
  try {
    for (const file of files.length ? files : [null]) {
      const name = file?.name || "northstar-demo.har";
      notice("Reading " + name + "…");
      try {
        const existingDemo = !file && state.captures.find(capture => capture.demo);
        if (existingDemo) {
          state.scope = existingDemo.id;
          imported++;
          continue;
        }
        const model = await readCapture(file);
        if (file && state.captures.every(capture => capture.demo)) {
          state.captures = [];
          replaced = true;
        }
        let label = name;
        for (let suffix = 2; state.captures.some(capture => capture.label === label); suffix++) label = name + " (" + suffix + ")";
        const id = "capture-" + (++nextCapture);
        state.captures.push({id, name, label, model, demo: !file});
        state.scope = file ? "" : id;
        imported++;
      } catch (error) {
        failures.push(name + ": " + (error.message || "Could not load capture."));
      }
    }
    if (imported) {
      if (replaced || state.captures.length === 1) {
        state.overview = state.captures.reduce((count, capture) => count + capture.model.requests.length, 0) > overviewThreshold;
        ui["map-detail"].value = state.overview ? "overview" : "requests";
        state.query = "";
        state.kind = "";
        state.lens = "all";
        ui.search.value = "";
        ui.lens.value = "all";
      }
      refreshWorkspace();
      if (state.pinned) showReports();
      else closeInspector(false);
    }
    notice(failures.join(" · "), Boolean(failures.length));
  } finally {
    ui.open.disabled = false;
    ui.demo.disabled = false;
    ui.workspace.removeAttribute("aria-busy");
  }
}

ui.open.addEventListener("click", () => ui["har-file"].click());
ui.demo.addEventListener("click", () => fetchCaptures());
ui.reports.setAttribute("aria-controls", "inspector");
ui.reports.setAttribute("aria-expanded", "false");
ui.reports.addEventListener("click", () => {
  if (ui.reports.getAttribute("aria-expanded") === "true") {
    pinInspector(false);
    closeInspector();
    return;
  }
  graph?.clear();
  inspectorTrigger = ui.reports;
  showReports();
});
function pinInspector(pinned) {
  state.pinned = pinned;
  ui["pin-inspector"].setAttribute("aria-pressed", String(pinned));
  ui["pin-inspector"].title = pinned ? "Unpin inspector" : "Pin inspector";
}
ui["pin-inspector"].addEventListener("click", () => pinInspector(!state.pinned));
ui["close-inspector"].addEventListener("click", () => {
  pinInspector(false);
  closeInspector();
  graph?.clear();
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && !ui.inspector.hidden) {
    pinInspector(false);
    closeInspector();
    graph?.clear();
  }
});
ui["har-file"].addEventListener("change", () => {
  const files = [...ui["har-file"].files];
  ui["har-file"].value = "";
  if (files.length) fetchCaptures(files);
});
ui.search.addEventListener("input", () => {
  state.query = ui.search.value.trim().toLowerCase();
  cancelAnimationFrame(filterFrame);
  filterFrame = requestAnimationFrame(renderMap);
});
ui.kind.addEventListener("change", () => {
  state.kind = ui.kind.value;
  renderMap();
});
ui["capture-scope"].addEventListener("change", () => setCaptureScope(ui["capture-scope"].value));
ui.lens.addEventListener("change", () => {
  state.lens = ui.lens.value;
  renderMap();
});
ui["map-detail"].addEventListener("change", () => {
  state.overview = ui["map-detail"].value === "overview";
  renderMap();
});
ui["include-analysis"].addEventListener("change", renderMap);
ui["zoom-out"].addEventListener("click", () => graph?.zoomBy(1 / 1.2));
ui["zoom-in"].addEventListener("click", () => graph?.zoomBy(1.2));
ui.fit.addEventListener("click", () => graph?.fit());
ui.fullscreen.hidden = !document.fullscreenEnabled;
ui.fullscreen.addEventListener("click", async () => {
  try {
    if (document.fullscreenElement) await document.exitFullscreen();
    else await ui.workspace.requestFullscreen();
  } catch {
    notice("Full screen is unavailable in this browser.", true);
  }
});
fetchCaptures();


