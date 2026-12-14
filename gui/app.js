import {element, renderGraph} from "./graph.js";
import {explainConnection, explainNode, explainReport, explainRequest} from "./explanations.js";
import {buildWorkspace, LENSES, matchesLens, routeKey} from "./workspace-model.js";
import {buildFlowDiff, expandFlowRequests, FLOW_STATES} from "./flow-diff.js";

const ui = Object.fromEntries([...document.querySelectorAll("[id]")].map(node => [node.id, node]));
const number = new Intl.NumberFormat();
const overviewThreshold = 65;
const state = {captures: [], scope: "", lens: "all", query: "", kind: "", overview: false, pinned: false, diff: null};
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
  const title = `${request.method} ${request.path}` + (request.flowOperation ? ` · ${request.flowOperation.label}` : "");
  return result(title, `${request.captureLabel} · #${request.index} · ${request.origin} · ${request.status || "Status unavailable"}`,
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
      ["GraphQL operations", (request.flowOperation ? [request.flowOperation] : request.flow?.operations || [])
        .map(operation => operation.label + (operation.operation_type ? ` (${operation.operation_type})` : "")).join(", ")],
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
  evidence.push(button("View original HAR entry", () => showOriginalEntry(request, () => showRequest(request, back, connections))));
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

async function showOriginalEntry(request, back) {
  const capture = state.captures.find(item => item.id === request.captureId);
  const content = element("div", "original-entry");
  content.append(element("p", "muted", "Reading the original HAR entry…"));
  openInspector("Original HAR entry", [button("← Back to request evidence", back, "button back"),
    element("h3", "", `${request.captureLabel} · Entry ${request.index}`),
    element("p", "muted", "This entry can contain credentials and private data from the capture."), content]);
  try {
    const source = capture.file || await fetch("/demo.har");
    const bytes = new Uint8Array(await source.arrayBuffer());
    const encoding = bytes[0] === 255 && bytes[1] === 254 ? "utf-16le" :
      bytes[0] === 254 && bytes[1] === 255 ? "utf-16be" : "utf-8";
    const entry = JSON.parse(new TextDecoder(encoding).decode(bytes)).log.entries[request.index];
    if (!entry) throw new Error("HAR entry unavailable.");
    if (content.isConnected) content.replaceChildren(element("pre", "", JSON.stringify(entry, null, 2)));
  } catch {
    if (content.isConnected) content.replaceChildren(element("p", "muted", "Could not read this entry from the capture."));
  }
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

function flowTitle(row) {
  const route = `${row.request.method} ${row.request.path}`;
  return row.operation ? `${row.operation.label} · ${route}` : route;
}

function updateFlowDiff() {
  const diff = state.diff;
  if (!diff) return;
  if (![diff.before, diff.after].every(id => state.captures.some(capture => capture.id === id))) {
    state.diff = null;
    return;
  }
  const requests = scopeEntries();
  diff.rows = buildFlowDiff(requests.filter(request => request.captureId === diff.before),
    requests.filter(request => request.captureId === diff.after));
}

function showFlowDiff() {
  const diff = state.diff;
  ui.reports.setAttribute("aria-expanded", "false");
  if (state.captures.length < 2) {
    openInspector("Flow Diff", [element("p", "", "Open two HAR files to compare the same workflow across roles, settings, or releases."),
      button("Open HAR files", () => ui["har-file"].click(), "button primary")]);
    return;
  }
  const controls = element("div", "diff-controls");
  function select(label, options, selected) {
    const field = element("label", "filter");
    const input = element("select");
    input.setAttribute("aria-label", label);
    input.append(...options.map(([value, name]) => new Option(name, value)));
    input.value = selected;
    field.append(element("span", "", label), input);
    controls.append(field);
    return input;
  }
  const options = state.captures.map(capture => [capture.id, capture.label]);
  const before = select("Before", options, diff?.before || options[0][0]);
  const after = select("After", options, diff?.after || options[1][0]);
  const side = select("Map view", [["both", "Both captures"], ["before", "Before capture"],
    ["after", "After capture"]], diff?.side || "both");
  const filter = select("Show", [["changes", "Changes and evidence gaps"], ["all", "All traffic"],
    ...Object.entries(FLOW_STATES)], diff?.filter || "changes");
  const message = element("p", "muted");
  const actions = element("div", "diff-actions");
  const compare = button("Compare captures", () => {
    state.diff = {before: before.value, after: after.value, side: side.value, filter: filter.value};
    updateFlowDiff();
    updateScope();
    renderMap();
    showFlowDiff();
  }, "button primary");
  function validatePair() {
    compare.disabled = before.value === after.value;
    message.textContent = compare.disabled ? "Choose two different captures." : "";
  }
  before.addEventListener("change", validatePair);
  after.addEventListener("change", validatePair);
  validatePair();
  actions.append(compare);
  if (diff) actions.append(button("Exit Flow Diff", () => {
    state.diff = null;
    updateScope();
    renderMap();
    closeInspector();
  }));
  const sections = [element("p", "muted", "Compare observed routes, GraphQL operations, response fields, and cookie flags."), controls, actions, message];
  if (diff) {
    const rows = [...diff.rows.values()].filter(row => flowFilter(row, diff));
    const list = element("div", "inspector-list");
    function render(page = 0) {
      list.replaceChildren(...inspectorRows(rows, row => result(flowTitle(row),
        `${FLOW_STATES[row.status]} · ${row.request.origin}`, () => showFlowChange(row)), page, render));
    }
    render();
    sections.push(element("h4", "", countLabel(rows.length, "comparison")), list);
  }
  openInspector("Flow Diff", sections);
}

function flowFilter(row, {filter, side}) {
  if (side !== "both" && !row[side].length) return false;
  return filter === "all" || (filter === "changes" ? row.status !== "unchanged" : row.status === filter);
}

function showFlowChange(row, connections = []) {
  const descriptions = {
    added: "This route or operation was recorded in the after capture only. It may already have existed outside the before recording.",
    "before-only": "This route or operation was recorded in the before capture only. Check whether the after workflow reached the same step.",
    changed: "Both captures recorded this route or operation. The fields below show what changed in the recorded traffic.",
    unavailable: "The capture evidence is insufficient for a reliable comparison. Open Evidence limits for details.",
    unchanged: "Fields with comparable evidence show the same observations in both captures.",
  };
  const label = side => state.captures.find(capture => capture.id === state.diff[side]).label;
  const back = () => showFlowChange(row, connections);
  const values = [["Change", FLOW_STATES[row.status]], ["Origin", row.request.origin], ["Before", label("before")], ["After", label("after")]];
  const references = requests => [...new Set(requests.map(request => `#${request.index}`))].join(", ");
  const copyValues = values.concat([["Before HAR entries", references(row.before)], ["After HAR entries", references(row.after)]],
    row.changes.map(change => [change.label, `Before ${change.before.join(", ")}\nAfter ${change.after.join(", ")}`]),
    row.gaps.map(gap => ["Evidence limit", gap]));
  const sections = [button("← Back to Flow Diff", showFlowDiff, "button back"),
    ...heading(flowTitle(row), [descriptions[row.status]], copyValues, values)];
  for (const change of row.changes) {
    const comparison = element("section", "inspector-section");
    const sides = element("dl", "diff-values");
    for (const [title, observed] of [["Before", change.before], ["After", change.after]]) {
      const column = element("div");
      column.append(element("dt", "", title), element("dd", "", observed.join("\n")));
      sides.append(column);
    }
    comparison.append(element("h4", "", change.label), sides);
    sections.push(comparison);
  }
  if (row.gaps.length) {
    const gaps = element("details", "inspector-section connection-list");
    gaps.append(element("summary", "", "Evidence limits"), ...row.gaps.map(gap => element("p", "muted", gap)));
    sections.push(gaps);
  }
  for (const [side, title, possible] of [["before", "Before", row.possibleBefore], ["after", "After", row.possibleAfter]]) {
    const section = element("section", "inspector-section");
    section.append(element("h4", "", `${title} HAR requests`), element("p", "muted", label(side)));
    const requests = row[side].length ? row[side] : possible;
    if (!row[side].length) section.append(element("p", "muted", possible.length ? "Possible matches at the same endpoint." : "No matching entry in this capture."));
    const list = element("div");
    function render(page = 0) {
      list.replaceChildren(...inspectorRows(requests, request => requestRow(request, back), page, render));
    }
    render();
    section.append(list);
    sections.push(section);
  }
  const neighbors = connectionList(connections, back);
  if (neighbors) sections.push(neighbors);
  openInspector("Flow change", sections);
}

function inScope(id) {
  if (state.diff) return state.diff.before === id || state.diff.after === id;
  return !state.scope || state.scope === id;
}

function scopeEntries() {
  return [...workspace.entries.values()].filter(request => inScope(request.captureId));
}

function matchesFilters(request) {
  return (!state.kind || request.kind === state.kind) &&
    matchesLens(request, state.lens, workspace.routeCoverage) &&
    [request.method, request.origin, request.path, request.status, request.source.label, request.source.detail,
      request.kind, request.role, request.service?.name, request.server_ip, request.captureLabel, request.flowOperation?.label]
      .join(" ").toLowerCase().includes(state.query);
}

function renderMap() {
  graph?.destroy();
  graph = null;
  const diff = state.diff;
  const rows = diff ? [...diff.rows.values()].filter(row => flowFilter(row, diff) &&
    (row.before.some(matchesFilters) || row.after.some(matchesFilters))) : [];
  const requests = diff ? rows.flatMap(row => diff.side === "both" ? [...row.before, ...row.after] : row[diff.side]) :
    (state.overview ? scopeEntries() : expandFlowRequests(scopeEntries())).filter(matchesFilters);
  const lens = ui.lens.selectedOptions[0].text;
  ui["view-title"].textContent = diff ? "Flow Diff" : "Traffic map";
  const comparisonSide = diff?.side === "before" ? "Before capture" : diff?.side === "after" ? "After capture" : "Before → after";
  ui["view-subtitle"].textContent = diff ? countLabel(rows.length, "comparison") + " · " + comparisonSide :
    countLabel(new Set(requests.map(request => request.id)).size, "request") + " · " +
    (state.lens === "all" ? (state.overview ? "Grouped by origin and type" : "Observed routes") : lens);
  ui["view-subtitle"].title = LENSES[state.lens];
  if (!requests.length) {
    ui.viewport.replaceChildren(element("p", "empty", diff ? "No comparisons match these filters." : "No captured requests match these filters."));
    ui["zoom-level"].textContent = "—";
    return;
  }
  graph = renderGraph(ui.viewport, requests, workspace.linkedReports, {
    overview: !diff && state.overview,
    flowDiff: diff?.rows,
    multipleCaptures: Boolean(diff) || state.captures.length > 1 && !state.scope,
    reportLinks: ui["include-analysis"].checked,
    minimap: ui.minimap,
    onZoom: zoom => { ui["zoom-level"].textContent = Math.round(zoom * 100) + "%"; },
    onSelect: (node, trigger, connections) => {
      inspectorTrigger = trigger;
      ui.reports.setAttribute("aria-expanded", "false");
      if (node.diffKey) showFlowChange(diff.rows.get(node.diffKey), connections);
      else if (node.type === "resource" && node.requests.length === 1) showRequest(node.requests[0], null, connections);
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
  state.diff = null;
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
  ui["capture-filter"].hidden = state.captures.length < 2 || Boolean(state.diff);
  ui["map-detail-filter"].hidden = Boolean(state.diff);
  ui["flow-diff"].setAttribute("aria-pressed", String(Boolean(state.diff)));
  ui["single-capture-lens"].disabled = state.captures.length < 2 || Boolean(state.diff);
  if (ui["single-capture-lens"].disabled && state.lens === "unique") {
    state.lens = "all";
    ui.lens.value = "all";
  }
  ui["capture-name"].textContent = captures.length === 1 ? captures[0].label + " · Local analysis" :
    (captures.length ? number.format(captures.length) + " captures · Local analysis" : "");
  const counts = state.diff ? Object.entries(FLOW_STATES).map(([status, label]) => [label,
    [...state.diff.rows.values()].filter(row => row.status === status).length]) : [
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
  updateFlowDiff();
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
          state.diff = null;
          replaced = true;
        }
        let label = name;
        for (let suffix = 2; state.captures.some(capture => capture.label === label); suffix++) label = name + " (" + suffix + ")";
        const id = "capture-" + (++nextCapture);
        state.captures.push({id, name, label, model, file, demo: !file});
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
ui["flow-diff"].addEventListener("click", () => {
  graph?.clear();
  inspectorTrigger = ui["flow-diff"];
  showFlowDiff();
});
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


