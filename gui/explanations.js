const RESOURCE_MEANINGS = {
  "Documents": "This is the page or document returned to the browser.",
  "Scripts": "This is a JavaScript resource. The map can show requests linked to it when the capture includes an initiator.",
  "API & data": "This looks like an API or data request based on its path, browser resource type, or response format.",
  "GraphQL": "This request contains signs of GraphQL, a format where the client can ask for specific data fields.",
  "Assets": "This is a supporting file, such as an image, stylesheet, or font.",
  "Other traffic": "The capture recorded this request without enough information to assign it a more specific resource type.",
};

const REPORT_MEANINGS = {
  major: "This capture contains direct evidence that deserves prompt security review.",
  audit: "A security check matched evidence in the capture.",
  endpoints: "This route received a recorded HTTP request. Review priority helps triage the capture and does not rate vulnerability severity.",
  access: "This is a cookie, credential-related name, or authentication clue found in the capture. It may be expected for the application.",
  cors: "CORS is a browser rule for sharing responses across origins. This item lists the policy observed on a response. Actual browser access depends on the request and its context.",
  graphql: "A GraphQL operation or hint was observed. The fields show what the capture recorded about the operation.",
  responses: "This item comes from the server's observed response, such as an HTTP error, redirect, or startup response.",
  hosts: "This host was observed in traffic or referenced in the capture. Any service role shown here is an estimate based on the available evidence.",
  discovery: "This is a route, script, or URL clue found in the capture. A reference alone cannot establish that the browser requested it.",
  data: "This item summarizes field names or configuration clues seen in a response. A field name alone does not establish that its value is sensitive.",
};

const ROLE_MEANINGS = {
  "App host": "The observed pages or application requests suggest that this host serves part of the app.",
  "Asset host": "This host appears to supply supporting files such as scripts, styles, or images.",
  "Telemetry": "Telemetry is data sent to measure activity, performance, or errors. The request evidence shows which of this host's routes were called.",
  "Marketing": "Marketing services often measure campaign traffic or manage advertising. The recorded routes are the evidence available here.",
  "Payments": "Payment services can supply checkout libraries or handle payment activity. The linked requests show which part of the integration appeared in this capture.",
  "External service": "The capture shows requests to this external host. The request paths and response types give clues about how it is used.",
};

function sample(request) {
  return request.method + " " + request.path + (request.status ? " (HTTP " + request.status + ")" : "");
}

function serviceExplanation(request) {
  const service = request.service;
  if (!service) return [];
  return [service.purpose, "The hostname matches the catalog entry for " + service.matched_domain + ".",
    service.route_purpose ? sample(request) + " was recorded. " + service.route_purpose : ""].filter(Boolean);
}

function explainHost(requests) {
  const first = requests[0];
  if (!first) return [];
  const count = requests.length;
  const samples = [...new Set(requests.slice(0, 12).map(sample))].slice(0, 3);
  const observed = "This capture view shows " + count + (count === 1 ? " request" : " requests") + " for this origin, including " +
    samples.join(", ") + ".";
  if (first.origin_kind === "extension") return [
    "The browser extension URL scheme identifies resources supplied by an extension. The hostname is the extension ID.",
    observed,
  ];
  const serviceRequest = requests.find(request => request.service?.route_purpose) || first;
  const purpose = first.service ? serviceExplanation(serviceRequest) : first.origin_kind === "ip" ?
    ["The request URL identifies its destination with a numerical IP address."] :
    [ROLE_MEANINGS[first.role] || "This is a destination observed in the HAR. The service identity is unknown."];
  if (count === 1 && serviceRequest.service?.route_purpose) return purpose;
  return [...purpose, observed];
}

function statusMeaning(status) {
  if (status === "401") return "HTTP 401 means the server asked for valid authentication.";
  if (status === "403") return "HTTP 403 means the server refused this particular request.";
  if (status === "404") return "HTTP 404 means the server reported that this resource could not be found.";
  const meanings = {
    "1": "The server reported an informational or connection setup response.",
    "2": "The server reported success for this request.",
    "3": "The server returned a 3xx response, such as a redirect or cache instruction.",
    "4": "The server returned a client-side error status for this request.",
    "5": "The server reported a server-side error for this request.",
  };
  return meanings[status?.[0]] || "A usable HTTP response status was unavailable.";
}

export function explainConnection(type, from, to) {
  const descriptions = {
    Host: "The recorded request went to " + from + " for " + to + ".",
    Initiator: "The browser recorded " + from + " as an initiator of the request connected to " + to + ".",
    Referrer: "The request for " + to + " carried a referrer pointing to " + from + ". This is a clue about the referring page, not proof of what triggered the request.",
    "HAR page": "The HAR groups the request for " + to + " under " + from + ". It gives page context without identifying the trigger.",
    Unattributed: "The HAR recorded the request for " + to + " without identifying which page or script started it.",
    Redirect: "A response linked to " + from + " named " + to + " as its redirect destination. The linked request is the one that received that response.",
    Finding: "The audit linked “" + to + "” to evidence in the recorded request for " + from + ".",
    Report: "The analysis included an observation in “" + to + "” and associated it with traffic for " + from + ".",
    "Server IP": "The HAR's server IP field records " + to + " for traffic to " + from + ". This can be the address of a CDN, proxy, or server that answered the browser connection.",
  };
  return descriptions[type] || "This line is based on the listed HAR references.";
}

export function explainRequest(request) {
  const source = request.source;
  const from = source.kind === "Initiator" || source.kind === "Referrer" ? source.detail + source.label : source.label;
  const extension = request.origin_kind === "extension";
  const kind = request.resource_type ? "The browser labeled it as " + request.resource_type + "." : "";
  return [
    extension ? "The HAR records " + request.path + " under a browser extension origin. The origin includes the extension ID." :
      "The browser sent " + request.method + " " + request.path + " to " + request.origin + ". " + statusMeaning(request.status),
    ...serviceExplanation(request),
    RESOURCE_MEANINGS[request.kind],
    kind,
    explainConnection(source.kind, from, request.path),
    source.origin_kind === "extension" ? "The recorded source belongs to a browser extension, separate from the site's web origin." : "",
    request.server_ip ? "The HAR records " + request.server_ip + " as the server address for this connection." : "",
    request.redirect ? "The response also pointed to " + request.redirect + "." : "",
  ].filter(Boolean);
}

export function explainNode(node, edges) {
  const count = node.requests.length;
  const first = node.requests[0];
  const explanations = {
    resource: count + (count === 1 ? " request points " : " requests point ") + "to this node at " + first?.origin + ". " +
      (RESOURCE_MEANINGS[first?.kind] || ""),
    source: node.sourceKind === "Redirect" ? "A captured response pointed here. This node represents the address named by the redirect." :
      node.sourceKind === "Unattributed" ? "These requests were recorded without an initiator or page reference." :
        node.tone === "extension" ? "The recorded initiator or referrer uses a browser extension URL. The linked requests show where that source appeared." :
        "This point comes from an initiator, referrer, or HAR page reference in the linked requests.",
    ip: "This IP is in the server address field for requests to " + node.cluster + ". The connected address can belong to a proxy, CDN, or server.",
    report: "This node groups report observations that have a request reference in the selected traffic.",
    finding: "HARVESTR found evidence that matched a security check in the selected traffic.",
  };
  const context = node.type === "host" ? explainHost(node.requests) : [explanations[node.type]];
  return [...context, edges.length ? "Open a connection below to see the linked requests." : ""].filter(Boolean);
}

export function explainReport(item, references) {
  const details = new Map(item.details);
  const cookie = item.summary || "The cookie";
  let about = REPORT_MEANINGS[item.sectionId];
  if (["credential-in-url-query", "authorization-over-cleartext", "private-key-material-in-response",
       "session-cookie-over-cleartext"].includes(item.code)) about = details.get("Evidence");
  if (item.code === "session-cookie-missing-httponly") {
    about = "The response set " + cookie + " without HttpOnly. That flag stops browser JavaScript from reading the cookie.";
  }
  if (item.code === "session-cookie-missing-secure") {
    about = details.get("Same site") === "None" ?
      "The response set " + cookie + " with SameSite=None and omitted Secure. Browsers can reject this combination." :
      "The response set " + cookie + " without Secure. That flag tells the browser to send the cookie over HTTPS.";
  }
  const observed = references[0];
  const location = observed ?
    "The linked evidence starts at HAR entry #" + observed.index + " in " + observed.captureLabel + " (" +
       observed.method + " " + observed.path + ")." :
    "The current analysis has no direct request reference for this item.";
  return [about || "This item summarizes evidence in the capture.",
    ...(item.sectionId === "hosts" && references.length ? explainHost(references) : []), location];
}
