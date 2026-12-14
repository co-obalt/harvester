export function routeKey(request) {
  return JSON.stringify([request.origin, request.method, request.path]);
}

export function buildWorkspace(captures) {
  const entries = new Map();
  const linkedReports = new Map();
  const routeCoverage = new Map();
  const sections = new Map();
  const findingGroups = new Map();
  for (const capture of captures) {
    const key = index => capture.id + ":" + index;
    for (const value of capture.model.requests) {
      const request = {...value, id: key(value.index), captureId: capture.id, captureLabel: capture.label};
      entries.set(request.id, request);
      const route = routeKey(request);
      if (!routeCoverage.has(route)) routeCoverage.set(route, new Map());
      const coverage = routeCoverage.get(route);
      if (!coverage.has(capture.id)) coverage.set(capture.id, {label: capture.label, statuses: new Set(), requests: []});
      const observed = coverage.get(capture.id);
      observed.statuses.add(request.status || "Unavailable");
      observed.requests.push(request);
    }
    for (const section of capture.model.reports) {
      if (!sections.has(section.id)) sections.set(section.id, {...section, items: []});
      const combined = sections.get(section.id);
      for (const [index, value] of section.items.entries()) {
        const id = capture.id + ":" + section.id + ":" + index;
        const item = {
          ...value, sectionId: section.id, captureId: capture.id, captureLabel: capture.label,
          refs: [...new Set(value.refs.map(key).filter(ref => entries.has(ref)))],
        };
        combined.items.push(item);
        if (item.finding_group) {
          const groupKey = item.finding_group.key;
          if (!findingGroups.has(groupKey)) {
            findingGroups.set(groupKey, {...item.finding_group, title: item.title, subject: item.summary, items: []});
          }
          findingGroups.get(groupKey).items.push(item);
        }
        for (const ref of item.refs) {
          if (!linkedReports.has(ref)) linkedReports.set(ref, []);
          linkedReports.get(ref).push({section: combined, item, id});
        }
      }
    }
  }
  return {entries, linkedReports, routeCoverage, findingGroups, reports: [...sections.values()]};
}

export const LENSES = {
  all: "",
  crossOrigin: "Requests with an initiator or referrer on a different origin.",
  unique: "Method, origin, and display path combinations observed in exactly one loaded capture.",
  missingSource: "Requests without a recorded initiator or referrer.",
  findings: "Requests linked to a security check finding.",
  major: "Requests linked to a major evidence-based finding.",
  extension: "Requests to a browser extension origin or linked to an extension initiator or referrer.",
};

export function matchesLens(request, lens, routeCoverage) {
  if (lens === "unique") return routeCoverage.get(routeKey(request))?.size === 1;
  if (lens === "findings") return request.audit;
  if (lens === "major") return request.major;
  const source = request.source;
  if (lens === "extension") return request.origin_kind === "extension" || source.origin_kind === "extension";
  const hasSource = source.kind === "Initiator" || source.kind === "Referrer";
  if (lens === "missingSource") return !hasSource;
  if (lens === "crossOrigin") return hasSource && request.origin !== "Unknown origin" && source.detail !== request.origin;
  return true;
}
