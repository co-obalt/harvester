import {makeGraph, positionGraph, relation} from "./graph-model.js";

export function element(tag, className = "", value = "") {
  const node = document.createElement(tag);
  node.className = className;
  if (value !== "") node.textContent = value;
  return node;
}

const COLORS = {
  page: "#b7abf4", host: "#81e0cc", api: "#80c6fa", script: "#a6db8a",
  external: "#eac286", audit: "#ffa6a9", report: "#a5a6df", asset: "#9aafbd",
  ip: "#8de6ee", extension: "#d4aff8",
};

function trace(nodes, links, selected) {
  if (!selected) return {nodes: null, links: null};
  const visible = new Set([selected]);
  const active = new Set();
  const graph = [...links.values()];
  for (const forward of [true, false]) {
    let wave = new Set([selected]);
    for (let depth = 0; depth < 2 && wave.size; depth++) {
      const next = new Set();
      for (const link of graph) {
        const first = forward ? link.from : link.to;
        const last = forward ? link.to : link.from;
        if (!wave.has(first)) continue;
        if (depth && ["Host", "Report", "Unattributed"].includes(link.type)) continue;
        active.add(link.id);
        if (!visible.has(last) && nodes.get(last).type !== "report") next.add(last);
        visible.add(last);
      }
      wave = next;
    }
  }
  return {nodes: visible, links: active};
}

function curve(from, to) {
  const dx = to.x - from.x;
  const dy = to.y - from.y;
  const length = Math.hypot(dx, dy) || 1;
  const startRadius = from.type === "host" ? 30 : 23;
  const endRadius = to.type === "host" ? 30 : 23;
  return [
    {x: from.x + dx / length * startRadius, y: from.y + dy / length * startRadius},
    {x: (from.x + to.x) / 2 + dy * .12, y: (from.y + to.y) / 2 - dx * .12},
    {x: to.x - dx / length * endRadius, y: to.y - dy / length * endRadius},
  ];
}

function pointOnCurve([start, mid, end], t) {
  const u = 1 - t;
  return {x: u * u * start.x + 2 * t * u * mid.x + t * t * end.x,
    y: u * u * start.y + 2 * t * u * mid.y + t * t * end.y};
}

function edgePath([start, mid, end]) {
  const path = new Path2D();
  path.moveTo(start.x, start.y);
  path.quadraticCurveTo(mid.x, mid.y, end.x, end.y);
  return path;
}

function makeButton(node, select) {
  const control = element("button", "node");
  control.type = "button";
  control.dataset.tone = node.tone;
  control.dataset.type = node.type;
  if (node.diffState) control.dataset.diff = node.diffState;
  control.dataset.nodeId = node.id;
  control.title = node.label + " · " + node.detail;
  control.setAttribute("aria-label", node.label + ", " + node.detail + ", " + node.requests.length + " requests");
  control.setAttribute("aria-pressed", "false");
  const badge = element("span", "node-symbol", node.mark);
  badge.dataset.icon = node.icon;
  badge.setAttribute("aria-hidden", "true");
  const label = element("span", "node-title", node.short || node.label);
  control.append(badge, label);
  if (node.type === "host") control.append(element("span", "node-meta", node.detail));
  if (node.diffState) control.append(element("span", "node-meta diff-badge", node.detail));
  control.addEventListener("click", event => {
    if (event.detail === 0) select(node.id);
  });
  return control;
}

export function renderGraph(target, requests, linkedReports, options) {
  const {nodes, links, hosts} = makeGraph(requests, linkedReports, options);
  positionGraph({nodes, hosts});
  const controls = new Map();
  const connections = new Map();
  const controller = new AbortController();
  const {signal} = controller;
  const camera = {x: 0, y: 0, zoom: 1};
  const box = {width: 0, height: 0, ratio: 1};
  let selected;
  let selectedEdge;
  let highlights = {nodes: null, links: null};
  let drag;
  let frame = 0;

  const canvas = element("canvas", "graph-edges");
  canvas.setAttribute("aria-hidden", "true");
  const plane = element("div", "graph-plane");
  const context = canvas.getContext("2d");
  const minimap = options.minimap;
  const ticker = minimap.getContext("2d");
  target.replaceChildren(canvas, plane);
  minimap.hidden = false;
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (const node of nodes.values()) {
    const control = makeButton(node, select);
    control.style.left = node.x + "px";
    control.style.top = node.y + "px";
    controls.set(node.id, control);
    plane.append(control);
    minX = Math.min(minX, node.x - 95);
    maxX = Math.max(maxX, node.x + 95);
    minY = Math.min(minY, node.y - 46);
    maxY = Math.max(maxY, node.y + 66);
  }
  for (const link of links.values()) {
    link.curve = curve(nodes.get(link.from), nodes.get(link.to));
    link.path = edgePath(link.curve);
    for (const id of [link.from, link.to]) {
      if (!connections.has(id)) connections.set(id, []);
      connections.get(id).push(link);
    }
  }

  const actualWidth = Math.max(1, maxX - minX);
  const actualHeight = Math.max(1, maxY - minY);
  const miniSize = Math.min((minimap.width - 14) / actualWidth, (minimap.height - 14) / actualHeight);
  const miniOffset = {x: (minimap.width - actualWidth * miniSize) / 2, y: (minimap.height - actualHeight * miniSize) / 2};

  function select(id) {
    selected = id;
    selectedEdge = null;
    highlights = trace(nodes, links, id);
    for (const [key, button] of controls) {
      button.setAttribute("aria-pressed", String(key === id));
      button.classList.toggle("dimmed", Boolean(highlights.nodes && !highlights.nodes.has(key)));
    }
    schedule();
    if (id) options.onSelect(nodes.get(id), controls.get(id), (connections.get(id) || []).map(edgeDetails));
  }

  function edgeDetails(link) {
    const from = nodes.get(link.from).label;
    const to = nodes.get(link.to).label;
    return {
      id: link.id, type: link.type, label: relation(link.type)[0], detail: from + " → " + to,
      from, to, requests: [...link.refs.values()],
    };
  }

  function focusEdge(id) {
    const link = links.get(id);
    if (!link) return;
    selectedEdge = id;
    selected = null;
    const endpoints = new Set([link.from, link.to]);
    for (const [key, button] of controls) {
      button.setAttribute("aria-pressed", "false");
      button.classList.toggle("dimmed", !endpoints.has(key));
    }
    schedule();
  }

  function schedule() {
    if (!frame) frame = requestAnimationFrame(paint);
  }

  function paint() {
    frame = 0;
    plane.style.transform = "translate(" + camera.x + "px," + camera.y + "px) scale(" + camera.zoom + ")";
    target.style.backgroundPosition = camera.x + "px " + camera.y + "px";
    const grid = 24 * camera.zoom;
    target.style.backgroundSize = grid + "px " + grid + "px";
    options.onZoom(camera.zoom);
    if (!context || !ticker) return;
    context.setTransform(box.ratio, 0, 0, box.ratio, 0, 0);
    context.clearRect(0, 0, box.width, box.height);
    context.translate(camera.x, camera.y);
    context.scale(camera.zoom, camera.zoom);
    const visible = {
      left: (-camera.x - 150) / camera.zoom, right: (box.width - camera.x + 150) / camera.zoom,
      top: (-camera.y - 150) / camera.zoom, bottom: (box.height - camera.y + 150) / camera.zoom,
    };
    for (const link of links.values()) {
      if (link.curve.every(point => point.x < visible.left) || link.curve.every(point => point.x > visible.right) ||
          link.curve.every(point => point.y < visible.top) || link.curve.every(point => point.y > visible.bottom)) continue;
      const [, tone, dashed] = relation(link.type);
      const active = selectedEdge ? link.id === selectedEdge : highlights.links?.has(link.id);
      const related = tone === "audit";
      const alpha = selected || selectedEdge ? (active ? 1 : .12) : related ? .9 : link.type === "Host" ? .38 : .56;
      context.globalAlpha = alpha;
      context.strokeStyle = COLORS[tone];
      context.lineWidth = (active ? 2 : 1) / Math.max(.75, camera.zoom);
      context.setLineDash(dashed ? [5, 5] : []);
      context.stroke(link.path);
      if (link.type === "Host" || (camera.zoom < .5 && !active)) continue;
      const tip = pointOnCurve(link.curve, .8);
      const behind = pointOnCurve(link.curve, .75);
      const heading = Math.atan2(tip.y - behind.y, tip.x - behind.x);
      const size = (active ? 7 : 5.5) / Math.max(.65, camera.zoom);
      context.fillStyle = COLORS[tone];
      context.beginPath();
      context.moveTo(tip.x, tip.y);
      for (const turn of [-.48, .48]) {
        context.lineTo(tip.x - size * Math.cos(heading + turn), tip.y - size * Math.sin(heading + turn));
      }
      context.closePath();
      context.fill();
    }

    ticker.clearRect(0, 0, minimap.width, minimap.height);
    for (const node of nodes.values()) {
      ticker.fillStyle = COLORS[node.tone];
      const size = node.type === "host" ? 4 : 2;
      ticker.fillRect(miniOffset.x + (node.x - minX) * miniSize - size / 2, miniOffset.y + (node.y - minY) * miniSize - size / 2, size, size);
    }
    ticker.strokeStyle = "#b9d5e2";
    ticker.strokeRect(miniOffset.x + (-camera.x / camera.zoom - minX) * miniSize,
      miniOffset.y + (-camera.y / camera.zoom - minY) * miniSize,
      box.width / camera.zoom * miniSize, box.height / camera.zoom * miniSize);
  }

  function fit() {
    const margin = box.width < 600 ? 35 : 90;
    const atop = box.width < 600 ? 118 : 80;
    const verticalSpace = Math.max(80, box.height - atop - 72);
    camera.zoom = Math.max(.04, Math.min(1.24, (box.width - margin) / actualWidth, verticalSpace / actualHeight));
    camera.x = box.width / 2 - (minX + maxX) / 2 * camera.zoom;
    camera.y = atop + verticalSpace / 2 - (minY + maxY) / 2 * camera.zoom;
    schedule();
  }

  function zoomBy(factor, at = {x: box.width / 2, y: box.height / 2}) {
    const zoom = Math.max(.035, Math.min(4, camera.zoom * factor));
    const step = zoom / camera.zoom;
    camera.x = at.x - (at.x - camera.x) * step;
    camera.y = at.y - (at.y - camera.y) * step;
    camera.zoom = zoom;
    schedule();
  }

  function local(event) {
    const rect = target.getBoundingClientRect();
    return {x: event.clientX - rect.left, y: event.clientY - rect.top};
  }

  function chooseLink(at) {
    if (!context) return;
    const x = (at.x - camera.x) / camera.zoom;
    const y = (at.y - camera.y) / camera.zoom;
    context.save();
    context.resetTransform();
    context.setLineDash([]);
    context.lineWidth = 12 / camera.zoom;
    const priority = ["Finding", "Redirect", "Initiator", "Referrer", "Server IP", "Report", "HAR page", "Host", "Unattributed"];
    let picked;
    for (const link of links.values()) {
      if (picked && priority.indexOf(picked.type) <= priority.indexOf(link.type)) continue;
      if (context.isPointInStroke(link.path, x, y)) picked = link;
    }
    context.restore();
    if (!picked) {
      select(null);
      options.onClear();
      return;
    }
    focusEdge(picked.id);
    options.onEdge(edgeDetails(picked));
  }

  target.addEventListener("wheel", event => {
    event.preventDefault();
    zoomBy(Math.exp(-Math.max(-280, Math.min(280, event.deltaMode === 1 ? event.deltaY * 18 : event.deltaY)) * .0016), local(event));
  }, {passive: false, signal});
  target.addEventListener("pointerdown", event => {
    if (event.button !== 0 || drag) return;
    const nodeId = event.target.closest(".node")?.dataset.nodeId;
    drag = {id: event.pointerId, nodeId, ...local(event), startX: camera.x, startY: camera.y, moved: false};
    target.setPointerCapture(event.pointerId);
  }, {signal});
  target.addEventListener("pointermove", event => {
    if (drag?.id !== event.pointerId) return;
    const at = local(event);
    const dx = at.x - drag.x, dy = at.y - drag.y;
    drag.moved ||= Math.hypot(dx, dy) >= 6;
    if (!drag.moved) return;
    target.classList.add("panning");
    camera.x = drag.startX + dx;
    camera.y = drag.startY + dy;
    schedule();
  }, {signal});
  target.addEventListener("pointerup", event => {
    if (drag?.id !== event.pointerId) return;
    const at = local(event);
    if (!drag.moved && Math.hypot(at.x - drag.x, at.y - drag.y) < 6) {
      if (drag.nodeId) select(drag.nodeId);
      else chooseLink(at);
    }
    drag = null;
    target.classList.remove("panning");
  }, {signal});
  target.addEventListener("lostpointercapture", () => {
    drag = null;
    target.classList.remove("panning");
  }, {signal});
  target.addEventListener("keydown", event => {
    if (event.target !== target) return;
    const directions = {ArrowLeft: [55, 0], ArrowRight: [-55, 0], ArrowUp: [0, 55], ArrowDown: [0, -55]};
    if (directions[event.key]) {
      const [dx, dy] = directions[event.key];
      camera.x += dx;
      camera.y += dy;
      schedule();
    } else if (event.key === "+" || event.key === "=") zoomBy(1.2);
    else if (event.key === "-") zoomBy(1 / 1.2);
    else if (event.key === "0") fit();
    else return;
    event.preventDefault();
  }, {signal});
  minimap.addEventListener("click", event => {
    const rect = minimap.getBoundingClientRect();
    const x = (event.clientX - rect.left) / rect.width * minimap.width;
    const y = (event.clientY - rect.top) / rect.height * minimap.height;
    camera.x = box.width / 2 - (minX + (x - miniOffset.x) / miniSize) * camera.zoom;
    camera.y = box.height / 2 - (minY + (y - miniOffset.y) / miniSize) * camera.zoom;
    schedule();
  }, {signal});

  const observer = new ResizeObserver(() => {
    const first = !box.width;
    const width = target.clientWidth;
    const height = target.clientHeight;
    if (!width || !height) return;
    camera.x += (width - box.width) / 2;
    camera.y += (height - box.height) / 2;
    if (selected && width < box.width) {
      const position = camera.x + nodes.get(selected).x * camera.zoom;
      camera.x += Math.max(65, Math.min(width - 65, position)) - position;
    }
    Object.assign(box, {width, height, ratio: Math.min(2, window.devicePixelRatio || 1)});
    canvas.width = Math.round(width * box.ratio);
    canvas.height = Math.round(height * box.ratio);
    if (first) fit();
    else schedule();
  });
  observer.observe(target);
  return {
    fit, zoomBy, focusEdge, clear: () => select(null),
    destroy() {
      observer.disconnect();
      controller.abort();
      cancelAnimationFrame(frame);
      minimap.hidden = true;
    },
  };
}
