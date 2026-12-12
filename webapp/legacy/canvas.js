import {truncate} from './model.js';
import {DOC_WIDTH,docHeight,documentationGeometry} from './documentation-layout.js';

const NS = 'http://www.w3.org/2000/svg';
const WIDTH = 202;
const HEAD = 66;
const PORT_ROW = 23;
const portStep = node => node.documentationOnly ? 12 : PORT_ROW;
const nodeWidth = node => node.documentationOnly ? DOC_WIDTH : WIDTH;
const HEIGHT = node => node.documentationOnly?docHeight(node):
  Math.max(96, HEAD + node.ports.length * portStep(node) + 12);
const svgElement = (tag, attributes = {}) => {
  const el = document.createElementNS(NS, tag);
  for (const [key, value] of Object.entries(attributes)) el.setAttribute(key, String(value));
  return el;
};
const svgText = (attributes, label) => {
  const text = svgElement('text', attributes);
  text.textContent = label;
  return text;
};
// One immutable-by-convention index per render. The previous implementation
// linearly scanned every node and every cable *for each* cable endpoint and
// visible port. Large canonical topologies therefore caused quadratic work
// even though no network facts were being calculated.
function createRenderIndex(project) {
  const nodeById = new Map();
  const membersByZone = new Map();
  for (const node of project.nodes) {
    // Match Array.find semantics if a malformed project contains duplicates;
    // the canonical validator still rejects duplicate node identifiers.
    if (!nodeById.has(node.id)) nodeById.set(node.id, node);
    if (!membersByZone.has(node.zoneId)) membersByZone.set(node.zoneId, []);
    membersByZone.get(node.zoneId).push(node);
  }
  const key = endpoint => JSON.stringify([endpoint.node, endpoint.port]);
  const portIndex = new Map();
  for (const node of nodeById.values()) {
    for (let index = 0; index < node.ports.length; index++) {
      const portKey = key({node: node.id, port: node.ports[index].id});
      if (!portIndex.has(portKey)) portIndex.set(portKey, index);
    }
  }
  const remoteNodeByPort = new Map();
  for (const link of project.links) {
    const a = key(link.a), b = key(link.b);
    // The first matching link is the one selected by the old Array.find.
    if (!remoteNodeByPort.has(a)) remoteNodeByPort.set(a, link.b.node);
    if (!remoteNodeByPort.has(b)) remoteNodeByPort.set(b, link.a.node);
  }
  const documentGeometry=project.links.some(l=>l.documentationOnly)?
    documentationGeometry(project):null;
  const coordinateByPort = new Map();
  const endpointAt = endpoint => {
    const documented=documentGeometry?.ports.get(key(endpoint));
    if(documented)return documented;
    const id = key(endpoint);
    const cached = coordinateByPort.get(id);
    if (cached) return cached;
    const node = nodeById.get(endpoint.node);
    const index = portIndex.get(id) ?? -1;
    const remoteId = remoteNodeByPort.get(id);
    const remote = remoteId && nodeById.get(remoteId);
    // Preserve the exact existing SVG side rule and port-center coordinates.
    const side = remote && remote.x + WIDTH / 2 < node.x + WIDTH / 2 ? 'left' : 'right';
    const position = {x: node.x + (side === 'left' ? 0 : WIDTH),
      y: node.y + HEAD + index * portStep(node) + 5, side};
    coordinateByPort.set(id, position);
    return position;
  };
  return {membersByZone, endpointAt, documentationPaths:documentGeometry?.routes||{}};
}
function route(a, b) {
  // The path starts/ends exactly at the visible port circles. Geometry does
  // not create new links or assert that a cable is collision-free.
  const da = a.side === 'right' ? 1 : -1;
  const db = b.side === 'right' ? 1 : -1;
  if (da === -db && (a.x - b.x) * da < 0) {
    // Opposing visible port faces on ordered nodes: use a direct, exact cable
    // when aligned, otherwise a simple midpoint elbow (even at short gaps).
    if (a.y === b.y) return `M ${a.x} ${a.y} L ${b.x} ${b.y}`;
    const midpoint = (a.x + b.x) / 2;
    return `M ${a.x} ${a.y} L ${midpoint} ${a.y} L ${midpoint} ${b.y} L ${b.x} ${b.y}`;
  }
  const outA = a.x + da * 36;
  const outB = b.x + db * 36;
  const middleY = (a.y + b.y) / 2 + (a.y === b.y ? 28 : 0);
  return `M ${a.x} ${a.y} L ${outA} ${a.y} L ${outA} ${middleY} L ${outB} ${middleY} L ${outB} ${b.y} L ${b.x} ${b.y}`;
}


const sameWireEnd = (a, b) => Boolean(a && b && a.node === b.node && a.port === b.port);
const MAX_JOURNEY_FRAMES = 600;

// Every animated hop must be a directionally exact engine transmission
// over a declared link. Never infer a route from topology geometry.
export function packetJourneyFrames(project, result) {
  if (!project || !Array.isArray(project.links) || !result ||
      !result.request || !Array.isArray(result.request.steps)) {
    throw new Error('Ingen verifierbar ICMP-request med nätverkssteg.');
  }
  const links = new Map(project.links.map(link => [link.id, link]));
  const frames = [];
  const add = (wire, stage) => {
    if (!wire || typeof wire.linkId !== 'string' || !wire.from || !wire.to) {
      throw new Error('Motorns kabelspår saknar explicit identitet eller ändpunkter.');
    }
    const link = links.get(wire.linkId);
    if (!link || link.enabled !== true) {
      throw new Error('Motorns kabelspår hänvisar till en okänd eller avstängd kabel.');
    }
    const forward = sameWireEnd(link.a, wire.from) && sameWireEnd(link.b, wire.to);
    const reverse = sameWireEnd(link.b, wire.from) && sameWireEnd(link.a, wire.to);
    if (!forward && !reverse) {
      throw new Error('Motorns kabelspår matchar inte kabelns deklarerade portar.');
    }
    if (frames.length >= MAX_JOURNEY_FRAMES) {
      throw new Error('För många verkliga kabelöverföringar för denna uppspelning (max 600).');
    }
    frames.push({linkId: link.id, from: wire.from, to: wire.to, stage, reverse});
  };
  const appendTrace = (trace, label) => {
    if (!trace) return;
    if (!Array.isArray(trace.steps)) throw new Error('Motorns IPv4-spår saknar steg.');
    for (const step of trace.steps) {
      if (!step || !step.arp) throw new Error('Motorns IPv4-steg saknar ARP-resultat.');
      for (const [field, stage] of [
        ['requestTransmissions', 'ARP Request'],
        ['replyTransmissions', 'ARP Reply'],
      ]) {
        const wires = step.arp[field];
        if (!Array.isArray(wires)) throw new Error('Motorns ARP-spår är ofullständigt.');
        for (const wire of wires) add(wire, stage);
      }
      if (!Array.isArray(step.ipv4Transmissions)) {
        throw new Error('Motorns IPv4-transmissioner saknas.');
      }
      for (const wire of step.ipv4Transmissions) add(wire, label);
    }
  };
  appendTrace(result.request, 'ICMP Echo Request');
  appendTrace(result.reply, 'ICMP Echo Reply');
  if (result.icmpError?.trace) appendTrace(result.icmpError.trace, 'ICMP routerfel');
  return frames;
}

export class TopologyCanvas {
  constructor(svg, {onSelect, onPort, onMove, onEndMove, onScale}) {
    this.svg = svg;
    this.callbacks = {onSelect, onPort, onMove, onEndMove, onScale};
    this.view = {x: -30, y: -30, w: 1200, h: 740};
    // Full ELK layouts can be far wider than the former fixed 9000-unit zoom cap.
    this.zoomOutLimit = 9000;
    this.project = null;
    this.presentation = null;
    this.selected = null;
    this.pending = null;
    this.highlight = [];
    this.interaction = null;
    this.playback = null;
    this.documentationHover = null;
    this.setView();
    // On Linux/X11, middle-click requests PRIMARY selection, not the regular
    // Ctrl+C clipboard. Chromium can route that paste to the previously
    // focused input even when a middle-button SVG pan is in progress.
    // Suppress only clipboard insertion belonging to a canvas middle gesture;
    // ordinary Ctrl+V, context-menu paste, and middle paste outside the canvas
    // must remain usable.
    let middleGesture = false;
    let releaseMiddleGestureTimer = null;
    const releaseMiddleGesture = () => {
      if (releaseMiddleGestureTimer !== null) clearTimeout(releaseMiddleGestureTimer);
      // The OS/browser may dispatch auxclick/paste after pointerup. Keep the
      // guard until those synchronous default actions have completed.
      releaseMiddleGestureTimer = setTimeout(() => {
        middleGesture = false;
        releaseMiddleGestureTimer = null;
      }, 0);
    };
    const blockMiddleGesturePaste = event => {
      if (!middleGesture) return;
      if (event.type === 'beforeinput' && event.inputType !== 'insertFromPaste') return;
      event.preventDefault();
    };
    document.addEventListener('paste', blockMiddleGesturePaste, true);
    document.addEventListener('beforeinput', blockMiddleGesturePaste, true);
    document.addEventListener('auxclick', event => {
      if (middleGesture && event.button === 1) {
        event.preventDefault();
        releaseMiddleGesture();
      }
    }, true);
    // Middle drag pans even over ports/nodes/cables; no left-button panning.
    svg.addEventListener('pointerdown', event => {
      if (event.button !== 1) return;
      event.preventDefault();
      event.stopPropagation();
      if (this.interaction) return;
      if (releaseMiddleGestureTimer !== null) {
        clearTimeout(releaseMiddleGestureTimer);
        releaseMiddleGestureTimer = null;
      }
      middleGesture = true;
      // Prevent Linux PRIMARY selection from targeting an earlier From/To
      // field while moving the canvas. A blur does not modify its value.
      const focused = document.activeElement;
      if (focused instanceof HTMLElement &&
          (focused.matches('input,textarea,[contenteditable]') || focused.isContentEditable)) {
        focused.blur();
      }
      this.capture(event, {kind: 'pan', x: event.clientX, y: event.clientY, start: {...this.view}});
      svg.classList.add('middle-panning');
    }, true);
    svg.addEventListener('pointerdown', event => {
      if (event.button !== 0 || event.target !== svg) return;
      onSelect(null);
    });
    const updateNodeDrag = (current, event) => {
      const world = this.toWorld(event.clientX, event.clientY);
      const x = Math.round(current.nodeX + world.x - current.worldX);
      const y = Math.round(current.nodeY + world.y - current.worldY);
      if (x === current.lastX && y === current.lastY) return;
      // A refused move must not make the pointer state claim the node moved.
      if (onMove(current.id, x, y) === false) return;
      current.lastX = x;
      current.lastY = y;
      current.changed = true;
    };
    svg.addEventListener('pointermove', event => {
      const current = this.interaction;
      if (!current || event.pointerId !== current.pointerId) return;
      if (current.kind === 'pan') {
        const rect = svg.getBoundingClientRect();
        if (!rect.width || !rect.height) return;
        // An SVG preserveAspectRatio=meet view may letterbox after resize.
        // Both axes must use the SAME screen-to-world scale, not separate
        // width and height ratios that make middle-pan drift vertically.
        const worldPerPixel = Math.max(current.start.w / rect.width,
          current.start.h / rect.height);
        this.view.x = current.start.x - (event.clientX - current.x) * worldPerPixel;
        this.view.y = current.start.y - (event.clientY - current.y) * worldPerPixel;
        this.setView(rect);
      } else if (current.kind === 'node') {
        updateNodeDrag(current, event);
      }
    });
    const finish = event => {
      if (!this.interaction || this.interaction.pointerId !== event.pointerId) return;
      if (this.interaction.kind === 'node') {
        // Pointerup can be the first event at the terminal coordinates.
        // Do not lose that final step. A selection click is NOT a layout edit.
        if (event.type === 'pointerup') updateNodeDrag(this.interaction, event);
        if (this.interaction.changed) onEndMove();
      } else if (this.interaction.kind === 'pan') releaseMiddleGesture();
      svg.classList.remove('middle-panning');
      this.interaction = null;
      try { if (svg.hasPointerCapture(event.pointerId)) svg.releasePointerCapture(event.pointerId); } catch (_) { /* browser already released */ }
    };
    svg.addEventListener('pointerup', finish);
    svg.addEventListener('pointercancel', finish);
    svg.addEventListener('lostpointercapture', event => {
      if (this.interaction?.pointerId !== event.pointerId) return;
      const wasChangedNode = this.interaction.kind === 'node' && this.interaction.changed;
      if (this.interaction.kind === 'pan') releaseMiddleGesture();
      this.interaction = null;
      svg.classList.remove('middle-panning');
      if (wasChangedNode) onEndMove();
    });
    for (const name of ['mousedown', 'auxclick']) {
      svg.addEventListener(name, event => {
        if (event.button === 1) event.preventDefault();
      }, true);
    }
    svg.addEventListener('wheel', event => {
      event.preventDefault();
      this.zoom(event.deltaY < 0 ? 1.12 : 1 / 1.12, event.clientX, event.clientY);
    }, {passive: false});
  }

  capture(event, state) {
    // Pointer capture and complete redraws can suppress pointerleave on the
    // old SVG element; never carry a stale hover highlight into a drag.
    if(this.documentationHover)this.setDocumentationHover(null);
    this.interaction = {...state, pointerId: event.pointerId};
    this.svg.setPointerCapture(event.pointerId);
  }

  stopJourney({quiet = false} = {}) {
    if (!this.playback) return;
    const current = this.playback;
    this.playback = null;
    cancelAnimationFrame(current.raf);
    current.marker.remove();
    if (!quiet) current.onCancel();
  }

  // Schematic sequential replay of engine wire records: not measured timing.
  playJourney(frames, {onFrame, onDone, onCancel} = {}) {
    this.stopJourney();
    if (!Array.isArray(frames) || !frames.length) {
      onDone?.();
      return;
    }
    const paths = new Map([...this.svg.querySelectorAll('path.network-edge')]
      .map(path => [path.dataset.linkId, path]));
    const lengths = new Map();
    for (const frame of frames) {
      const path = paths.get(frame.linkId);
      if (!path) throw new Error('Ingen ritad, deklarerad kabel för en rapporterad överföring.');
      const length = path.getTotalLength();
      if (!Number.isFinite(length) || length <= 0) {
        throw new Error('Ogiltig kabelgeometri: kan inte spela upp överföringen.');
      }
      lengths.set(frame.linkId, length);
    }
    const marker = svgElement('circle', {r: 8, class: 'packet-marker', 'aria-hidden': 'true'});
    this.svg.appendChild(marker);
    const state = {marker, raf: null, onCancel: () => onCancel?.()};
    this.playback = state;
    const durationMs = 520;
    let index = 0, began = null, announced = -1;
    const tick = timestamp => {
      if (this.playback !== state) return;
      const frame = frames[index], path = paths.get(frame.linkId);
      if (began === null) began = timestamp;
      const fraction = Math.min(1, (timestamp - began) / durationMs);
      const length = lengths.get(frame.linkId);
      const point = path.getPointAtLength(length * (frame.reverse ? 1 - fraction : fraction));
      marker.setAttribute('cx', String(point.x));
      marker.setAttribute('cy', String(point.y));
      marker.setAttribute('data-link-id', frame.linkId);
      if (announced !== index) {
        announced = index;
        onFrame?.(frame, index, frames.length);
      }
      if (fraction >= 1) {
        index += 1;
        began = null;
        if (index >= frames.length) {
          this.stopJourney({quiet: true});
          onDone?.();
          return;
        }
      }
      state.raf = requestAnimationFrame(tick);
    };
    state.raf = requestAnimationFrame(tick);
  }

  toWorld(clientX, clientY, rect = this.svg.getBoundingClientRect()) {
    // getScreenCTM maps the SVG's actual user coordinates to screen pixels.
    // Unlike independent viewport ratios, this honors preserveAspectRatio,
    // letterboxing, scroll offsets, and CSS layout changes in Chromium/Firefox.
    const matrix = this.svg.getScreenCTM?.();
    if (matrix && typeof this.svg.createSVGPoint === 'function') {
      const p = this.svg.createSVGPoint();
      p.x = clientX; p.y = clientY;
      const result = p.matrixTransform(matrix.inverse());
      if (Number.isFinite(result.x) && Number.isFinite(result.y))
        return {x: result.x, y: result.y};
    }
    // The fallback is only for a temporarily detached/unmeasurable SVG.
    // preserveAspectRatio=meet still mandates equal scaling on both axes.
    const ratio = Math.max(this.view.w / Math.max(1, rect.width),
      this.view.h / Math.max(1, rect.height));
    const scaledW = this.view.w / ratio, scaledH = this.view.h / ratio;
    return {x:this.view.x+(clientX-rect.left-(rect.width-scaledW)/2)*ratio,
      y:this.view.y+(clientY-rect.top-(rect.height-scaledH)/2)*ratio};
  }

  setView(rect = this.svg.getBoundingClientRect()) {
    // A changed viewport invalidates a transient mouse hover highlight.
    if(this.documentationHover)this.setDocumentationHover(null);
    // Obtain the CSS viewport before touching viewBox; callers reuse their
    // pre-write rect to avoid redundant forced SVG layout measurements.
    this.svg.setAttribute('viewBox', `${this.view.x} ${this.view.y} ${this.view.w} ${this.view.h}`);
    this.callbacks.onScale(Math.round((rect.width || 900) / this.view.w * 100));
  }

  zoom(factor, x, y) {
    const rect = this.svg.getBoundingClientRect();
    const point = this.toWorld(x ?? (rect.left + this.svg.clientWidth / 2),
      y ?? (rect.top + this.svg.clientHeight / 2), rect);
    // Never jump from a fitted large topology to a 9000-unit viewport on the
    // first wheel event. Preserve the cursor anchor and allow some overview margin.
    const w = Math.max(160, Math.min(this.zoomOutLimit, this.view.w / factor));
    const h = this.view.h * w / this.view.w;
    const fx = (point.x - this.view.x) / this.view.w;
    const fy = (point.y - this.view.y) / this.view.h;
    this.view = {x: point.x - fx * w, y: point.y - fy * h, w, h};
    this.setView(rect);
  }

  fit() {
    const nodes = (this.presentation?.project || this.project)?.nodes || [];
    const rect = this.svg.getBoundingClientRect();
    const aspect = Math.max(.5, rect.width / Math.max(1, rect.height));
    if (!nodes.length) {
      this.view = {x: -30, y: -30, w: 1200, h: 1200 / aspect};
    } else {
      const minX = Math.min(...nodes.map(n => n.x)) - 95;
      const minY = Math.min(...nodes.map(n => n.y)) - 105;
      const maxX = Math.max(...nodes.map(n => n.x + nodeWidth(n))) + 95;
      const maxY = Math.max(...nodes.map(n => n.y + HEIGHT(n))) + 105;
      const w = Math.max(520, maxX - minX, (maxY - minY) * aspect);
      const h = w / aspect;
      const cx = (minX + maxX) / 2;
      const cy = (minY + maxY) / 2;
      this.view = {x: cx - w / 2, y: cy - h / 2, w, h};
    }
    // Reset the cap on every Fit, including when switching to a smaller project.
    // Do not retain a previous project's potentially enormous zoom-out limit.
    this.zoomOutLimit = Math.max(9000, this.view.w * 1.5);
    this.setView(rect);
  }

  setData(project, selected, pending, highlighted = [], presentation = null) {
    this.project = project;
    this.presentation = presentation;
    this.selected = selected;
    this.pending = pending;
    this.highlight = highlighted;
    this.render();
  }

  // Hover is a read-only visual lens. Only actual, declared relation IDs and
  // their exactly two virtual source endpoints can be highlighted. Passing
  // strokes near a node receive NO junction badge or inferred attachment.
  setDocumentationHover(hover = null) {
    this.documentationHover = hover;
    const project = this.presentation?.project || this.project;
    if (!project?.links?.some(link => link.documentationOnly)) return;
    let related = null;
    if (hover?.linkId) related = new Set([hover.linkId]);
    else if (hover?.nodeId) related = new Set(project.links.filter(link =>
      link.documentationOnly &&
      (link.a.node === hover.nodeId || link.b.node === hover.nodeId))
      .map(link => link.id));
    const links = this.svg.querySelectorAll('path.documentation-edge');
    for (const path of links) {
      const active = related?.has(path.dataset.linkId) || false;
      path.classList.toggle('documentation-hover-active',!!related && active);
      path.classList.toggle('documentation-hover-muted',!!related && !active);
    }
    for (const marker of this.svg.querySelectorAll('.documentation-junction')) {
      const active = related?.has(marker.dataset.documentationLinkId) || false;
      marker.classList.toggle('documentation-hover-active',!!related && active);
      marker.classList.toggle('documentation-hover-muted',!!related && !active);
    }
    for (const node of this.svg.querySelectorAll('g.documentation-node')) {
      const active = !!hover?.nodeId && node.dataset.nodeId === hover.nodeId ||
        !!hover?.linkId && project.links.some(link => link.id === hover.linkId &&
          (link.a.node === node.dataset.nodeId || link.b.node === node.dataset.nodeId));
      node.classList.toggle('documentation-hover-active',!!related && active);
    }
  }

  render() {
    this.stopJourney();
    const project = this.presentation?.project || this.project;
    if (!project) return;
    const {membersByZone, endpointAt, documentationPaths} = createRenderIndex(project);
    const highlightedIds = new Set(this.highlight);
    const documentedEnds = new Map();
    const docKey = (end) => JSON.stringify([end.node,end.port]);
    for (const link of project.links) if (link.documentationOnly) {
      if (documentedEnds.has(docKey(link.a)) || documentedEnds.has(docKey(link.b)))
        throw Error('Samma dokumentationskontakt används av flera olika relationer.');
      documentedEnds.set(docKey(link.a),link);
      documentedEnds.set(docKey(link.b),link);
    }
    const children = [];
    const zoneHeaders = []; // Draw AFTER documentation connections, BEFORE nodes.
    // Zones are derived from explicitly assigned membership. They are
    // presentation backgrounds, never physical nodes or inferred links.
    for (const zone of project.zones) {
      const members = membersByZone.get(zone.id) || [];
      if (!members.length) continue;
      const minX = Math.min(...members.map(n => n.x)) - 35;
      const maxX = Math.max(...members.map(n => n.x + nodeWidth(n))) + 35;
      const minY = Math.min(...members.map(n => n.y)) - 50;
      const maxY = Math.max(...members.map(n => n.y + HEIGHT(n))) + 30;
      const docZone=members.every(n=>n.documentationOnly);
      children.push(svgElement('rect', {x: minX, y: minY, width: maxX - minX, height: maxY - minY, rx: 15,
        class: 'zone-background'+(docZone?' documentation-zone':''), 'data-zone-id': zone.id}));
      if(docZone){
        zoneHeaders.push(svgElement('rect',{x:minX+1,y:minY+1,width:maxX-minX-2,
          height:34,rx:11,class:'documentation-zone-header'}));
      }
      const title=svgText({x: minX + 17, y: minY + 26, class: 'zone-label'},
        truncate(zone.label,docZone?38:35));
      if(docZone){
        zoneHeaders.push(title);
        zoneHeaders.push(svgText({x:maxX-15,y:minY+25,'text-anchor':'end',
          class:'documentation-zone-count'},String(members.length)+' noder'));
      }else children.push(title);
    }
    for (const link of project.links) {
      const a = endpointAt(link.a), b = endpointAt(link.b);
      const d = link.documentationOnly ? (documentationPaths[link.id]||route(a,b)) :
        (this.presentation?.paths?.[link.id] || route(a, b));
      const highlighted = highlightedIds.has(link.id);
      const selected = this.selected?.type === 'link' && this.selected.id === link.id;
      const p = svgElement('path', {d, class: `network-edge${link.documentationOnly ? ' documentation-edge' : ''}${link.enabled ? '' : ' offline'}${highlighted ? ' highlight' : ''}${selected ? ' selected' : ''}`,
        'data-link-id': link.id, 'data-from-node': link.a.node, 'data-from-port': link.a.port,
        'data-to-node': link.b.node, 'data-to-port': link.b.port});
      if(link.documentationOnly){
        const left=project.nodes.find(n=>n.id===link.a.node);
        const right=project.nodes.find(n=>n.id===link.b.node);
        const tip=svgElement('title');
        tip.textContent=(left?.label||link.a.node)+' → '+(right?.label||link.b.node)+
          ' · dokumenterat samband, fysiska INET-portar ej verifierade';
        p.append(tip);
      }
      children.push(p);
      const hit = svgElement('path', {d, class: 'edge-hit', 'data-link-hit': link.id});
      if (link.documentationOnly) {
        const title = svgElement('title');
        title.textContent = p.querySelector('title')?.textContent ||
          'Dokumenterat samband: '+link.a.node+' ↔ '+link.b.node;
        hit.append(title);
        hit.addEventListener('pointerenter', () =>
          this.setDocumentationHover({linkId:link.id}));
        hit.addEventListener('pointerleave', () => {
          if(this.documentationHover?.linkId===link.id)this.setDocumentationHover(null);
        });
      }
      hit.addEventListener('pointerdown', event => {
        if (event.button !== 0) return;
        event.stopPropagation();
        this.callbacks.onSelect({type: 'link', id: link.id});
      });
      children.push(hit);
    }
    // Titles remain above crossed wires, so no cable obscures a group name.
    children.push(...zoneHeaders);
    for (const node of project.nodes) {
      const group = svgElement('g', {class: `network-node${node.documentationOnly?' documentation-node':''}${this.selected?.type === 'node' && this.selected.id === node.id ? ' selected' : ''}`,
        transform: `translate(${node.x} ${node.y})`, 'data-node-id': node.id});
      group.append(svgElement('rect', {width: nodeWidth(node), height: HEIGHT(node), class: 'node-box'}));
      if(node.documentationOnly){
        group.append(svgElement('rect', {x: 10, y: 11, width: 31, height: 23, rx: 5, class: 'node-kind-badge'}));
        group.append(svgText({x: 25.5, y: 27, 'text-anchor': 'middle', class: 'node-badge-label'},
          {host: 'PC', switch: 'SW', router: 'RT', firewall: 'FW', server:'SV'}[node.kind] || '•'));
        group.append(svgText({x: 47, y: 27, class: 'node-title'}, truncate(node.label, 19)));
        group.append(svgText({x: 12, y: 52, class: 'node-kind'},
          truncate(node.id,25)+' · källa'));
        const tip=svgElement('title');
        tip.textContent=node.label+' ('+node.id+') · dokumenterad nod, ej verifierad INET-enhet';
        group.append(tip);
      }else{
        group.append(svgElement('rect', {x: 12, y: 13, width: 49, height: 24, rx: 6, class: 'node-kind-badge'}));
        group.append(svgText({x: 36.5, y: 29, 'text-anchor': 'middle', class: 'node-badge-label'},
          {host: 'PC', switch: 'SW', router: 'RTR', firewall: 'FW',server:'SRV'}[node.kind] || '?'));
        group.append(svgText({x: 72, y: 29, class: 'node-title'}, truncate(node.label, 16)));
        group.append(svgText({x: 14, y: 52, class: 'node-kind'}, node.id + ' · ' + node.kind.toUpperCase()));
        group.append(svgElement('line', {x1: 12, y1: 59, x2: WIDTH - 12, y2: 59, class: 'node-separator'}));
      }
      for (let i = 0; i < node.ports.length; i++) {
        const port = node.ports[i];
        const pt = endpointAt({node: node.id, port: port.id});
        const px = pt.x - node.x, py = pt.y - node.y;
        if (!port.documentationVirtual) group.append(svgText({
          x: pt.side === 'right' ? WIDTH - 15 : 15, y: py + 4,
          class: `node-port${port.enabled ? '' : ' offline'}`,
          'text-anchor': pt.side === 'right' ? 'end' : 'start'}, truncate(port.name, 23)));
        if (port.documentationVirtual) {
          // A branch exists ONLY for the declared relation to this exact
          // virtual port. The marker is drawn *inside* the device, with a
          // perpendicular lead from the border: unlike a wire travelling
          // alongside the box, this is an unambiguous node termination.
          const link=documentedEnds.get(docKey({node:node.id,port:port.id}));
          if(!link)throw Error('Dokumentationsport saknar verifierad källrelation.');
          const innerX=px+(pt.side==='left'?11:pt.side==='right'?-11:0);
          const innerY=py+(pt.side==='top'?11:pt.side==='bottom'?-11:0);
          const lead=svgElement('line',{
            x1:px,y1:py,x2:innerX,y2:innerY,
            class:'documentation-junction-lead documentation-junction',
            'data-documentation-link-id':link.id,'data-junction-node':node.id,
            'data-junction-port':port.id,'pointer-events':'none'});
          const socket=svgElement('circle',{
            cx:innerX,cy:innerY,r:4,
            class:'documentation-junction-socket documentation-junction',
            'data-documentation-link-id':link.id,'data-junction-node':node.id,
            'data-junction-port':port.id,'pointer-events':'none'});
          group.append(lead,socket);
        }
        const dot = svgElement('circle', {cx: px, cy: py,
          r: port.documentationVirtual ? 4.25 : 6,
          class: `port-dot${port.documentationVirtual ? ' documentation-port' : ''}${port.enabled ? '' : ' offline'}${this.pending?.node === node.id && this.pending?.port === port.id ? ' pending' : ''}`,
          'data-port-node': node.id, 'data-port-id': port.id});
        if(port.documentationVirtual){
          const link=documentedEnds.get(docKey({node:node.id,port:port.id}));
          dot.classList.add('documentation-junction');
          dot.setAttribute('data-documentation-link-id',link.id);
          dot.setAttribute('data-junction-node',node.id);
          dot.setAttribute('data-junction-port',port.id);
          dot.setAttribute('aria-label','Dokumenterad anslutning: '+link.id+
            ' – fysisk INET-port är inte verifierad');
          dot.setAttribute('pointer-events','none');
        }
        dot.addEventListener('pointerdown', event => {
          if (event.button !== 0) return;
          event.stopPropagation();
          if (this.presentation?.preview) return;
        this.callbacks.onPort({node: node.id, port: port.id});
        });
        group.append(dot);
      }
      if (node.documentationOnly) {
        group.addEventListener('pointerenter', () =>
          this.setDocumentationHover({nodeId:node.id}));
        group.addEventListener('pointerleave', () => {
          if(this.documentationHover?.nodeId===node.id)this.setDocumentationHover(null);
        });
      }
      group.addEventListener('pointerdown', event => {
        if (event.button !== 0) return;
        event.stopPropagation();
        if (this.presentation?.preview) return;
        const pt = this.toWorld(event.clientX, event.clientY);
        this.capture(event, {kind: 'node', id: node.id, worldX: pt.x, worldY: pt.y,
          nodeX: node.x, nodeY: node.y, lastX: node.x, lastY: node.y,
          changed: false});
        this.callbacks.onSelect({type: 'node', id: node.id});
      });
      children.push(group);
    }
    // Assemble in detached DOM, then replace the SVG tree in a single call.
    // This preserves element order, selectors, hit targets and packet paths.
    const fragment = document.createDocumentFragment();
    for (const child of children) fragment.appendChild(child);
    // Render replaces the hovered element itself; relying on its old
    // pointerleave would leave unrelated links incorrectly faded after drag.
    this.documentationHover = null;
    this.svg.replaceChildren(fragment);
  }
}
