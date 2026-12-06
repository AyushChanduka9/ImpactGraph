import cytoscape, { Core } from "cytoscape";
import { forwardRef, useEffect, useImperativeHandle, useMemo, useRef, useState } from "react";
import type { GraphData } from "../api/types";
import { CY_STYLE, EDGE_STYLE, NODE_COLOR, NODE_SHAPE, heat } from "./graphStyle";
import { EXTERNAL_TYPES } from "./ui";
import { INK } from "../theme";

export type Selection = { kind: "node" | "edge"; id: string } | null;

export interface GraphViewProps {
  data: GraphData;
  visibleTypes?: Set<string>; visibleZones?: Set<string>; visibleEdgeTypes?: Set<string>; onlyIds?: Set<string>;
  /** per-node overlay: class list and optional heat probability */
  overlay?: Record<string, { cls?: string[]; p?: number }>;
  edgeClass?: Record<string, string[]>; edgeWidth?: Record<string, number>;
  searchHits?: Set<string>; importedIds?: Set<string>; dimOthers?: boolean;
  selected?: Selection; onSelect?: (s: Selection) => void; fitToken?: number; showEdges?: boolean; height?: number | string;
}
export interface GraphHandle { fit: () => void; focus: (id: string) => void; png: () => string | undefined }

/** Zone-grouped preset layout: each zone is a compound node; members are placed on a grid inside it, zones are shelf-packed.
 *  The shelf width is chosen so the overall drawing has roughly the container's aspect ratio (readable at fit zoom). */
function layout(data: GraphData, aspect: number): Record<string, { x: number; y: number }> {
  const byZone = new Map<string, string[]>();
  for (const n of data.nodes) { if (!byZone.has(n.zone)) byZone.set(n.zone, []); byZone.get(n.zone)!.push(n.id); }
  const CW = 118, CH = 78, PAD = 46, GAP = 40;
  const zones = data.zones.map((z) => {
    const ids = (byZone.get(z.id) ?? []).sort();
    const cols = Math.max(2, Math.ceil(Math.sqrt(ids.length * 1.6))), rows = Math.ceil(ids.length / cols);
    return { ids, cols, w: cols * CW + PAD, h: rows * CH + PAD + 12 };
  }).filter((z) => z.ids.length);
  const pack = (maxw: number) => {
    let x = 0, y = 0, rowH = 0, W = 0;
    const at: { x: number; y: number }[] = [];
    for (const z of zones) {
      if (x + z.w > maxw && x > 0) { x = 0; y += rowH + 50; rowH = 0; }
      at.push({ x, y }); x += z.w + GAP; W = Math.max(W, x - GAP); rowH = Math.max(rowH, z.h);
    }
    return { at, W, H: y + rowH };
  };
  let best = pack(1500), bestScore = Infinity;
  for (let mw = 500; mw <= 6000; mw += 100) {
    const p = pack(mw);
    const score = Math.abs(Math.log(p.W / p.H / aspect)) + 0.0000005 * p.W * p.H;
    if (score < bestScore) { bestScore = score; best = p; }
  }
  const pos: Record<string, { x: number; y: number }> = {};
  zones.forEach((z, i) => z.ids.forEach((id, j) => {
    pos[id] = { x: best.at[i].x + PAD / 2 + (j % z.cols) * CW + CW / 2, y: best.at[i].y + PAD / 2 + 12 + Math.floor(j / z.cols) * CH + CH / 2 };
  }));
  return pos;
}

const GraphView = forwardRef<GraphHandle, GraphViewProps>(function GraphView(props, ref) {
  const { data } = props;
  const box = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core>();
  const allRef = useRef<cytoscape.Collection>();
  const [visTick, setVisTick] = useState(0);
  const cb = useRef(props); cb.current = props;
  const [aspect, setAspect] = useState(1.7);
  useEffect(() => { const b = box.current; if (b && b.clientHeight) setAspect(Math.min(3, Math.max(0.8, b.clientWidth / b.clientHeight))); }, [data]);
  const positions = useMemo(() => layout(data, aspect), [data, aspect]);

  useImperativeHandle(ref, () => ({
    fit: () => cyRef.current?.fit(undefined, 30),
    focus: (id) => { const cy = cyRef.current; if (!cy) return; const n = cy.getElementById(id); if (n.nonempty()) { cy.animate({ center: { eles: n }, zoom: Math.max(cy.zoom(), 1.1) }, { duration: 250 }); } },
    png: () => cyRef.current?.png({ full: true, scale: 1.5, bg: INK.canvas }),
  }));

  // build elements when the graph data changes
  useEffect(() => {
    if (!box.current) return;
    const zoneNames = new Map(data.zones.map((z) => [z.id, z]));
    const els: cytoscape.ElementDefinition[] = [];
    const usedZones = new Set(data.nodes.map((n) => n.zone));
    for (const z of data.zones) if (usedZones.has(z.id)) els.push({ data: { id: `zone:${z.id}`, label: z.name, isZone: true, zkind: z.kind } });
    for (const n of data.nodes) {
      els.push({ data: { id: n.id, parent: `zone:${n.zone}`, label: n.name, type: n.type, zone: n.zone, crit: n.criticality, ext: EXTERNAL_TYPES.has(n.type) || !n.synthetic,
        color: NODE_COLOR[n.type] ?? "#888", shape: NODE_SHAPE[n.type] ?? "ellipse", p: 0, heatColor: heat(0) }, position: positions[n.id] });
    }
    for (const e of data.edges) {
      const st = EDGE_STYLE[e.type];
      els.push({ data: { id: e.id, source: e.source, target: e.target, type: e.type, color: st.color, line: st.line, arrow: st.arrow, w: st.width, tw: 3 } });
    }
    cyRef.current?.destroy();
    const cy = cytoscape({ container: box.current, elements: els, style: CY_STYLE, layout: { name: "preset" }, wheelSensitivity: 0.3, minZoom: 0.08, maxZoom: 3, boxSelectionEnabled: false });
    cyRef.current = cy;
    allRef.current = cy.elements();
    cy.on("tap", "node[!isZone]", (ev) => cb.current.onSelect?.({ kind: "node", id: ev.target.id() }));
    cy.on("tap", "edge", (ev) => cb.current.onSelect?.({ kind: "edge", id: ev.target.id() }));
    cy.on("tap", (ev) => { if (ev.target === cy) cb.current.onSelect?.(null); });
    void zoneNames;
    cy.fit(undefined, 30);
    // keep the canvas correct when the container is resized (layout reflow, window resize)
    let t: number | undefined;
    const ro = new ResizeObserver(() => { window.clearTimeout(t); t = window.setTimeout(() => { cy.resize(); cy.fit(undefined, 30); }, 120); });
    ro.observe(box.current);
    return () => { ro.disconnect(); window.clearTimeout(t); cy.destroy(); cyRef.current = undefined; allRef.current = undefined; };
  }, [data, positions]);

  // visibility filters: hidden elements are removed from the cytoscape instance (and restored later) instead of styled
  // display:none, which avoids a cytoscape bezier-edge crash when parallel edges have hidden endpoints.
  const { visibleTypes, visibleZones, visibleEdgeTypes, onlyIds, showEdges = true } = props;
  useEffect(() => {
    const cy = cyRef.current, all = allRef.current; if (!cy || !all) return;
    const keepNode = new Set<string>();
    all.nodes("[!isZone]").forEach((n) => {
      if ((!visibleTypes || visibleTypes.has(n.data("type"))) && (!visibleZones || visibleZones.has(n.data("zone"))) && (!onlyIds || onlyIds.has(n.id()))) keepNode.add(n.id());
    });
    cy.batch(() => {
      all.nodes("[?isZone]").restore();
      all.nodes("[!isZone]").forEach((n) => { if (keepNode.has(n.id())) n.restore(); else n.remove(); });
      all.edges().forEach((e) => {
        const keep = showEdges && (!visibleEdgeTypes || visibleEdgeTypes.has(e.data("type"))) && keepNode.has(e.data("source")) && keepNode.has(e.data("target"));
        if (keep) e.restore(); else e.remove();
      });
      all.nodes("[?isZone]").forEach((z) => { if (z.children().empty()) z.remove(); });
    });
    setVisTick((t) => t + 1);
  }, [visibleTypes, visibleZones, visibleEdgeTypes, onlyIds, showEdges, data]);

  // overlays (simulation / sbom / search)
  const { overlay, edgeClass, edgeWidth, searchHits, importedIds, dimOthers, selected } = props;
  useEffect(() => {
    const cy = cyRef.current; if (!cy) return;
    const ALL = "comp exposed safe entry pathnode heat dim";
    cy.batch(() => {
      cy.nodes("[!isZone]").forEach((n) => {
        n.removeClass(ALL + " search imported");
        const o = overlay?.[n.id()];
        if (o?.cls) n.addClass(o.cls.join(" "));
        if (o?.p !== undefined) { n.data("p", o.p); n.data("heatColor", heat(o.p)); }
        if (searchHits?.has(n.id())) n.addClass("search");
        if (importedIds?.has(n.id())) n.addClass("imported");
      });
      cy.edges().forEach((e) => {
        e.removeClass("pathedge trav stepedge dim");
        const c = edgeClass?.[e.id()]; if (c) e.addClass(c.join(" "));
        const w = edgeWidth?.[e.id()]; if (w !== undefined) e.data("tw", w);
      });
      if (dimOthers) {
        cy.edges().forEach((e) => { if (!e.hasClass("pathedge") && !e.hasClass("trav") && !e.hasClass("stepedge")) e.addClass("dim"); });
      }
    });
  }, [overlay, edgeClass, edgeWidth, searchHits, importedIds, dimOthers, data, visTick]);

  // selection highlight (neighbourhood) + cytoscape selection state
  useEffect(() => {
    const cy = cyRef.current; if (!cy) return;
    cy.elements().removeClass("nbr").unselect();
    if (!selected) return;
    const el = cy.getElementById(selected.id);
    if (el.empty()) return;
    el.select();
    if (selected.kind === "node") el.connectedEdges().addClass("nbr").connectedNodes().addClass("nbr");
    else el.connectedNodes().addClass("nbr");
  }, [selected, data, visTick]);

  useEffect(() => { cyRef.current?.fit(undefined, 30); }, [props.fitToken]);

  return <div ref={box} className="cy" style={{ height: props.height ?? 640 }} />;
});
export default GraphView;
