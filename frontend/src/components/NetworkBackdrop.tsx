import { useEffect, useRef } from "react";

/**
 * Decorative network backdrop shared by the landing page and the dashboard.
 *
 * A seeded, procedurally generated graph (NOT the campus dataset and NOT simulation output). In "live" mode a compromise
 * starts at one node and spreads hop by hop along links, some nodes are defended and stop it, then the network recovers
 * and a new run starts. "still" mode draws one quiet frame (used behind the dashboard). Reduced-motion users get "still".
 *
 * With `interactive` (landing page, live mode only) the pointer probes the network: nearby nodes lean toward it and
 * brighten, the nearest node under the pointer shows its links and neighbours, and clicking it starts a new spread there.
 */
type Mode = "live" | "still";
type Node = { x: number; y: number; r: number; state: 0 | 1 | 2 | 3; t: number }; // 0 healthy, 1 compromised, 2 defended, 3 exposed

const COLORS = {
  edge: "rgba(148, 170, 205, 0.16)",
  hit: "#e5534b",
  exposed: "#e2a336",
  defended: "#4cb782",
  probe: "143, 191, 240", // rgb triple, alpha applied per use
};
const STATE_LABEL = ["healthy", "compromised", "defended", "exposed"];
const REACH = 150; // px radius in which nodes react to the pointer
const PICK = 24; // px radius for picking the hovered node

function rng(seed: number) {
  let s = seed >>> 0;
  return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 4294967296);
}

function build(w: number, h: number, seed: number) {
  const rand = rng(seed);
  const gap = Math.max(70, Math.min(110, Math.sqrt((w * h) / 90)));
  const nodes: Node[] = [];
  for (let y = gap * 0.5; y < h + gap * 0.5; y += gap * 0.86)
    for (let x = gap * 0.5; x < w + gap * 0.5; x += gap)
      if (rand() > 0.18) nodes.push({ x: x + (rand() - 0.5) * gap * 0.8, y: y + (rand() - 0.5) * gap * 0.7, r: rand() > 0.88 ? 3 : 1.8, state: 0, t: 0 });
  const adj: number[][] = nodes.map(() => []);
  const edges: [number, number][] = [];
  nodes.forEach((a, i) => {
    const near = nodes.map((b, j) => [j, (a.x - b.x) ** 2 + (a.y - b.y) ** 2] as const).filter(([j]) => j !== i).sort((p, q) => p[1] - q[1]).slice(0, 2 + (rand() > 0.6 ? 1 : 0));
    for (const [j, d] of near) if (d < (gap * 1.7) ** 2 && !adj[i].includes(j)) { adj[i].push(j); adj[j].push(i); edges.push([i, j]); }
  });
  return { nodes, edges, adj, rand };
}

export default function NetworkBackdrop({ mode = "live", className, interactive = false }: { mode?: Mode; className?: string; interactive?: boolean }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const cv = ref.current!;
    const ctx = cv.getContext("2d")!;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const live = mode === "live" && !reduce;
    const probe = interactive && live;
    let g = build(1, 1, 7), raf = 0, last = 0, w = 0, h = 0;
    let frontier: number[] = [], active: { a: number; b: number; p: number }[] = [], phase = 0, phaseAt = 0;
    let mouse: { x: number; y: number } | null = null, hover = -1;
    let px: Float32Array = new Float32Array(0), py: Float32Array = new Float32Array(0), near: Float32Array = new Float32Array(0);

    const resize = () => {
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      w = cv.clientWidth; h = cv.clientHeight;
      cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      g = build(w, h, 7);
      px = new Float32Array(g.nodes.length); py = new Float32Array(g.nodes.length); near = new Float32Array(g.nodes.length);
      start(0);
      if (!live) { freeze(); draw(0); }
    };
    const start = (now: number, from?: number) => {
      g.nodes.forEach((n) => { n.state = 0; n.t = 0; });
      g.nodes.forEach((n, i) => { if (i !== from && g.rand() < 0.07) n.state = 2; });
      let seed = from;
      if (seed === undefined) {
        const healthy = g.nodes.map((n, i) => [n, i] as const).filter(([n]) => n.state === 0 && n.x > w * 0.45);
        seed = (healthy[Math.floor(g.rand() * healthy.length)] ?? [null, 0])[1];
      }
      g.nodes[seed].state = 1; g.nodes[seed].t = now;
      frontier = [seed]; active = []; phase = 0; phaseAt = now;
    };
    const step = (now: number) => {
      const next: number[] = [];
      for (const i of frontier) for (const j of g.adj[i]) {
        const n = g.nodes[j];
        if (n.state === 0 && g.rand() < 0.55) { n.state = 3; n.t = now; active.push({ a: i, b: j, p: 0 }); next.push(j); }
      }
      frontier = next;
    };
    const freeze = () => { for (let k = 0; k < 4; k++) { step(0); g.nodes.forEach((n) => { if (n.state === 3) n.state = 1; }); } active = []; };

    /** Pointer influence: displaced draw positions, a 0..1 proximity per node, and the hovered node. */
    const layout = () => {
      hover = -1;
      let best = PICK * PICK;
      g.nodes.forEach((n, i) => {
        px[i] = n.x; py[i] = n.y; near[i] = 0;
        if (!mouse) return;
        const dx = mouse.x - n.x, dy = mouse.y - n.y, d2 = dx * dx + dy * dy;
        if (d2 < best) { best = d2; hover = i; }
        if (d2 < REACH * REACH) {
          const d = Math.sqrt(d2), f = 1 - d / REACH, pull = f * f * 12;
          near[i] = f;
          if (d > 0.5) { px[i] += (dx / d) * Math.min(pull, d * 0.5); py[i] += (dy / d) * Math.min(pull, d * 0.5); }
        }
      });
      if (probe) cv.parentElement!.style.cursor = hover >= 0 ? "pointer" : "";
    };

    const draw = (now: number) => {
      layout();
      ctx.clearRect(0, 0, w, h);
      ctx.lineWidth = 1;
      ctx.strokeStyle = COLORS.edge;
      ctx.beginPath();
      for (const [a, b] of g.edges) { ctx.moveTo(px[a], py[a]); ctx.lineTo(px[b], py[b]); }
      ctx.stroke();
      // compromised links: solid red; links currently being traversed draw progressively
      ctx.strokeStyle = "rgba(229, 83, 75, 0.7)"; ctx.lineWidth = 1.4;
      ctx.beginPath();
      for (const [a, b] of g.edges) if (g.nodes[a].state === 1 && g.nodes[b].state === 1) { ctx.moveTo(px[a], py[a]); ctx.lineTo(px[b], py[b]); }
      for (const e of active) { ctx.moveTo(px[e.a], py[e.a]); ctx.lineTo(px[e.a] + (px[e.b] - px[e.a]) * e.p, py[e.a] + (py[e.b] - py[e.a]) * e.p); }
      ctx.stroke();

      if (mouse) {
        // faint probe lines from the pointer to nearby nodes
        ctx.lineWidth = 1;
        g.nodes.forEach((_, i) => {
          if (near[i] < 0.25 || i === hover) return;
          ctx.strokeStyle = `rgba(${COLORS.probe}, ${(near[i] * 0.22).toFixed(3)})`;
          ctx.beginPath(); ctx.moveTo(mouse!.x, mouse!.y); ctx.lineTo(px[i], py[i]); ctx.stroke();
        });
      }
      if (hover >= 0) {
        // the hovered node's links and neighbours
        ctx.strokeStyle = `rgba(${COLORS.probe}, 0.75)`; ctx.lineWidth = 1.5;
        ctx.beginPath();
        for (const j of g.adj[hover]) { ctx.moveTo(px[hover], py[hover]); ctx.lineTo(px[j], py[j]); }
        ctx.stroke();
        ctx.lineWidth = 1;
        for (const j of g.adj[hover]) { ctx.strokeStyle = `rgba(${COLORS.probe}, 0.6)`; ctx.beginPath(); ctx.arc(px[j], py[j], g.nodes[j].r + 4, 0, Math.PI * 2); ctx.stroke(); }
      }

      g.nodes.forEach((n, i) => {
        const f = near[i];
        ctx.fillStyle = n.state === 1 ? COLORS.hit : n.state === 3 ? COLORS.exposed : n.state === 2 ? COLORS.defended : `rgba(170, 190, 225, ${(0.55 + 0.45 * f).toFixed(3)})`;
        const base = n.state === 1 || n.state === 3 ? n.r + 1.6 : n.state ? n.r + 1 : n.r;
        ctx.beginPath(); ctx.arc(px[i], py[i], base + f * 1.4, 0, Math.PI * 2); ctx.fill();
        if (n.state === 2) { ctx.strokeStyle = "rgba(76, 183, 130, 0.45)"; ctx.beginPath(); ctx.arc(px[i], py[i], n.r + 5, 0, Math.PI * 2); ctx.stroke(); }
      });

      if (hover >= 0) {
        const n = g.nodes[hover], x = px[hover], y = py[hover];
        const pulse = 9 + Math.sin(now / 220) * 1.5;
        ctx.strokeStyle = `rgba(${COLORS.probe}, 0.9)`; ctx.lineWidth = 1.2;
        ctx.beginPath(); ctx.arc(x, y, n.r + pulse, 0, Math.PI * 2); ctx.stroke();
        const label = `${STATE_LABEL[n.state]} · ${g.adj[hover].length} links · ${n.state === 2 ? "blocks spread" : n.state === 0 ? "click to compromise" : "click to restart here"}`;
        ctx.font = "500 11px 'Geist Mono Variable', ui-monospace, monospace";
        const tw = ctx.measureText(label).width;
        let lx = x + 16, ly = y - 14;
        if (lx + tw + 16 > w) lx = x - tw - 28;
        if (ly < 20) ly = y + 26;
        ctx.fillStyle = "rgba(8, 16, 30, 0.88)";
        ctx.beginPath(); ctx.roundRect(lx - 8, ly - 13, tw + 16, 22, 4); ctx.fill();
        ctx.strokeStyle = `rgba(${COLORS.probe}, 0.35)`; ctx.stroke();
        ctx.fillStyle = "#e6edf7"; ctx.fillText(label, lx, ly + 2);
      }
    };

    const loop = (now: number) => {
      raf = requestAnimationFrame(loop);
      if (now - last < 33) return; // ~30 fps is plenty for a backdrop
      last = now;
      for (const e of active) e.p = Math.min(1, e.p + 0.06);
      active = active.filter((e) => { if (e.p >= 1) { g.nodes[e.b].state = 1; return false; } return true; });
      if (phase === 0 && now - phaseAt > 650) { step(now); phaseAt = now; if (!frontier.length && !active.length) phase = 1; }
      if (phase === 1 && now - phaseAt > 3200) start(now);
      draw(now);
    };

    // The canvas sits under the hero and header, so listen on the window and map into canvas coordinates.
    const onMove = (e: PointerEvent) => { const r = cv.getBoundingClientRect(); mouse = { x: e.clientX - r.left, y: e.clientY - r.top }; };
    const onLeave = (e: PointerEvent) => { if (!e.relatedTarget) { mouse = null; hover = -1; cv.parentElement!.style.cursor = ""; } };
    const onClick = (e: MouseEvent) => {
      if ((e.target as Element | null)?.closest("a, button, input, select, textarea")) return;
      if (hover >= 0 && g.nodes[hover].state !== 2) start(performance.now(), hover);
    };

    resize();
    const ro = new ResizeObserver(resize); ro.observe(cv);
    const vis = () => { cancelAnimationFrame(raf); if (live && !document.hidden) raf = requestAnimationFrame(loop); };
    document.addEventListener("visibilitychange", vis);
    if (probe) { window.addEventListener("pointermove", onMove); window.addEventListener("pointerout", onLeave); window.addEventListener("click", onClick); }
    vis();
    return () => {
      cancelAnimationFrame(raf); ro.disconnect(); document.removeEventListener("visibilitychange", vis);
      window.removeEventListener("pointermove", onMove); window.removeEventListener("pointerout", onLeave); window.removeEventListener("click", onClick);
      if (cv.parentElement) cv.parentElement.style.cursor = "";
    };
  }, [mode, interactive]);
  return <canvas ref={ref} className={className} aria-hidden="true" />;
}
