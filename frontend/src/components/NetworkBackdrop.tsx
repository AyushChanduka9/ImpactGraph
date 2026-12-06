import { useEffect, useRef } from "react";

/**
 * Decorative network backdrop shared by the landing page and the dashboard.
 *
 * A seeded, procedurally generated graph (NOT the campus dataset and NOT simulation output). In "live" mode a compromise
 * starts at one node and spreads hop by hop along links, some nodes are defended and stop it, then the network recovers
 * and a new run starts. "still" mode draws one quiet frame (used behind the dashboard). Reduced-motion users get "still".
 */
type Mode = "live" | "still";
type Node = { x: number; y: number; r: number; state: 0 | 1 | 2 | 3; t: number }; // 0 healthy, 1 compromised, 2 defended, 3 exposed

const COLORS = {
  edge: "rgba(148, 170, 205, 0.16)",
  node: "rgba(170, 190, 225, 0.55)",
  hit: "#e5534b",
  exposed: "#e2a336",
  defended: "#4cb782",
};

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

export default function NetworkBackdrop({ mode = "live", className }: { mode?: Mode; className?: string }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const cv = ref.current!;
    const ctx = cv.getContext("2d")!;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const live = mode === "live" && !reduce;
    let g = build(1, 1, 7), raf = 0, last = 0, w = 0, h = 0;
    let frontier: number[] = [], active: { a: number; b: number; p: number }[] = [], phase = 0, phaseAt = 0;

    const resize = () => {
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      w = cv.clientWidth; h = cv.clientHeight;
      cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      g = build(w, h, 7);
      start(0);
      if (!live) { freeze(); draw(); }
    };
    const start = (now: number) => {
      g.nodes.forEach((n) => { n.state = 0; n.t = 0; });
      g.nodes.forEach((n) => { if (g.rand() < 0.07) n.state = 2; });
      const healthy = g.nodes.map((n, i) => [n, i] as const).filter(([n]) => n.state === 0 && n.x > w * 0.45);
      const seed = (healthy[Math.floor(g.rand() * healthy.length)] ?? [null, 0])[1];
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

    const draw = () => {
      ctx.clearRect(0, 0, w, h);
      ctx.lineWidth = 1;
      ctx.strokeStyle = COLORS.edge;
      ctx.beginPath();
      for (const [a, b] of g.edges) { ctx.moveTo(g.nodes[a].x, g.nodes[a].y); ctx.lineTo(g.nodes[b].x, g.nodes[b].y); }
      ctx.stroke();
      // compromised links: solid red; links currently being traversed draw progressively
      ctx.strokeStyle = "rgba(229, 83, 75, 0.7)"; ctx.lineWidth = 1.4;
      ctx.beginPath();
      for (const [a, b] of g.edges) {
        const A = g.nodes[a], B = g.nodes[b];
        if (A.state === 1 && B.state === 1) { ctx.moveTo(A.x, A.y); ctx.lineTo(B.x, B.y); }
      }
      for (const e of active) { const A = g.nodes[e.a], B = g.nodes[e.b]; ctx.moveTo(A.x, A.y); ctx.lineTo(A.x + (B.x - A.x) * e.p, A.y + (B.y - A.y) * e.p); }
      ctx.stroke();
      for (const n of g.nodes) {
        ctx.fillStyle = n.state === 1 ? COLORS.hit : n.state === 3 ? COLORS.exposed : n.state === 2 ? COLORS.defended : COLORS.node;
        ctx.beginPath(); ctx.arc(n.x, n.y, n.state === 1 || n.state === 3 ? n.r + 1.6 : n.state ? n.r + 1 : n.r, 0, Math.PI * 2); ctx.fill();
        if (n.state === 2) { ctx.strokeStyle = "rgba(76, 183, 130, 0.45)"; ctx.beginPath(); ctx.arc(n.x, n.y, n.r + 5, 0, Math.PI * 2); ctx.stroke(); }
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
      draw();
    };

    resize();
    const ro = new ResizeObserver(resize); ro.observe(cv);
    const vis = () => { cancelAnimationFrame(raf); if (live && !document.hidden) raf = requestAnimationFrame(loop); };
    document.addEventListener("visibilitychange", vis);
    vis();
    return () => { cancelAnimationFrame(raf); ro.disconnect(); document.removeEventListener("visibilitychange", vis); };
  }, [mode]);
  return <canvas ref={ref} className={className} aria-hidden="true" />;
}
