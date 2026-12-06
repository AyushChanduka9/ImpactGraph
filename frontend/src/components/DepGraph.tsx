import cytoscape from "cytoscape";
import { useEffect, useRef } from "react";
import { INK } from "../theme";
import type { SbomRecord } from "../api/types";

/** Dependency tree of one imported SBOM (application -> direct -> transitive), drawn from the backend's normalized record. */
export default function DepGraph({ rec, height = 420 }: { rec: SbomRecord; height?: number }) {
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!box.current) return;
    const n = rec.normalized;
    const label = (k: string) => { const c = n.components.find((x) => x.key === k); return c ? `${c.name}@${c.version}` : k; };
    const els: cytoscape.ElementDefinition[] = [{ data: { id: "@root", label: n.application_name ?? rec.application_id ?? "application", kind: "app" } }];
    for (const c of n.components) els.push({ data: { id: c.key, label: `${c.name}@${c.version}`, kind: c.vulnerabilities.length ? "vuln" : c.scope, scope: c.scope } });
    for (const e of n.edges) els.push({ data: { id: `${e.source}>${e.target}`, source: e.source, target: e.target, scope: e.scope } });
    void label;
    const cy = cytoscape({ container: box.current, elements: els, layout: { name: "breadthfirst", roots: "#\\@root", directed: true, spacingFactor: 1.05, padding: 20 } as any, wheelSensitivity: 0.3,
      style: [
        { selector: "node", style: { label: "data(label)", "font-size": 9, color: INK.text, "text-valign": "bottom", "text-margin-y": 3, "background-color": "#8bad42", width: 14, height: 14, "min-zoomed-font-size": 6, shape: "hexagon", "text-outline-width": 2, "text-outline-color": INK.canvas } },
        { selector: "node[kind='app']", style: { "background-color": "#8864c0", shape: "round-rectangle", width: 30, height: 22, "font-size": 11 } },
        { selector: "node[kind='direct']", style: { "background-color": INK.ok, width: 18, height: 18 } },
        { selector: "node[kind='transitive']", style: { "background-color": "#8bad42" } },
        { selector: "node[kind='unattached']", style: { "background-color": INK.safe, "border-style": "dashed", "border-width": 1, "border-color": INK.axis } },
        { selector: "node[kind='vuln']", style: { "background-color": INK.warn, "border-width": 2, "border-color": INK.danger } },
        { selector: "edge", style: { width: 1, "line-color": INK.axis, "target-arrow-color": INK.axis, "target-arrow-shape": "triangle", "curve-style": "bezier", "arrow-scale": 0.6, opacity: 0.7 } },
        { selector: "edge[scope='direct']", style: { "line-color": INK.ok, "target-arrow-color": INK.ok, width: 1.6, opacity: 1 } },
      ] });
    return () => cy.destroy();
  }, [rec]);
  return <div ref={box} className="cy" style={{ height }} />;
}
