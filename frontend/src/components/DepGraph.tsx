import cytoscape from "cytoscape";
import { useEffect, useRef } from "react";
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
        { selector: "node", style: { label: "data(label)", "font-size": 9, color: "#c9d3e0", "text-valign": "bottom", "text-margin-y": 3, "background-color": "#c6e36a", width: 14, height: 14, "min-zoomed-font-size": 6, shape: "hexagon", "text-outline-width": 2, "text-outline-color": "#090d12" } },
        { selector: "node[kind='app']", style: { "background-color": "#b58cff", shape: "round-rectangle", width: 30, height: 22, "font-size": 11 } },
        { selector: "node[kind='direct']", style: { "background-color": "#6fd66f", width: 18, height: 18 } },
        { selector: "node[kind='transitive']", style: { "background-color": "#8ea84a" } },
        { selector: "node[kind='unattached']", style: { "background-color": "#556", "border-style": "dashed", "border-width": 1, "border-color": "#99a" } },
        { selector: "node[kind='vuln']", style: { "background-color": "#f5a524", "border-width": 2, "border-color": "#ff5d5d" } },
        { selector: "edge", style: { width: 1, "line-color": "#4b5d3c", "target-arrow-color": "#4b5d3c", "target-arrow-shape": "triangle", "curve-style": "bezier", "arrow-scale": 0.6, opacity: 0.7 } },
        { selector: "edge[scope='direct']", style: { "line-color": "#6fd66f", "target-arrow-color": "#6fd66f", width: 1.6, opacity: 1 } },
      ] });
    return () => cy.destroy();
  }, [rec]);
  return <div ref={box} className="cy" style={{ height }} />;
}
