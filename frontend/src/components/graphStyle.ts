import type { RelType } from "../api/types";

export const NODE_COLOR: Record<string, string> = {
  external_network: "#7d8b9f", network_device: "#4f8ff7", endpoint_group: "#4fc3a1", application: "#b58cff", infrastructure_asset: "#8aa1c4",
  database: "#f2c14e", vendor: "#ff8fb1", api: "#ff9f5a", cloud_service: "#5ed3f3", software_dependency: "#c6e36a",
};
export const NODE_SHAPE: Record<string, string> = {
  external_network: "vee", network_device: "rectangle", endpoint_group: "ellipse", application: "round-rectangle", infrastructure_asset: "round-octagon",
  database: "barrel", vendor: "diamond", api: "star", cloud_service: "round-tag", software_dependency: "hexagon",
};
export interface EdgeStyle { color: string; line: "solid" | "dashed" | "dotted"; arrow: string; label: string; width: number }
export const EDGE_STYLE: Record<RelType, EdgeStyle> = {
  network_connection: { color: "#5b7391", line: "solid", arrow: "triangle", label: "Network connection", width: 1 },
  access: { color: "#5aa9ff", line: "solid", arrow: "triangle-tee", label: "Access", width: 1.4 },
  authentication: { color: "#f5a524", line: "solid", arrow: "diamond", label: "Authentication", width: 1.4 },
  trust: { color: "#d46bff", line: "dashed", arrow: "circle", label: "Trust", width: 1.4 },
  software_dependency: { color: "#b8e04a", line: "dotted", arrow: "triangle-backcurve", label: "Software dependency (consumer → package)", width: 1.6 },
  service_dependency: { color: "#2fd1c2", line: "dashed", arrow: "vee", label: "Service dependency", width: 1.3 },
  vendor_supplies: { color: "#ff7ab0", line: "dashed", arrow: "square", label: "Vendor supplies", width: 1.4 },
  api_integration: { color: "#ff9f5a", line: "dotted", arrow: "chevron", label: "API integration", width: 1.6 },
  management: { color: "#ff5d5d", line: "solid", arrow: "tee", label: "Management", width: 1.3 },
  data_access: { color: "#f2d15a", line: "solid", arrow: "triangle-cross", label: "Data access", width: 1.3 },
  hosted_on: { color: "#8a8f98", line: "dotted", arrow: "none", label: "Hosted on", width: 1.2 },
};
export const ALL_EDGE_TYPES = Object.keys(EDGE_STYLE) as RelType[];

export function heat(p: number): string { // probability 0..1 -> dark slate to red
  const a = [38, 50, 66], b = [255, 59, 59], t = Math.min(1, Math.max(0, p));
  return `rgb(${a.map((x, i) => Math.round(x + (b[i] - x) * Math.pow(t, 0.6))).join(",")})`;
}

export const CY_STYLE: any[] = [
  { selector: "node", style: { label: "data(label)", color: "#c9d3e0", "font-size": 9, "text-valign": "bottom", "text-margin-y": 3, "min-zoomed-font-size": 7,
      "background-color": "data(color)", shape: "data(shape)", width: "mapData(crit, 1, 5, 20, 34)", height: "mapData(crit, 1, 5, 20, 34)", "border-width": 1, "border-color": "#0b0f14",
      "text-wrap": "ellipsis", "text-max-width": 90, "text-outline-width": 2, "text-outline-color": "#090d12" } },
  { selector: "node[?ext]", style: { "border-style": "dashed", "border-color": "#dfe7f3", "border-width": 1.6 } },
  { selector: "node[crit >= 5]", style: { "border-width": 3, "border-color": "#ff7a45", "border-style": "solid", "underlay-color": "#ff7a45", "underlay-opacity": 0.22, "underlay-padding": 5 } },
  { selector: "node[?isZone]", style: { shape: "round-rectangle", "background-color": "#101722", "background-opacity": 0.9, "border-width": 1, "border-color": "#2a3a52", "border-style": "solid",
      label: "data(label)", "text-valign": "top", "text-halign": "center", "text-margin-y": -4, "font-size": 15, color: "#9db2cf", "font-weight": 600, padding: "22px",
      "underlay-opacity": 0, width: "label", height: "label", "text-outline-width": 0, "min-zoomed-font-size": 0, "text-wrap": "none", "text-max-width": 600 } },
  { selector: "node[?isZone][zkind = 'external']", style: { "border-color": "#6b4a4a", "background-color": "#161316" } },
  { selector: "edge", style: { width: "data(w)", "line-color": "data(color)", "target-arrow-color": "data(color)", "target-arrow-shape": "data(arrow)", "line-style": "data(line)",
      "curve-style": "bezier", opacity: 0.32, "arrow-scale": 0.7 } },
  { selector: ".hidden", style: { display: "none" } },
  { selector: ".dim", style: { opacity: 0.12 } },
  { selector: "node.dim[!isZone]", style: { "text-opacity": 0.2 } },
  { selector: "edge.nbr", style: { opacity: 0.95, width: 2.2, "z-index": 20 } },
  { selector: "node.nbr", style: { opacity: 1 } },
  { selector: "node.search", style: { "border-width": 4, "border-color": "#ffffff", "border-style": "solid" } },
  { selector: "node.imported", style: { "border-width": 3.5, "border-color": "#c6e36a", "border-style": "solid", "underlay-color": "#c6e36a", "underlay-opacity": 0.3, "underlay-padding": 6 } },
  { selector: "node.heat", style: { "background-color": "data(heatColor)" } },
  { selector: "node.comp", style: { "background-color": "#ff3b3b", "border-color": "#ffd0d0", "border-width": 2.5, "border-style": "solid", "underlay-color": "#ff3b3b", "underlay-opacity": 0.35, "underlay-padding": 6, opacity: 1 } },
  { selector: "node.exposed", style: { "background-color": "#c98a1a", opacity: 0.95 } },
  { selector: "node.safe", style: { opacity: 0.35 } },
  { selector: "node.entry", style: { "border-color": "#ffffff", "border-width": 3, "border-style": "double" } },
  { selector: "node.pathnode", style: { "border-color": "#ffee58", "border-width": 4, "border-style": "solid", "underlay-color": "#ffee58", "underlay-opacity": 0.3, "underlay-padding": 6, opacity: 1 } },
  { selector: "edge.pathedge", style: { "line-color": "#ffee58", "target-arrow-color": "#ffee58", width: 3.5, opacity: 1, "z-index": 30 } },
  { selector: "edge.trav", style: { "line-color": "#ff6a6a", "target-arrow-color": "#ff6a6a", opacity: 0.9, width: "data(tw)" } },
  { selector: "edge.stepedge", style: { "line-color": "#ff3b3b", "target-arrow-color": "#ff3b3b", opacity: 1, width: 3, "z-index": 25 } },
  { selector: ":selected", style: { "overlay-color": "#3fb8af", "overlay-opacity": 0.25, "overlay-padding": 6 } },
];
