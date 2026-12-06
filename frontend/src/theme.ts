/** Canvas / chart colours. Cytoscape and SVG chart attributes cannot read the CSS OKLCH tokens in styles.css, so these are the hex
 *  equivalents (sRGB, computed from the same OKLCH values). Keep in step with :root in styles.css. */
export const INK = {
  text: "#25211d", muted: "#59544f", axis: "#75716b", grid: "#e6e4e0", canvas: "#f8f7f4", card: "#fdfcfa", line: "#dad7d2",
  danger: "#d73431", warn: "#da950b", ok: "#389560", accent: "#007373", critical: "#e06623", path: "#debb19",
  zoneFill: "#f2f0ec", zoneLine: "#dad7d2", zoneText: "#59544f", extZoneFill: "#f9ebe9", extZoneLine: "#d7b4b1",
  safe: "#d3d1cb", exposed: "#de9c31", heatLow: [225, 222, 215], heatHigh: [215, 52, 49],
};
/** Recharts tooltip box: same surface and hairline as cards. */
export const TOOLTIP = { contentStyle: { background: INK.card, border: `1px solid ${INK.line}`, borderRadius: 6, fontSize: 12, color: INK.text } };
/** Mitigation strategy colours (data encoding, one hue each). */
export const STRATEGY_COLOR: Record<string, string> = {
  no_mitigation: "#d73431", baseline_controls: "#da950b", candidate_preventive: "#3772bb", reactive_containment: "#8059bb", combined: "#389560",
};
