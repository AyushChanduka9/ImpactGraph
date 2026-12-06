/** Canvas / chart colours. Cytoscape and SVG chart attributes cannot read the CSS OKLCH tokens in styles.css, so these are the hex
 *  equivalents (sRGB, computed from the same OKLCH values). Keep in step with :root in styles.css (dark, landing-matched theme). */
export const INK = {
  text: "#e6e8eb", muted: "#a0a5ab", axis: "#7b8187", grid: "#23272c", canvas: "#0b0f13", card: "#101419", line: "#2a2e34",
  danger: "#f3625d", warn: "#e9b452", ok: "#5ccb89", accent: "#75caf2", critical: "#ee8545", path: "#edcc48",
  zoneFill: "#14171d", zoneLine: "#33383f", zoneText: "#a0a5ab", extZoneFill: "#2b1614", extZoneLine: "#733a36",
  safe: "#43484e", exposed: "#eca851", heatLow: [49, 54, 60], heatHigh: [243, 98, 93], blue: "#61a3e6", compBorder: "#febab4",
};
/** Recharts tooltip box: same surface and hairline as cards. */
export const TOOLTIP = { contentStyle: { background: INK.card, border: `1px solid ${INK.line}`, borderRadius: 2, fontSize: 12, color: INK.text }, itemStyle: { color: INK.text }, labelStyle: { color: INK.muted } };
/** Mitigation strategy colours (data encoding, one hue each; lifted for the dark canvas). */
export const STRATEGY_COLOR: Record<string, string> = {
  no_mitigation: "#f3625d", baseline_controls: "#e9b452", candidate_preventive: "#61a3e6", reactive_containment: "#a58de6", combined: "#5ccb89",
};
