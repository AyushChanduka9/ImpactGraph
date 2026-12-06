/** Canvas / chart colours. Cytoscape and SVG chart attributes cannot read the CSS OKLCH tokens in styles.css, so these are the hex
 *  equivalents (sRGB, computed from the same OKLCH values). Charts and graphs always sit on the light (card) surfaces of the
 *  navy dashboard theme, so these are the light-surface values. Keep in step with the card tokens in styles.css. */
export const INK = {
  text: "#15202d", muted: "#4c5663", axis: "#6a727d", grid: "#e0e5ea", canvas: "#f4f7fb", card: "#fcfeff", line: "#d2d8de",
  danger: "#c9302d", warn: "#d0901e", ok: "#287c42", accent: "#036eae", critical: "#e06623", path: "#c29a0e",
  zoneFill: "#ebf1f7", zoneLine: "#cbd2d8", zoneText: "#4c5663", extZoneFill: "#f9ebe9", extZoneLine: "#d7b4b1",
  safe: "#c9cfd4", exposed: "#de9c31", heatLow: [217, 223, 228], heatHigh: [201, 48, 45], blue: "#1f74bf", compBorder: "#f8a49d",
};
/** Recharts tooltip box: same surface and hairline as cards. */
export const TOOLTIP = { contentStyle: { background: INK.card, border: `1px solid ${INK.line}`, borderRadius: 4, fontSize: 12, color: INK.text }, itemStyle: { color: INK.text }, labelStyle: { color: INK.muted } };
/** Mitigation strategy colours (data encoding, one hue each). */
export const STRATEGY_COLOR: Record<string, string> = {
  no_mitigation: "#c9302d", baseline_controls: "#d0901e", candidate_preventive: "#1f74bf", reactive_containment: "#7d55bb", combined: "#287c42",
};
