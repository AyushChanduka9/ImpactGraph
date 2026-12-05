import { EDGE_STYLE, NODE_COLOR } from "./graphStyle";
import { TYPE_LABEL } from "./ui";

export function NodeLegend() {
  return <div className="row" style={{ gap: 4 }}>{Object.keys(NODE_COLOR).map((t) => <span className="li" key={t}><span className="sq" style={{ background: NODE_COLOR[t] }} />{TYPE_LABEL[t]}</span>)}
    <span className="li"><span className="sq" style={{ border: "2px solid #ff7a45" }} />critical (5)</span><span className="li"><span className="sq" style={{ border: "1.5px dashed #dfe7f3" }} />external / imported</span></div>;
}
export function EdgeLegend() {
  return <div className="row" style={{ gap: 4 }}>{Object.entries(EDGE_STYLE).map(([t, s]) => <span className="li" key={t}><span className="sw" style={{ borderColor: s.color, borderTopStyle: s.line, width: 18 }} />{s.label}</span>)}</div>;
}
