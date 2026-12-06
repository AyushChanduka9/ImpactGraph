import { useEffect, useState } from "react";
import "@fontsource-variable/geist-mono";
import "../landing.css";
import { api } from "../api/client";
import NetworkBackdrop from "../components/NetworkBackdrop";

/** ImpactGraph mark: pixel-style nodes and links of a small graph. Shared with the dashboard sidebar. */
export function Mark({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 54 40" fill="none" aria-hidden="true">
      <path d="M12 2H0V14H12V2Z" fill="currentColor" />
      <path d="M34 0H22V12H34V0Z" fill="currentColor" />
      <path d="M54 14H40V28H54V14Z" fill="#e5534b" />
      <path d="M30 26H18V40H30V26Z" fill="currentColor" />
      <path d="M22 4H12V8H22V4Z" fill="currentColor" />
      <path d="M40 18H34V12H30V22H40V18Z" fill="currentColor" />
      <path d="M10 14H6V30H18V26H10V14Z" fill="currentColor" />
    </svg>
  );
}

function Header() {
  return (
    <header className="lp-head">
      <a className="lp-brand" href="#home" aria-label="ImpactGraph home"><Mark className="lp-mark" /><span>ImpactGraph</span></a>
      <nav className="lp-nav" aria-label="Product">
        <a href="#explorer">Network</a>
        <a href="#simulator">Simulator</a>
        <a href="#supply">Supply chain</a>
        <a href="#mitigation">Mitigation</a>
      </nav>
      <a className="lp-btn" href="#overview">Open dashboard</a>
    </header>
  );
}

type Facts = { nodes: number; edges: number; scenarios: number } | null;

/** Product entry page. Figures are read live from the backend; if it is unreachable they are simply not shown. */
export function Landing() {
  const [facts, setFacts] = useState<Facts>(null);
  useEffect(() => {
    Promise.all([api.dataset(), api.scenarios()])
      .then(([d, s]) => setFacts({ nodes: d.summary.node_count, edges: d.summary.edge_count, scenarios: s.length }))
      .catch(() => setFacts(null));
  }, []);
  return (
    <main className="lp">
      <NetworkBackdrop className="lp-canvas" />
      <div className="lp-shade" aria-hidden="true" />
      <Header />
      <section className="lp-hero">
        <p className="lp-eyebrow">Cyber-risk simulation for campus networks</p>
        <h1 className="lp-title">See how far one compromise travels.</h1>
        <p className="lp-lede">
          ImpactGraph models a college's infrastructure and third-party dependencies as a graph, runs Monte Carlo attack
          simulations across it, and shows which defences cut the blast radius most.
        </p>
        <div className="lp-ctas">
          <a className="lp-btn lp-btn-primary lp-enter" href="#overview">Open dashboard</a>
          <a className="lp-btn" href="#simulator">Run a simulation</a>
        </div>
        {facts && (
          <dl className="lp-facts">
            <div><dt>Components</dt><dd>{facts.nodes}</dd></div>
            <div><dt>Relationships</dt><dd>{facts.edges}</dd></div>
            <div><dt>Attack scenarios</dt><dd>{facts.scenarios}</dd></div>
            <div><dt>Trials per run</dt><dd>2,000</dd></div>
          </dl>
        )}
      </section>
      <footer className="lp-foot">
        <p className="lp-note">Research prototype. The college network is synthetic and all probabilities are hypothetical model assumptions.</p>
        <p className="lp-legend" aria-hidden="true"><i className="dot hit" />compromised <i className="dot exp" />exposed <i className="dot def" />defended</p>
      </footer>
    </main>
  );
}

/** Unknown route. */
export function NotFound() {
  return (
    <main className="lp">
      <NetworkBackdrop className="lp-canvas" mode="still" />
      <div className="lp-shade" aria-hidden="true" />
      <Header />
      <section className="lp-hero lp-404">
        <p className="lp-eyebrow">Error 404</p>
        <h1 className="lp-title">This path leads nowhere.</h1>
        <p className="lp-lede">The page you asked for doesn't exist. Every real route starts from the dashboard.</p>
        <div className="lp-ctas"><a className="lp-btn lp-btn-primary" href="#overview">Back to the dashboard</a><a className="lp-btn" href="#home">Home</a></div>
      </section>
    </main>
  );
}
