import "@fontsource-variable/geist-mono";
import "../landing.css";

/** Background loop (decorative), served locally from public/ (source: meez.design prompt media, downloaded 2026-12-06). */
const VIDEO_SRC = "/landing-bg.mp4";

function Backdrop() {
  return <video className="lp-video" src={VIDEO_SRC} autoPlay loop muted playsInline aria-hidden="true" />;
}

/** ImpactGraph mark: pixel-style nodes and links of a small graph, white only. Shared with the dashboard sidebar. */
export function Mark({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 54 40" fill="none" aria-hidden="true">
      <path d="M12 2H0V14H12V2Z" fill="white" />
      <path d="M34 0H22V12H34V0Z" fill="white" />
      <path d="M54 14H40V28H54V14Z" fill="white" />
      <path d="M30 26H18V40H30V26Z" fill="white" />
      <path d="M22 4H12V8H22V4Z" fill="white" />
      <path d="M40 18H34V12H30V22H40V18Z" fill="white" />
      <path d="M10 14H6V30H18V26H10V14Z" fill="white" />
    </svg>
  );
}

function Brand() {
  return (
    <a className="lp-brand" href="#home" aria-label="ImpactGraph">
      <Mark className="lp-mark" />
      <span className="lp-wordmark" aria-hidden="true">impactgraph</span>
    </a>
  );
}

/** Entry screen. Same composition as the 404 screen, with a single way into the dashboard. */
export function Landing() {
  return (
    <main className="lp">
      <Backdrop />
      <Brand />
      <div className="lp-center lp-wide">
        <h1 className="lp-hero lp-title">Impact<br />Graph</h1>
        <div className="lp-rule" />
        <p className="lp-msg">How far can one compromise travel through a college network, and which defences stop it?</p>
        <a className="lp-enter" href="#overview">Enter the simulation →</a>
        <p className="lp-note">Research prototype · synthetic college network · hypothetical probabilities</p>
      </div>
    </main>
  );
}

/** Unknown route. */
export function NotFound() {
  return (
    <main className="lp">
      <Backdrop />
      <Brand />
      <div className="lp-center">
        <h1 className="lp-hero">404</h1>
        <div className="lp-rule" />
        <p className="lp-msg">The path may be broken, but the journey isn't. <a className="lp-inline" href="#overview">Let's get you back.</a></p>
      </div>
    </main>
  );
}
