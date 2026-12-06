"""Draw every figure of the paper. Charts read paper/results/results.json (produced by generate_results.py);
the zone diagram is computed from the live graph. Output: paper/figures/*.pdf (vector) and *.png (preview).

Run from the repository root:  python paper/scripts/make_figures.py
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
FIG = ROOT / "paper" / "figures"
FIG.mkdir(parents=True, exist_ok=True)
R = json.loads((ROOT / "paper" / "results" / "results.json").read_text(encoding="utf-8"))

plt.rcParams.update({
    "font.family": "serif", "font.serif": ["Times New Roman", "Times", "DejaVu Serif"], "mathtext.fontset": "stix",
    "font.size": 8, "axes.titlesize": 8, "axes.labelsize": 8, "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7,
    "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": 0.6, "lines.linewidth": 1.2,
    "savefig.bbox": "tight", "savefig.pad_inches": 0.02,
})
COL, FULL = 3.45, 7.1  # IEEE column / page widths (inches)
INK, MUTED, GRID = "#1d2733", "#5b6776", "#d9dee5"
SC = {"sc-student-device": ("Student device", "#2f6db5"), "sc-faculty-credential": ("Faculty credential", "#d08a1d"),
      "sc-dependency-compromise": ("Dependency", "#7a4fb0"), "sc-vendor-compromise": ("Vendor / API", "#c2413b")}
STRAT = [("no_mitigation", "None", "#9aa4b1"), ("baseline_controls", "Baseline", "#5b6776"),
         ("candidate_preventive", "Preventive", "#2f6db5"), ("reactive_containment", "Reactive", "#d08a1d"),
         ("combined", "Combined", "#2e8b57")]


def save(fig, name):
    fig.savefig(FIG / f"{name}.pdf")
    fig.savefig(FIG / f"{name}.png", dpi=220)
    plt.close(fig)
    print("wrote", name)


def box(ax, x, y, w, h, text, fc="#ffffff", ec=INK, fs=7, bold=False, tc=INK, lw=0.7):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.012,rounding_size=0.03", fc=fc, ec=ec, lw=lw))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color=tc, weight="bold" if bold else "normal",
            linespacing=1.15)


def arrow(ax, p, q, color=INK, lw=0.8, style="-|>", ls="-", rad=0.0):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle=style, mutation_scale=7, color=color, lw=lw, linestyle=ls,
                                 connectionstyle=f"arc3,rad={rad}", shrinkA=1, shrinkB=1))


def canvas(w, h, xlim, ylim):
    fig, ax = plt.subplots(figsize=(w, h))
    ax.set_xlim(*xlim); ax.set_ylim(*ylim); ax.axis("off")
    return fig, ax


# ---------------------------------------------------------------- 1. architecture
def fig_architecture():
    fig, ax = canvas(FULL, 2.55, (0, 10), (0, 3.6))
    cols = [(0.05, "Data sources"), (2.45, "Ingestion"), (4.85, "Analysis core"), (8.0, "Delivery")]
    for xc, (_, t) in zip((1.03, 3.43, 6.23, 8.9), cols):
        ax.text(xc, 3.45, t, ha="center", fontsize=7.5, weight="bold", color=MUTED)
    A, B = "#eef3fa", "#f6f1e7"
    src = [(2.55, "Infrastructure inventory\n(nodes, relationships,\nzones, controls)"), (1.55, "CycloneDX SBOMs\n(Syft layout)"),
           (0.45, "Endpoint telemetry /\nUNSW-NB15 flows")]
    for y, t in src:
        box(ax, 0.05, y, 1.95, 0.78 if y > 2 else 0.7, t, fc="#ffffff")
    ing = [(2.55, "Dataset adapters\n→ normalized schema\n+ validation"), (1.55, "SBOM parser + importer\n(PURL match, DAG check)"),
           (0.45, "Feature pipeline\n(per-class scaling)")]
    for y, t in ing:
        box(ax, 2.45, y, 1.95, 0.78 if y > 2 else 0.7, t, fc=A, fs=6.6)
    for (y1, _), (y2, _) in zip(src, ing):
        arrow(ax, (2.0, y1 + 0.37), (2.45, y2 + 0.37))
    # analysis core
    box(ax, 4.85, 2.55, 2.75, 0.78, "Typed dependency graph (NetworkX)\n107 components · 492 relationships\n14 zones · 26 security controls",
        fc=B, bold=False)
    box(ax, 4.85, 1.72, 1.32, 0.6, "Attack scenarios\n(ATT&CK-mapped)", fc=A, fs=6.5)
    box(ax, 6.28, 1.72, 1.32, 0.6, "Transition\ncompiler", fc=A, fs=6.5)
    box(ax, 4.85, 0.95, 2.75, 0.55, "Monte Carlo engine\n(NumPy · seeded · paired random streams)", fc=B, fs=6.2)
    box(ax, 4.85, 0.12, 0.88, 0.62, "Reactive\ncontainment", fc=A, fs=6.5)
    box(ax, 5.79, 0.12, 0.88, 0.62, "Continuity\nguard", fc=A, fs=6.5)
    box(ax, 6.73, 0.12, 0.87, 0.62, "Mitigation\ncomparator", fc=A, fs=6.5)
    arrow(ax, (4.4, 2.94), (4.85, 2.94)); arrow(ax, (4.4, 1.9), (4.85, 2.7), rad=0.0)
    arrow(ax, (6.22, 2.55), (6.22, 2.32)); arrow(ax, (5.51, 2.55), (5.51, 2.32))
    arrow(ax, (6.17, 2.02), (6.28, 2.02)); arrow(ax, (6.94, 1.72), (6.94, 1.5))
    for x in (5.29, 6.23, 7.16):
        arrow(ax, (x, 0.95), (x, 0.74), style="<|-|>")
    # ML block
    box(ax, 7.85, 0.12, 2.1, 0.95, "ML detection\nIsolation Forest (anomaly)\nRandom Forest (class)\n→ analyst-confirmed alert", fc="#fbeceb", fs=6.5)
    ax.plot([4.4, 4.62, 4.62, 7.72, 7.72], [0.62, 0.62, 0.03, 0.03, 0.35], color=MUTED, lw=0.8)
    arrow(ax, (7.72, 0.35), (7.85, 0.35), color=MUTED)
    arrow(ax, (7.85, 0.95), (7.6, 1.22), color="#c2413b", ls="--")
    ax.text(8.5, 1.18, "proposes scenario\n+ entry point", fontsize=6, color="#c2413b", ha="center")
    # delivery
    box(ax, 7.85, 2.55, 2.1, 0.78, "FastAPI REST service\n(simulate · compare ·\nSBOM · ML)", fc="#ffffff")
    box(ax, 7.85, 1.55, 2.1, 0.75, "React + Cytoscape.js\ndashboard", fc="#ffffff")
    arrow(ax, (7.6, 2.94), (7.85, 2.94), style="<|-|>"); arrow(ax, (8.9, 2.55), (8.9, 2.3), style="<|-|>")
    save(fig, "fig_architecture")


# ---------------------------------------------------------------- 2. zone diagram (from the graph)
def fig_zones():
    sys.path.insert(0, str(ROOT / "backend"))
    from impactgraph.adapters import load_dataset
    from impactgraph.graph import build_graph
    g = build_graph(load_dataset("synthetic_campus")).graph
    zone_of = {n: d["zone"] for n, d in g.nodes(data=True)}
    size = Counter(zone_of.values())
    pair = Counter()
    for u, v, d in g.edges(data=True):
        a, b = zone_of[u], zone_of[v]
        if a != b:
            pair[tuple(sorted((a, b)))] += 1
    pos = {"z-external": (0, 2), "z-perimeter": (1, 2), "z-dmz": (2, 2), "z-cloud": (3, 2), "z-vendor": (4, 2),
           "z-student": (0, 1), "z-core": (1, 1), "z-apps": (2, 1), "z-services": (3, 1), "z-software": (4, 1),
           "z-guest": (0.5, 0), "z-labs": (1.5, 0), "z-faculty": (2.5, 0), "z-admin": (3.5, 0)}
    short = {"z-external": "Internet", "z-perimeter": "Perimeter", "z-dmz": "DMZ", "z-cloud": "Cloud", "z-vendor": "Vendors\n& APIs",
             "z-student": "Student", "z-core": "Core", "z-apps": "App tier", "z-services": "Services\n& DBs", "z-software": "Software\nsupply",
             "z-guest": "Guest", "z-labs": "Labs", "z-faculty": "Faculty", "z-admin": "Admin &\nFinance"}
    fig, ax = canvas(COL, 2.05, (-0.55, 4.55), (-0.42, 2.42))
    mx = max(pair.values())
    for (a, b), c in sorted(pair.items(), key=lambda kv: kv[1]):
        (x1, y1), (x2, y2) = pos[a], pos[b]
        rad = 0.25 if (y1 == y2 and abs(x1 - x2) > 1.1) else 0.0
        ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-", lw=0.3 + 2.6 * c / mx, color="#2f6db5",
                                     alpha=0.25 + 0.5 * c / mx, connectionstyle=f"arc3,rad={rad}", zorder=1))
    ext = {"z-external", "z-vendor", "z-cloud", "z-software"}
    for z, (x, y) in pos.items():
        fc = "#f6f1e7" if z in ext else "#ffffff"
        ax.add_patch(FancyBboxPatch((x - 0.36, y - 0.25), 0.72, 0.5, boxstyle="round,pad=0.01,rounding_size=0.06", fc=fc, ec=INK, lw=0.6, zorder=2))
        ax.text(x, y + 0.04, short[z], ha="center", va="center", fontsize=6.3, color=INK, zorder=3, linespacing=1.0)
        ax.text(x, y - 0.185, f"n={size[z]}", ha="center", va="center", fontsize=5.3, color=MUTED, zorder=3)
    save(fig, "fig_zones")
    return {"zone_pairs": {f"{a}|{b}": c for (a, b), c in pair.items()}}


# ---------------------------------------------------------------- 3. per-hop probability pipeline
def fig_hop():
    fig, ax = canvas(COL, 2.35, (0, 10), (0, 7.1))
    steps = [
        ("Relationship base probability", r"$p_{norm}=\min(1,\,b_e\,s_r\,s_\sigma)\cdot\Pi_{c\in C_e}P(c)$", "#ffffff"),
        ("Vulnerability uplift (target node)", r"$u_i=U_{max}\cdot\mathrm{band}(\mathrm{CVSS}_i)\cdot m_i\cdot R_{patch}$", "#eef3fa"),
        ("Noisy-OR combination", r"$p_{att}=1-(1-p_{norm})\cdot\Pi_i(1-u_i)$", "#eef3fa"),
        ("Residual risk of applicable controls", r"$p_t=p_{att}\cdot\Pi_{j\in K_t}(1-\eta_j)$", "#f6f1e7"),
    ]
    y = 5.55
    for i, (title, f, fc) in enumerate(steps):
        box(ax, 0.2, y, 9.6, 1.35, "", fc=fc)
        ax.text(5, y + 0.95, title, ha="center", fontsize=7, color=MUTED)
        ax.text(5, y + 0.42, f, ha="center", fontsize=8.2, color=INK)
        if i < 3:
            arrow(ax, (5, y), (5, y - 0.4))
        y -= 1.78
    save(fig, "fig_hop")


# ---------------------------------------------------------------- 4. reactive containment timeline
def fig_timeline():
    fig, ax = plt.subplots(figsize=(COL, 1.45))
    ax.set_xlim(-0.4, 6.4); ax.set_ylim(-1.2, 1.5)
    ax.axis("off")
    ax.axvspan(4, 6.4, color="#e7f3ec", lw=0)
    ax.text(5.2, 1.28, r"hops use $p_t(1-c_t)$", ha="center", fontsize=6.5, color="#2e6b47")
    ax.annotate("", xy=(6.35, 0), xytext=(-0.3, 0), arrowprops=dict(arrowstyle="-|>", lw=0.8, color=INK))
    ev = [(0, "Initial\ncompromise", "#c2413b"), (0, r"trigger $\tau$", None), (2, "Detection\n" + r"$\tau+\delta_d$", "#d08a1d"),
          (3, "Response\n" + r"$+\delta_r$", "#d08a1d"), (4, "Isolation\neffective " + r"$+\delta_i$", "#2e8b57")]
    for x in range(0, 7):
        ax.plot([x, x], [-0.06, 0.06], color=INK, lw=0.6)
        ax.text(x, -0.25, str(x), ha="center", va="top", fontsize=6.5, color=MUTED)
    ax.text(3, -0.85, "attack step (one hop per step)", ha="center", fontsize=6.5, color=MUTED)
    for x, t, c in ev:
        if c is None:
            ax.text(x + 0.05, -0.62, t, ha="left", fontsize=6.3, color=MUTED)
            continue
        ax.plot(x, 0, "o", ms=5, color=c, zorder=3)
        ax.text(x, 0.3, t, ha="center", va="bottom", fontsize=6.3, color=INK, linespacing=1.05)
    for a, b in ((0, 1), (1, 2)):
        ax.annotate("", xy=(b - 0.05, 0.13), xytext=(a + 0.05, 0.13), arrowprops=dict(arrowstyle="-|>", lw=0.6, color="#c2413b"))
    save(fig, "fig_timeline")


# ---------------------------------------------------------------- 5. supply-chain propagation (real SBOM run)
def fig_supply():
    s = R["sbom"]["selected"]
    fig, ax = canvas(COL, 1.75, (0, 10), (0, 4.3))
    def b(*a, **k):
        box(*a, fs=6.0, **k)
    b(ax, 0.1, 1.6, 1.85, 1.05, "qs 6.7.0\n(entry)\nP = 1.00", fc="#fbeceb")
    b(ax, 2.55, 2.55, 1.85, 1.05, f"express\nP = {s['pkg-express']:.2f}", fc="#eef3fa")
    b(ax, 2.55, 0.65, 1.85, 1.05, f"body-parser\nP = {s['pkg-npm-body-parser-1-19-0']:.2f}", fc="#eef3fa")
    b(ax, 5.05, 2.55, 2.0, 1.05, f"Student portal\nP = {s['app-student-portal']:.3f}", fc="#ffffff")
    b(ax, 5.05, 0.65, 2.0, 1.05, f"Faculty portal\nP = {s['app-faculty-portal']:.3f}", fc="#ffffff")
    b(ax, 7.75, 1.6, 2.15, 1.05, f"Student records\nDB  P = {s['db-student-records']:.3f}", fc="#f6f1e7")
    for p, q in [((1.95, 2.3), (2.55, 3.05)), ((1.95, 1.95), (2.55, 1.2)), ((4.4, 3.07), (5.05, 3.07)), ((4.4, 2.75), (5.05, 1.3)),
                 ((7.05, 3.0), (7.75, 2.3)), ((7.05, 1.2), (7.75, 1.9))]:
        arrow(ax, p, q, color="#c2413b")
    ax.text(5.0, 4.05, "attack direction: package → consumer (reverse of the stored dependency edge)", ha="center", fontsize=6.2, color=MUTED)
    save(fig, "fig_supply")


# ---------------------------------------------------------------- 6. blast radius CCDF
def fig_blast():
    fig, ax = plt.subplots(figsize=(COL, 1.85))
    for sid, (lab, c) in SC.items():
        h = {int(k): v for k, v in R["runs"][sid]["histogram"].items()}
        ks = np.arange(0, max(h) + 2)
        cnt = np.array([h.get(k, 0) for k in ks], dtype=float)
        ccdf = 1 - np.cumsum(cnt) / cnt.sum() + cnt / cnt.sum()  # P(X >= k)
        ax.step(ks, ccdf, where="post", color=c, label=lab)
    ax.set_xlabel("blast radius k (compromised components per trial)")
    ax.set_ylabel(r"$P(X \geq k)$")
    ax.set_yscale("log"); ax.set_ylim(4e-4, 1.2); ax.set_xlim(0, 65)
    ax.grid(True, which="major", color=GRID, lw=0.5)
    ax.legend(frameon=False, ncol=1, loc="lower left")
    save(fig, "fig_blast")


# ---------------------------------------------------------------- 7. zone exposure heat map
def fig_zone_heat():
    zones = ["z-student", "z-faculty", "z-labs", "z-guest", "z-admin", "z-core", "z-perimeter", "z-dmz", "z-apps", "z-services",
             "z-cloud", "z-vendor", "z-software"]
    short = ["Student", "Faculty", "Labs", "Guest", "Admin", "Core", "Perim.", "DMZ", "Apps", "Serv./DB", "Cloud", "Vendor", "Software"]
    M = np.array([[{z["zone"]: z["probability_any_compromised"] for z in R["runs"][sid]["zones"]}[z] for z in zones] for sid in SC])
    fig, ax = plt.subplots(figsize=(COL, 1.45))
    # vector cells (pcolormesh), not a bitmap: tiny imshow bitmaps get mangled by some PDF pipelines
    im = ax.pcolormesh(np.arange(M.shape[1] + 1) - 0.5, np.arange(M.shape[0] + 1) - 0.5, M, cmap="Reds", vmin=0, vmax=1)
    ax.invert_yaxis()
    ax.set_xticks(range(len(zones)), short, rotation=55, ha="right")
    ax.set_yticks(range(4), [v[0] for v in SC.values()])
    for i in range(M.shape[0]):
        for j in range(M.shape[1]):
            ax.text(j, i, f"{M[i, j]:.2f}".lstrip("0") if M[i, j] < 1 else "1", ha="center", va="center", fontsize=5.4,
                    color="white" if M[i, j] > 0.55 else INK)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.tick_params(length=0)
    cb = fig.colorbar(im, ax=ax, fraction=0.04, pad=0.02)
    cb.ax.tick_params(labelsize=6, length=2); cb.outline.set_linewidth(0.4)
    save(fig, "fig_zone_heat")


# ---------------------------------------------------------------- 8. mitigation comparison
def fig_mitigation():
    fig, ax = plt.subplots(figsize=(COL, 1.95))
    sids = list(SC)
    w = 0.16
    x = np.arange(len(sids))
    for k, (key, lab, c) in enumerate(STRAT):
        vals = [next(s for s in R["mitigation"][sid]["strategies"] if s["strategy"] == key)["expected_impact_score"] for sid in sids]
        ax.bar(x + (k - 2) * w, vals, w * 0.92, color=c, label=lab)
    ax.set_xticks(x, ["Student", "Faculty", "Dependency", "Vendor/API"])
    ax.set_ylabel("expected impact score")
    ax.grid(True, axis="y", color=GRID, lw=0.5); ax.set_axisbelow(True)
    ax.legend(frameon=False, ncol=5, loc="upper center", bbox_to_anchor=(0.5, 1.16), handlelength=1.0, columnspacing=0.8)
    save(fig, "fig_mitigation")


# ---------------------------------------------------------------- 9. convergence
def fig_convergence():
    c = R["convergence"]["by_trials"]
    n = np.array([r["trials"] for r in c]); m = np.array([r["mean"] for r in c]); se = np.array([r["se"] for r in c])
    seeds = [r["mean"] for r in R["convergence"]["by_seed"]]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(COL, 1.6), gridspec_kw={"width_ratios": [2.2, 1]})
    a1.fill_between(n, m - 1.96 * se, m + 1.96 * se, color="#2f6db5", alpha=0.18, lw=0)
    a1.plot(n, m, "o-", ms=3, color="#2f6db5")
    a1.set_xscale("log"); a1.set_xlabel("number of trials"); a1.set_ylabel("E[compromised]")
    a1.axvline(2000, color=MUTED, lw=0.6, ls="--"); a1.text(2100, m.min() - 1.2, "default", fontsize=6, color=MUTED)
    a1.grid(True, color=GRID, lw=0.5)
    a2.boxplot(seeds, widths=0.5, showfliers=False, medianprops=dict(color="#c2413b"), boxprops=dict(lw=0.6), whiskerprops=dict(lw=0.6), capprops=dict(lw=0.6))
    a2.scatter(np.full(len(seeds), 1.0) + np.linspace(-0.12, 0.12, len(seeds)), seeds, s=5, color="#2f6db5", zorder=3)
    a2.set_xticks([1], ["10 seeds\n2,000 trials"]); a2.grid(True, axis="y", color=GRID, lw=0.5)
    a2.set_ylim(a1.get_ylim())
    fig.tight_layout(w_pad=0.6)
    save(fig, "fig_convergence")


# ---------------------------------------------------------------- 10. sensitivity
def fig_sensitivity():
    d = R["sensitivity"]["detection_delay"]; e = R["sensitivity"]["containment_effectiveness"]
    base = R["mitigation"]["sc-student-device"]["strategies"][1]["expected_impact_score"]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(COL, 1.55), sharey=True)
    a1.plot([r["detection_delay"] for r in d], [r["expected_impact"] for r in d], "o-", ms=3, color="#d08a1d")
    a1.axhline(base, color=MUTED, lw=0.6, ls="--"); a1.text(0, base + 2, "no containment", fontsize=6, color=MUTED)
    a1.set_xlabel(r"detection delay $\delta_d$ (steps)"); a1.set_ylabel("expected impact")
    a2.plot([r["effectiveness"] for r in e], [r["expected_impact"] for r in e], "o-", ms=3, color="#2e8b57")
    a2.axhline(base, color=MUTED, lw=0.6, ls="--")
    a2.set_xlabel(r"containment effectiveness $c$")
    for a in (a1, a2):
        a.grid(True, color=GRID, lw=0.5)
    a1.set_ylim(0, base * 1.12)
    fig.tight_layout(w_pad=0.6)
    save(fig, "fig_sensitivity")


# ---------------------------------------------------------------- 11. ML confusion matrix (campus telemetry)
def fig_ml():
    rf = R["ml_campus"]["metrics"]["random_forest"]
    cm = np.array(rf["confusion_matrix"]["rows_true_cols_predicted"], dtype=float)
    cmn = cm / cm.sum(1, keepdims=True)
    labs = ["Normal", "Student\nendpoint", "Faculty\ncredential", "Malicious\ndependency", "Vendor\naccess"]
    fig, ax = plt.subplots(figsize=(COL, 2.1))
    im = ax.pcolormesh(np.arange(6) - 0.5, np.arange(6) - 0.5, cmn, cmap="Blues", vmin=0, vmax=1)
    ax.invert_yaxis(); ax.set_aspect("equal")
    ax.set_xticks(range(5), labs, fontsize=6, rotation=35, ha="right"); ax.set_yticks(range(5), labs, fontsize=6)
    ax.set_xlabel("predicted class"); ax.set_ylabel("true class")
    for i in range(5):
        for j in range(5):
            ax.text(j, i, f"{cmn[i, j]:.2f}", ha="center", va="center", fontsize=6, color="white" if cmn[i, j] > 0.6 else INK)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.tick_params(length=0)
    cb = fig.colorbar(im, ax=ax, fraction=0.045, pad=0.03); cb.ax.tick_params(labelsize=6, length=2); cb.outline.set_linewidth(0.4)
    save(fig, "fig_ml_cm")


if __name__ == "__main__":
    fig_architecture(); extra = fig_zones(); fig_hop(); fig_timeline(); fig_supply(); fig_blast(); fig_zone_heat()
    fig_mitigation(); fig_convergence(); fig_sensitivity(); fig_ml()
    (ROOT / "paper" / "results" / "zone_pairs.json").write_text(json.dumps(extra, indent=1), encoding="utf-8")
