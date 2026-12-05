# Simulation Model (Milestone 2)

**Every probability, condition factor, control effectiveness and impact weight below is a HYPOTHETICAL model
assumption on synthetic data. Outputs are simulated estimates under those assumptions, not measured likelihoods.**

## 1. Scenarios (`data/synthetic_campus/scenarios.json`, schema `AttackScenario`)
Fields: id, category, description, MITRE ATT&CK labels, entry points (+initial probability), applicable node types,
transition rules, preconditions, required permissions, condition probabilities, vulnerability conditions, relevant control
types, target assets, potential impact. Attack paths are never listed: they emerge from graph edges + rules.
`external_network` nodes are excluded from the applicable types, so the internet/ISPs are never "compromised" (they are only
used as transit for the network-path precondition).

| id | entries (p0) | traversable relationship types |
|---|---|---|
| sc-student-device | student laptops .6 / mobiles .4 / BYOD .8 | network (fwd), access, authentication, data_access, management, trust, hosted_on (both), api_integration |
| sc-faculty-credential | faculty laptops .5 / desktops .3 / research .25 / HoD .15 | access, authentication, data_access, trust, management, hosted_on, api_integration (**no raw network movement**) |
| sc-dependency-compromise | 8 vulnerable packages (.10-.45) | software_dependency (**reverse**), then network, access, auth, data, mgmt, trust, hosted_on, api |
| sc-vendor-compromise | 6 vendors + 2 APIs (.10-.30) | vendor_supplies (vendor-only source), access, management, trust, api_integration (reverse), software_dependency (reverse), auth, data, internal network movement |

## 2. Attack-transition layer (`simulation/transitions.py`)
A `TransitionRule` names a relationship type and a **direction**:
- `forward`: attacker at `edge.source` moves to `edge.target`.
- `reverse`: attacker at `edge.target` moves to `edge.source` (e.g. `app -> pkg` stored as consumer->package; a compromised
  package reaches its consumers; transitive `pkgA -> pkgB` lets compromised B reach A). Only the rules that say `reverse` are reversed.

Not every relationship is traversable: `service_dependency` (availability, not access) is never an attack transition;
`vendor_supplies` only lets the vendor reach what it supplies; `hosted_on` is forward with low probability (guest-to-host
escape, 0.05) and reverse with high probability (host takeover compromises guests, 0.8).
A hop is created only if: node types are applicable; rule source/target type filters match; edge permission >= rule
`min_permission`; every edge `requires` condition has a non-zero scenario condition probability (otherwise it is *unsatisfiable*);
and, for logical channels (`requires_network_path`), a `network_connection` path exists (checked on the graph, honouring
what-if cuts; failing => p = 0).

## 3. Per-hop probability
For hop t over edge e into victim v:

```
p_norm   = min(1, base_e · rule_scale · scenario_scale) · Π_{c ∈ e.requires} P(c)        base_e = edge assumed_propagation_probability
u_i      = U_max · band(cvss_i) · maturity_i · R_patch(v)                                 U_max = 0.5, band: ≥9→1, ≥7→.75, ≥4→.5, else .25
                                                                                          maturity = 1 if exploit available else 0.35
p_attack = 1 − (1 − p_norm) · Π_i (1 − u_i)                                               (noisy-OR: normal route OR exploiting a vulnerability)
R_ctrl   = Π_{j ∈ applicable controls} (1 − eff_j)                                        (residual risk; independent layers, never subtracted)
p_t      = clip(p_attack · R_ctrl, 0, 1)
```
CVSS is only an ordinal severity band that scales a small uplift; it is never used as a probability. A vulnerable node is not
compromised unless an attack reaches it. Dependency patching removes a fraction of the vulnerability uplift (R_patch) and lowers the
entry probability of a patched entry package.

**Which controls apply to a hop** (`ENFORCEMENT`): MFA, least-privilege, endpoint protection, IDS: victim side (node-targeted or
victim's zone); API authentication, vendor restriction: either end; firewall ACL, segmentation: edge-attached (relationship- or
zone-crossing) or either end node (an ACL on a firewall acts on traffic entering *and* leaving it). Preventive and detective controls
are applied as static hop-level interdiction (assumption). **Reactive controls (detection/response delay, isolation, vendor disable,
emergency containment) are NOT modelled yet** — they are listed under `controls.ignored`.

## 4. Monte Carlo (`simulation/engine.py`)
Independent-cascade (live-edge) formulation, per trial:
1. entry k compromised iff `U_k < p0_k`;
2. each transition t is live iff `U_t < p_t` (independent uniforms);
3. compromised set = nodes reachable from compromised entries over live transitions, BFS in deterministic order
   (sorted node ids / edge keys); each node is compromised once, so cycles terminate; the discovering transition is stored as
   the parent (attack path) with hop depth.

Uniforms come from `numpy.random.default_rng(seed)`; the matrix layout depends only on the structural transition table,
so runs with the same seed use **common random numbers**: strengthening controls can only shrink a trial's compromise set
(verified in tests; `paired.trials_larger_blast == 0`). Blocked relationships/controls set p to 0 rather than deleting hops
to keep this property. Defaults: 2,000 trials, maximum 10,000, seed 42.

## 5. Metrics (`SimulationResult`)
Per-node compromise probability (+Wilson 95% CI, mean hop depth, dominant parent), expected compromised components, expected
affected devices (sum of `device_count` of reached groups — an upper bound), P(reach ≥1 critical asset; criticality ≥ 5) and
per-asset probabilities, attack paths ranked by frequency (to scenario target assets), blast radius distribution
(components per trial: mean/median/p95/max, zones reached, histogram, conditional on entry compromise),
expected impact score, per-zone exposure, timing, and a visualization overlay (nodes, traversed transitions with real
traversal frequency, real sample-trial event logs).

Probability, impact and risk are separate: impact weight `w(criticality)` = {1:1, 2:2, 3:4, 4:8, 5:16} (hypothetical);
`risk_contribution = P(compromise)·w`; `expected_impact_score = Σ risk_contribution = E[Σ w over compromised nodes]`.

## 6. Before/after comparison
`compare()` runs variants (default: no controls, baseline, baseline + all candidate preventive controls relevant to the scenario)
with the same seed and trial count, reports deltas and paired per-trial statistics.

## 7. Measured performance (this dev machine, Python 3.10, single thread, best of 3; not a guarantee elsewhere)
| scenario | transitions | 2,000 trials | 10,000 trials |
|---|---|---|---|
| sc-student-device | 374 | 0.085 s | 0.497 s |
| sc-faculty-credential | 220 | 0.067 s | 0.415 s |
| sc-dependency-compromise | 410 | 0.112 s | 0.515 s |
| sc-vendor-compromise | 446 | 0.147 s | 0.657 s |

Reproduce: `python -m impactgraph.cli benchmark`.

## 8. Known limitations
- Reactive controls and time (detection/response delay) not modelled; detective controls act as static interdiction.
- Hop probabilities, condition probabilities, entry probabilities, control effectiveness and impact weights are unvalidated assumptions;
  no calibration or sensitivity sweep yet.
- Independent-edge assumption (no correlation between hops, e.g. one stolen credential enabling many accesses).
- Hairpin topology (core → perimeter firewall → WAF → DMZ) is retained in the graph; it is suppressed only probabilistically by the
  ACL/WAF/IDS controls (see test `test_hairpin_path_exists_and_acl_controls_reduce_it_without_hiding_it`).
- Results are stored in memory per API process (deterministic ids), not in a database.
- Availability/service-degradation impact (service_dependency) is not yet part of the impact score.
