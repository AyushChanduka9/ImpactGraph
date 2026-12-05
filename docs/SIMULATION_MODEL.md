# Simulation Model (Milestones 2-3)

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
- Reactive containment is modelled (section 9) with a coarse discrete time model; *detective* controls (IDS, SIEM) still act only as
  static hop interdiction, they do not drive the reactive timeline.
- Hop probabilities, condition probabilities, entry probabilities, control effectiveness and impact weights are unvalidated assumptions;
  no calibration or sensitivity sweep yet.
- Independent-edge assumption (no correlation between hops, e.g. one stolen credential enabling many accesses).
- Hairpin topology (core → perimeter firewall → WAF → DMZ) is retained in the graph; it is suppressed only probabilistically by the
  ACL/WAF/IDS controls (see test `test_hairpin_path_exists_and_acl_controls_reduce_it_without_hiding_it`).
- Results are stored in memory per API process (deterministic ids), not in a database.
- Availability/service-degradation is reported separately (section 11) and is deliberately NOT folded into the impact score.

## 9. Time-based reactive containment (Milestone 3; `simulation/reactive.py`, `engine.py`)
**Time model (assumption).** One attack hop = one discrete step. A node discovered by a hop at BFS depth `d` is compromised at step
`d` (entry points at step 0). The engine now runs a level-order BFS (one hop per step), which gives the same live-edge distribution as
before: the uniform draw layout is unchanged, so every non-reactive result from Milestone 2 is bit-identical (88 old tests unchanged).

Per trial, with `tau` = step at which the configured **trigger** first occurs in that trial:

| step | event | formula |
|---|---|---|
| 0 | initial compromise | entry points |
| 1 | propagation | hops complete one per step |
| 2 | detection | `tau + detection_delay` (default 2) |
| 3 | containment initiated | detection `+ response_delay` (default 1) |
| 4 | isolation effective | response `+ isolation_delay` (default 1) |

A hop completing at step `s >= effective step` uses `p_post = p * (1 - c_t)`; earlier hops and every already-compromised component
are untouched (compromise is never reverted). `c_t = 1 - prod(1 - eff_a)` over the containment actions `a` whose scope blocks the
transition (residual-risk combination, as for preventive controls). Triggers: `first_compromise` (tau=0), `compromise_count`,
`critical_asset`, `watched_nodes`, `zone_reached`; a trial where the trigger never occurs is never contained. Detection is a
**deterministic trigger event** plus an optional assumed `detection_probability` (default 1.0, drawn from a *separate* RNG stream
`default_rng([seed, 7919])`, so attack draws stay identical with/without reactive). There is no ML and no random fabricated alert.

**Five containment actions** (each compiled into a set of blocked *relationships*, per its own scope):
`endpoint_isolation` (outgoing relationships of endpoint groups in the targeted zones), `vendor_account_disable` (outgoing
relationships of targeted vendors), `communication_block` (api_integration/trust relationships of targeted API/cloud nodes),
`emergency_containment` (cross-zone logical/network relationships of the targeted zones), `application_isolation` (built-in; non-essential
outgoing relationships of application servers). `affected_nodes` / `affected_relationships` override the scope; unknown ids are rejected.
Assumed effectiveness, cost and operational-impact values are HYPOTHETICAL (`containment_effectiveness` overrides every action).

**Counterfactual.** `reactive_report` re-runs the same seed without containment and reports trials with fewer / equal / more
compromises (always 0 more: common random numbers + monotone p), compromised-before / after-effective counts, isolated components and
one real sample timeline. Limitation: containment does not re-evaluate network-path preconditions of logical hops; it blocks the
selected relationships directly.

## 10. SBOM / supply-chain integration (`sbom/`)
**Parsing (`parser.py`).** CycloneDX JSON 1.4-1.6 only (`bomFormat`, `specVersion` checked; all structural errors collected and returned
together). Components of type library/framework/application/container/platform are packages; others (e.g. `file`) are skipped with a
warning. PURLs are canonicalised (lower-case, qualifiers/subpath dropped, PyPI `_`->`-`); a component without PURL gets a derived
`pkg:generic/name@version` identity with a warning. Duplicate components are merged. Nested `components` are treated as bundled with their
parent (transitive dependency of the parent). `dependencies[].dependsOn` entries pointing to unknown refs are reported as
*unresolved* (never silently created); self-dependencies and cycles are reported as *invalid relationships* and dropped
(packages must form a DAG). Scope: reachable from the root component = direct (distance 1) / transitive; components not reachable
from the root stay `unattached` (no edge to an application is invented). With no dependency graph at all, every component is assumed
direct (warning).

**Vulnerabilities** are imported only if the SBOM supplies them (CycloneDX `vulnerabilities[]`); a missing score is mapped to a
documented severity band value and flagged. Nothing is looked up online (no feed, no Dependency-Track) and nothing is invented.
A package carrying a vulnerability is **not** compromised: it only gets the noisy-OR uplift of the per-hop probability and still needs a
scenario entry/propagation event.

**Normalization / graph integration (`importer.py`).** Packages become `software_dependency` nodes (zone `z-software`,
`synthetic=false`, id `pkg-<eco>-<name>-<version>`), matched to existing nodes by canonical PURL or `name@version` (existing ids reused,
vulnerabilities merged, never duplicated). Edges follow the existing convention **consumer -> package** (application -> direct package,
package -> its dependency); an `ven-open-source-registries -> package` supply edge is added for new packages; the assumed hop
probability is 0.30 (HYPOTHETICAL). Edges already in the dataset are skipped, new edges that would close a cycle with existing package
edges are rejected and reported. Compromise propagates **package -> consumer** only through the scenario rule `package-to-consumer`
(`direction=reverse` on `software_dependency` edges); an application never compromises its own dependencies. Imports are stored as
JSON in `IMPACTGRAPH_DATA_DIR` (default `backend/data_store`), identified by the SBOM content hash (re-upload = no duplicates), and
re-applied to the base dataset in upload order (`merged_dataset`), so deleting an SBOM removes exactly its contributions.

## 11. Availability / continuity analysis (`simulation/availability.py`, `continuity/guard.py`)
Cyber metrics (compromise probability, blast radius, impact) and service-availability metrics are reported in separate blocks
(`summary` vs `availability`). A service (application) is *potentially affected* in a trial if it, or one of its essential dependencies
(essential data_access / authentication / service_dependency / api_integration relationships and its hosting platform), is compromised
- an integrity/availability risk indicator, not a measured outage. Reported: per-service probabilities, expected services and
essential services (criticality >= 4) potentially affected, P(any essential service affected), disrupted critical dependencies.

**Hard continuity rules** (`continuity_rules.json`, 10): Student -> Portal and LMS, Faculty -> Portal and LMS, Admin -> ERP,
Finance application -> Payment gateway, Application server -> required database, Applications -> required authentication.
`evaluate_cut` returns an explained verdict for any proposed set of cut relationships/nodes. A cut is **inadmissible** if it breaks a
rule, removes an essential relationship, cuts more than 50% of all `network_connection` edges, or removes more than 25% of the nodes
("never disconnect the whole network"). Reactive actions pass through `ContinuityGuard.greedy_admissible` (sorted ids, order dependent
by design: deterministic), which keeps each candidate cut only if every rule still holds *and* the cumulative network-cut limit
is respected; rejected candidates are returned with the reason. `SimulationConfig.blocked_relationships` is rejected with
HTTP 422 when `enforce_continuity=true` and the cut is inadmissible (default off to keep what-if analysis possible; results then
carry `availability.continuity.violations`).

## 12. Mitigation strategy comparison (`simulation/mitigation.py`)
Five strategies are simulated with the **same seed and trials** (common random numbers): `no_mitigation`, `baseline_controls`,
`candidate_preventive` (baseline + candidate preventive controls relevant to the scenario), `reactive_containment` (baseline + time-based
containment), `combined`. Reported per strategy: expected compromised components, P(critical asset), expected impact, blast radius
(mean/p95), detection step, containment effective step, components compromised before containment, services affected, essential
service continuity (hard rules, legitimate paths preserved), implementation cost, operational-impact index, relative risk reduction vs
no mitigation and vs baseline, and per-trial paired counts. **Ranking is transparent, not a composite score:** inadmissible strategies
are excluded and listed; admissible ones are sorted by residual expected impact (ties: lower cost, then name); cost and
operational impact are shown beside each rank; Pareto-efficient strategies on (impact, cost, ops) are flagged; a second list orders by impact
reduction per cost unit. `rank_controls` gives the one-at-a-time marginal value of each preventive control / containment action.
Costs (relative effort units) and operational-impact indices are HYPOTHETICAL.

## 13. Time-model benchmark (Milestone 3; this dev machine, best of 5, `python -m impactgraph.cli benchmark --reactive`)
Raw output: `docs/BENCHMARK_MILESTONE3.txt`. Mode `neutral` = reactive model with effectiveness 0 (identical cascade to `static`), which
isolates the time-model cost; `reactive` = default containment (shorter cascades). Trial-loop seconds:

| scenario | trials | static | neutral | overhead |
|---|---|---|---|---|
| sc-student-device | 2,000 / 10,000 | 0.087 / 0.680 | 0.166 / 0.729 | +92% / +7% |
| sc-faculty-credential | 2,000 / 10,000 | 0.052 / 0.329 | 0.082 / 0.442 | +57% / +34% |
| sc-dependency-compromise | 2,000 / 10,000 | 0.112 / 0.620 | 0.141 / 0.775 | +26% / +25% |
| sc-vendor-compromise | 2,000 / 10,000 | 0.092 / 0.614 | 0.094 / 0.666 | +3% / +8% |

Time-model overhead in the trial loop is roughly +3% to +34% at 10,000 trials (the 2,000-trial figures are dominated by timing noise
of a ~0.1 s run). A reactive run also pays a fixed ~0.05-0.2 s for compiling containment actions (continuity guard) and ~1x extra for the
counterfactual re-run in `reactive_report`; total wall time stays <= 0.9 s at 10,000 trials. A five-strategy comparison costs about
five runs plus these fixed costs. Timings are machine dependent.

## 14. Additional limitations (Milestone 3)
- 1 hop = 1 step is a coarse abstraction; real attackers do not move at a uniform speed and detection is not a function of hop count.
- Detection is a deterministic trigger + assumed probability; it does not model alert quality, analyst workload or dwell time distributions.
- Containment effectiveness/cost/operational impact are hypothetical and not calibrated.
- Greedy admissible cuts depend on relationship-id order (deterministic, but not guaranteed to be the maximum admissible cut).
- Availability is an exposure indicator (service or its essential dependency compromised), not a queueing/outage model; containment
  side effects on availability appear only through the continuity checks and the operational-impact index.
- Sample SBOMs are hand-authored in Syft's CycloneDX layout (Syft was unavailable); their dependency edges and package versions are
  illustrative, vulnerability ids are `SYN-SBOM-*`. Real SBOMs must be generated with `syft dir:<app> -o cyclonedx-json`.
- SBOM-derived hop probability (0.30) is one global assumption; VEX/reachability information is not used.

## 15. Relation to the ML detection layer (Milestone 6)
The simulation engine is unchanged by the ML layer. The ML layer only *proposes* a scenario and an entry component after an anomaly flag, an attack classification
and a user confirmation; the engine then uses the scenario's own configured entry probability. ML scores/confidences are never mixed into transition or entry
probabilities, and the reactive-containment "detection" described in section 9 remains a deterministic trigger event (no ML). See `docs/ML_DETECTION.md`.
