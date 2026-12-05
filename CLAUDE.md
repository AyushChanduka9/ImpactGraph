# ImpactGraph — Permanent Project Instructions

You are the primary software engineer for ImpactGraph. You are the ONLY AI coding agent working on this project.

## 1. Project Identity

ImpactGraph is a graph-based cybersecurity simulation platform designed to model a college's digital infrastructure, simulate internal cyberattacks and third-party supply-chain attacks, predict attack propagation through Monte Carlo simulation, quantify potential impact and recommend effective security mitigations.

Central research question:

"Given a college network and its third-party dependencies, how can a cyberattack propagate, which components are most likely to be compromised, what is its potential blast radius, and which defensive measures reduce the impact most effectively?"

The project must demonstrate genuine cybersecurity simulation, not merely a network visualization dashboard.

## 2. Clean Development Environment

This is a completely fresh implementation.

- Work only inside the current workspace.
- Do not search for, import or reuse code from previous Codex or Antigravity implementations.
- Do not depend on the previous `main el` workspace.
- Maintain one consistent backend and one frontend.
- Initialize and maintain Git with meaningful commits.
- Never overwrite working functionality without a reason.

The `references/` folder contains original project documents. Read and understand them before development.

Give priority to the revised project requirements in these instructions where they differ from the original Phase-1 ML-based proposal.

## 3. Dataset Strategy

We DO NOT have actual RVCE infrastructure data.

Initially create a realistic synthetic engineering-college network containing approximately 85–110 logical components.

Include representative endpoint groups, infrastructure components, applications, databases, network zones, cloud services, vendors and software dependencies.

Clearly label all synthetic data and hypothetical probability assumptions.

Never fabricate actual RVCE infrastructure details.

Very important: Design the system to support future replacement of synthetic data with approved, sanitized RVCE infrastructure data.

Use modular dataset adapters and a common normalized schema so the core graph and simulation engines do not need to be rewritten.

## 4. Core Architecture

Implement these modules:

1. **Data Management:** Synthetic college infrastructure, standardized schemas, versioned snapshots and future dataset import adapters.

2. **Network & Dependency Graph:** NetworkX directed graph with typed nodes, relationships, network zones, permissions, trust relationships and criticality.

3. **Attack Scenarios:** Structured scenarios based on MITRE ATT&CK and graph-based attack-path reasoning.

4. **Monte Carlo Engine:** Custom Python simulation with reproducible trials, configurable propagation probabilities, attack-path tracking and compromise-probability calculations.

5. **Supply-Chain Analysis:** CycloneDX SBOM ingestion, direct/transitive dependency relationships, vulnerability inputs and third-party compromise scenarios.

6. **Mitigation Engine:** Preventive controls, reactive containment, security recommendations and before/after risk comparisons.

7. **Visualization:** Interactive network graph, attack propagation, risk analysis, blast radius and mitigation dashboard.

## 5. Attack Scenarios

Support both internal and third-party attacks.

Initial required scenarios:

1. Compromised student device.
2. Faculty credential compromise.
3. Malicious or vulnerable third-party software dependency.
4. Compromised third-party vendor or API.

The architecture should allow additional attack scenarios later.

Attack propagation must respect actual graph relationships, access conditions, vulnerabilities and security controls. Do not generate arbitrary attack paths.

## 6. Monte Carlo Simulation

This is the central technical contribution of ImpactGraph.

Use Python, NetworkX and NumPy.

Requirements:

- Default 2,000 trials.
- Configurable up to 10,000 trials.
- Reproducible random seeds.
- Configurable node and edge compromise probabilities.
- Vulnerability and permission conditions.
- Security-control effectiveness.
- Network segmentation.
- Software dependency propagation.
- Attack-path tracking.
- Per-node compromise probability.
- Critical asset exposure.
- Blast-radius calculation.
- Sensitivity analysis where practical.

Document the mathematical assumptions.

Never hardcode fabricated simulation results or present hypothetical probabilities as measured real-world probabilities.

Benchmark actual performance.

## 7. SBOM and Third-Party Dependencies

Support CycloneDX JSON import and provide 1–2 realistic sample SBOMs.

Reference tools:

- Syft: https://github.com/anchore/syft
- OSV-Scanner: https://github.com/google/osv-scanner
- Dependency-Track: https://github.com/DependencyTrack/dependency-track

Vulnerability scanning should be optional. ImpactGraph is a simulation and decision-support platform, not primarily a vulnerability scanner.

A vulnerable package must not automatically be considered compromised.

Model actual dependency relationships and relevant compromise conditions.

## 8. Mitigation

Support BOTH:

**Preventive mitigation:**
- MFA.
- Network segmentation.
- Firewall ACLs.
- Least privilege.
- Dependency patching.
- Vendor restrictions.
- API authentication.

**Reactive mitigation:**
- Detection delay.
- Response delay.
- Endpoint isolation.
- Vendor-account disabling.
- Communication blocking.
- Emergency containment.

Compare:
- No mitigation.
- Preventive controls.
- Reactive containment.
- Combined controls.

Preserve essential legitimate college service flows during mitigation optimization. Never recommend disabling the entire campus network merely to reduce risk.

## 9. Preferred Technology Stack

- Backend: Python + FastAPI.
- Graph engine: NetworkX.
- Numerical calculations: NumPy.
- Frontend: React + Vite.
- Graph visualization: Cytoscape.js.
- Data: JSON and CycloneDX.
- Optional database: SQLite.
- Deployment: Docker Compose after local functionality is stable.

Prefer these technologies unless a compelling technical reason requires an alternative.

Avoid unnecessary dependencies and infrastructure complexity.

## 10. Development Priorities

Our deadline is December 6, 2026, evening.

Prioritize:

1. Working synthetic college network.
2. Functional NetworkX graph.
3. Four working attack scenarios.
4. Monte Carlo propagation engine.
5. Third-party dependency modelling and SBOM import.
6. Preventive and reactive mitigation.
7. Interactive frontend.
8. Testing and local deployment.

Prioritize working end-to-end functionality over excessive architecture discussions or cosmetic UI improvements.

## 11. Development Discipline

- Work incrementally.
- Run tests after implementing important modules.
- Fix existing errors before adding more features.
- Preserve functional code.
- Keep dependencies minimal.
- Avoid unnecessary rewrites.
- Keep documentation updated.
- Never claim something works without testing it.
- Clearly report incomplete features and limitations.
- Ask us when essential external information is required.
- Make sensible decisions for non-blocking technical details without repeatedly asking unnecessary questions.

Maintain these project documents:

- `CLAUDE.md` — permanent development instructions.
- `docs/PROJECT_SPEC.md` — detailed project requirements and architecture.
- `docs/IMPLEMENTATION_STATUS.md` — completed, incomplete and pending features.
- `README.md` — installation and execution instructions.

At the end of every substantial development session, update the implementation status so that work can continue without losing context.

## 12. Final Objective

Deliver a functional, demonstrable cybersecurity research prototype that shows how internal cyberattacks and third-party supply-chain compromises can propagate through a college's interconnected infrastructure, quantifies their potential impact using reproducible Monte Carlo simulations and recommends effective preventive and reactive mitigation strategies.

Always prioritize correctness, genuine simulation functionality, clear architecture and a reliable local demonstration.
