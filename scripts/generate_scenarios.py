"""Authoring helper: writes data/synthetic_campus/scenarios.json (HYPOTHETICAL scenario assumptions).

Usage: python scripts/generate_scenarios.py backend/impactgraph/data/synthetic_campus
The JSON file is the source of truth; this script only avoids repeating shared rule definitions.
"""
import json
import sys
from pathlib import Path

OUT = Path(sys.argv[1])
ALL_TYPES = ["infrastructure_asset", "application", "database", "network_device", "endpoint_group",
             "vendor", "api", "cloud_service", "software_dependency"]  # external_network is never compromised
TARGETS = ["app-erp", "app-finance", "app-exam-mgmt", "db-student-records", "db-erp", "db-finance", "db-exam",
           "db-identity", "svc-ad", "svc-sso-idp", "svc-vm-cluster"]
IMPACT = ["Confidentiality/integrity loss of student, exam and financial records",
          "Loss of identity services (SSO/directory) blocking all applications",
          "Disruption of examination and fee-payment operations"]


def rule(id, rel, direction="forward", net=False, perm="none", override=None, scale=1.0, src=None, tgt=None, why="", default=0.1):
    return dict(id=id, relationship_type=rel, direction=direction, min_permission=perm, source_types=src or [],
                target_types=tgt or [], requires_network_path=net, base_probability_override=override,
                default_probability=default, probability_scale=scale, rationale=why)


NET = rule("net-lateral", "network_connection", why="Lateral movement over permitted network flows")
ACC = rule("access-use", "access", net=True, perm="read", why="Use of an existing logical access permission (needs a network path)")
AUTH = rule("auth-abuse", "authentication", net=True, perm="read", why="Abuse of a compromised host's identity-service session/tokens")
DATA = rule("data-access", "data_access", net=True, perm="read", why="Use of application/service data-store credentials")
MGMT = rule("mgmt-channel", "management", net=True, perm="read", why="Abuse of administrative/management channel")
TRUST = rule("trust-abuse", "trust", net=True, why="Impersonation/abuse of a trust relationship (source vouches for target)")
HOST_UP = rule("hypervisor-escape", "hosted_on", override=0.05, why="Guest-to-host escape: rare, low assumed probability")
HOST_DOWN = rule("hypervisor-takeover", "hosted_on", direction="reverse", override=0.8,
                 why="Compromised host/platform controls every guest it hosts (shared fate)")
API_FWD = rule("api-call-abuse", "api_integration", net=True, why="Compromised application abuses its API credentials")
API_REV = rule("api-response-poisoning", "api_integration", direction="reverse", scale=2.0,
               why="Compromised external API poisons responses/tokens consumed by the calling application")
SW_REV = rule("package-to-consumer", "software_dependency", direction="reverse",
              why="Edge is consumer->package; a compromised package affects its consumers (reverse), incl. transitive chains")
VSUP = rule("vendor-to-product", "vendor_supplies", scale=3.0, src=["vendor"],
            why="Compromised vendor can tamper with the product/service/package it supplies (not with unrelated assets)")

COMMON_CTRL = ["mfa", "network_segmentation", "firewall_acl", "least_privilege", "dependency_patching", "vendor_restriction",
               "api_authentication", "ids_monitoring", "endpoint_protection"]
SC = []

SC.append(dict(
    id="sc-student-device", name="Compromised student device", category="internal_endpoint_compromise",
    description="Malware or a stolen session on an unmanaged student device (laptop/mobile/BYOD) is used to pivot into campus services.",
    mitre_techniques=["T1078 Valid Accounts", "T1021 Remote Services", "T1210 Exploitation of Remote Services", "T1550 Use Alternate Authentication Material"],
    entry_points=[dict(node="stu-ep-laptops", initial_probability=0.6, rationale="large unmanaged population"),
                  dict(node="stu-ep-mobiles", initial_probability=0.4, rationale="mobile-only, limited access"),
                  dict(node="stu-ep-byod", initial_probability=0.8, rationale="legacy/unpatched OS")],
    applicable_node_types=ALL_TYPES,
    transition_rules=[NET, ACC, AUTH, DATA, MGMT, TRUST, HOST_UP, HOST_DOWN, API_FWD],
    preconditions=["Attacker controls code on a student device group", "Network reachability from the student zone to the target"],
    required_permissions=["Logical access edges need >= read permission", "Management edges need >= read permission and admin credentials"],
    condition_probabilities=dict(credential=0.5, admin_credential=0.1, server_compromise=0.8, api_credential=0.3),
    relevant_control_types=COMMON_CTRL, target_assets=TARGETS, potential_impact=IMPACT))

SC.append(dict(
    id="sc-faculty-credential", name="Faculty credential compromise", category="credential_compromise",
    description="Phished/stolen faculty credentials are replayed against portals, VPN and file shares. No malware on the device is assumed, so raw network lateral movement is NOT used.",
    mitre_techniques=["T1566 Phishing", "T1078 Valid Accounts", "T1021 Remote Services", "T1550 Use Alternate Authentication Material"],
    entry_points=[dict(node="fac-ep-laptops", initial_probability=0.5), dict(node="fac-ep-desktops", initial_probability=0.3),
                  dict(node="fac-ep-research", initial_probability=0.25), dict(node="fac-ep-hod", initial_probability=0.15,
                  rationale="smaller group but higher privilege")],
    applicable_node_types=ALL_TYPES,
    transition_rules=[ACC, AUTH, DATA, TRUST, MGMT, HOST_UP, HOST_DOWN, API_FWD],
    preconditions=["Attacker holds valid faculty credentials", "Target service reachable (campus or via VPN)"],
    required_permissions=["Only access edges the faculty identity actually holds (>= read)"],
    condition_probabilities=dict(credential=0.9, admin_credential=0.05, server_compromise=0.8, api_credential=0.3),
    relevant_control_types=COMMON_CTRL, target_assets=TARGETS, potential_impact=IMPACT))

pk = lambda n, p: dict(node=f"pkg-{n}", initial_probability=p)
SC.append(dict(
    id="sc-dependency-compromise", name="Malicious or vulnerable third-party dependency", category="software_supply_chain",
    description="A package used by campus applications is malicious/exploited. Because edges are consumer->package, the package-to-consumer step traverses dependency edges in REVERSE; a vulnerable package is only an entry candidate, never automatically compromised.",
    mitre_techniques=["T1195.001 Compromise Software Dependencies and Development Tools", "T1195.002 Compromise Software Supply Chain", "T1190 Exploit Public-Facing Application"],
    entry_points=[pk("log4j-core", 0.45), pk("commons-text", 0.35), pk("lodash", 0.30), pk("moodle-plugin-quiz", 0.30),
                  pk("openssl", 0.25), pk("jackson-databind", 0.20), pk("pillow", 0.15), pk("urllib3", 0.10)],
    applicable_node_types=ALL_TYPES,
    transition_rules=[SW_REV, NET, ACC, AUTH, DATA, MGMT, TRUST, HOST_UP, HOST_DOWN, API_FWD],
    preconditions=["Package is present in the consumer's dependency tree (direct or transitive)", "Consumer loads/executes the package"],
    required_permissions=["Code execution inside the consumer inherits the consumer's own access edges"],
    condition_probabilities=dict(package_compromise=1.0, credential=0.3, admin_credential=0.1, server_compromise=0.8, api_credential=0.3),
    relevant_control_types=COMMON_CTRL, target_assets=TARGETS, potential_impact=IMPACT))

SC.append(dict(
    id="sc-vendor-compromise", name="Compromised third-party vendor or external API", category="third_party_compromise",
    description="A vendor or externally hosted API is compromised. Vendor reach is limited to explicit supply/access/management/trust/API relationships; it never receives blanket network access.",
    mitre_techniques=["T1199 Trusted Relationship", "T1195 Supply Chain Compromise", "T1078 Valid Accounts"],
    entry_points=[dict(node="ven-managed-it", initial_probability=0.30, rationale="privileged remote access"),
                  dict(node="ven-erp", initial_probability=0.30), dict(node="ven-library-saas", initial_probability=0.30),
                  dict(node="ven-payment-gateway", initial_probability=0.20), dict(node="ven-sms-provider", initial_probability=0.25),
                  dict(node="ven-open-source-registries", initial_probability=0.10),
                  dict(node="api-erp-vendor-sync", initial_probability=0.20), dict(node="api-payment-gateway", initial_probability=0.15)],
    applicable_node_types=ALL_TYPES,
    transition_rules=[VSUP, SW_REV, ACC, MGMT, TRUST, API_REV, AUTH, DATA, HOST_UP, HOST_DOWN, API_FWD,
                      rule("net-lateral-internal", "network_connection",
                           src=["network_device", "infrastructure_asset", "application", "database", "endpoint_group"],
                           why="Once inside, lateral movement uses internal flows; vendor/API/cloud nodes themselves do not hop over the network")],
    preconditions=["Vendor/API credentials or code are attacker-controlled", "Relationship exists in the graph (no implicit access)"],
    required_permissions=["Vendor access/management edges need vendor credentials", "Vendor supply edges are limited to products the vendor supplies"],
    condition_probabilities=dict(vendor_credential=0.6, credential=0.2, admin_credential=0.1, server_compromise=0.8,
                                 api_credential=0.5, package_compromise=1.0),
    relevant_control_types=COMMON_CTRL, target_assets=TARGETS + ["api-payment-gateway"], potential_impact=IMPACT))

(OUT / "scenarios.json").write_text(json.dumps(SC, indent=1) + "\n", encoding="utf-8")
print(len(SC), "scenarios written")
