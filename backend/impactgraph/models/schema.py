"""Standardized (normalized) ImpactGraph data model.

Every dataset adapter (synthetic campus, future RVCE data, ...) must produce a
:class:`NormalizedDataset`.  The graph builder and (future) simulation engine only
ever consume this schema, so replacing the data source never touches them.

All probabilities / effectiveness values in the model are *assumptions* supplied by
the dataset author; they are never measured real-world values.
"""
from __future__ import annotations

import hashlib
import json
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class StrEnum(str, Enum):
    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.value


class NodeType(StrEnum):
    INFRASTRUCTURE_ASSET = "infrastructure_asset"  # servers, identity services, backup, SIEM...
    APPLICATION = "application"
    DATABASE = "database"
    NETWORK_DEVICE = "network_device"  # routers, switches, firewalls, APs, IDS
    ENDPOINT_GROUP = "endpoint_group"  # representative group of devices
    VENDOR = "vendor"  # external organisation
    API = "api"  # external or internal API endpoint
    CLOUD_SERVICE = "cloud_service"
    SOFTWARE_DEPENDENCY = "software_dependency"  # package / library (SBOM component)
    EXTERNAL_NETWORK = "external_network"  # internet, ISPs


class RelationshipType(StrEnum):
    NETWORK_CONNECTION = "network_connection"  # L2/L3 reachability / permitted flow
    ACCESS = "access"  # logical access permission (user/admin/service)
    AUTHENTICATION = "authentication"  # source authenticates against target identity service
    DATA_ACCESS = "data_access"  # source reads/writes target data store
    HOSTED_ON = "hosted_on"  # source runs on target platform (shared fate)
    SERVICE_DEPENDENCY = "service_dependency"  # source needs target to function
    TRUST = "trust"  # trust / credential / federation relationship
    SOFTWARE_DEPENDENCY = "software_dependency"  # consumer -> package (direct/transitive)
    VENDOR_SUPPLIES = "vendor_supplies"  # vendor -> product/service/package it supplies
    API_INTEGRATION = "api_integration"  # application -> API it calls
    MANAGEMENT = "management"  # administrative / remote-management channel


class Permission(StrEnum):
    NONE = "none"
    READ = "read"
    WRITE = "write"
    EXECUTE = "execute"
    ADMIN = "admin"


class ControlType(StrEnum):
    # preventive
    MFA = "mfa"
    NETWORK_SEGMENTATION = "network_segmentation"
    FIREWALL_ACL = "firewall_acl"
    LEAST_PRIVILEGE = "least_privilege"
    DEPENDENCY_PATCHING = "dependency_patching"
    VENDOR_RESTRICTION = "vendor_restriction"
    API_AUTHENTICATION = "api_authentication"
    # detective
    IDS_MONITORING = "ids_monitoring"
    ENDPOINT_PROTECTION = "endpoint_protection"
    # reactive
    DETECTION_DELAY = "detection_delay"
    RESPONSE_DELAY = "response_delay"
    ENDPOINT_ISOLATION = "endpoint_isolation"
    VENDOR_ACCOUNT_DISABLE = "vendor_account_disable"
    COMMUNICATION_BLOCK = "communication_block"
    EMERGENCY_CONTAINMENT = "emergency_containment"


class ControlCategory(StrEnum):
    PREVENTIVE = "preventive"
    DETECTIVE = "detective"
    REACTIVE = "reactive"


class Vulnerability(BaseModel):
    """Vulnerability input attached to a node.

    A vulnerability is only a *condition* that can enable compromise; its presence
    never means the node is compromised.  Synthetic IDs use the ``SYN-`` prefix.
    """

    id: str
    title: str = ""
    cvss: float = Field(ge=0, le=10)
    exploit_available: bool = False
    patch_available: bool = True
    affected_versions: Optional[str] = None
    description: str = ""


class Zone(BaseModel):
    id: str
    name: str
    trust_level: int = Field(ge=0, le=5, description="0 = untrusted ... 5 = most trusted")
    description: str = ""
    kind: str = "internal"  # external | perimeter | internal | dmz | third_party | software


class Node(BaseModel):
    model_config = ConfigDict(use_enum_values=False)

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9\-]*$")
    name: str
    type: NodeType
    subtype: str = ""
    zone: str
    criticality: int = Field(ge=1, le=5, description="1 = low ... 5 = mission critical")
    description: str = ""
    attributes: dict[str, Any] = Field(default_factory=dict)
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    # software_dependency specific
    purl: Optional[str] = None
    version: Optional[str] = None
    ecosystem: Optional[str] = None
    synthetic: bool = True


class Relationship(BaseModel):
    """Directed, typed relationship.  Direction is meaningful and never implied reversed."""

    id: str
    source: str
    target: str
    type: RelationshipType
    description: str = ""
    protocol: Optional[str] = None
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    permission: Permission = Permission.NONE
    trust_level: int = Field(default=0, ge=0, le=5, description="Trust the target places in the source")
    requires: list[str] = Field(default_factory=list, description="Conditions: credential, vulnerability, ...")
    essential: bool = Field(default=False, description="Needed for a legitimate college service")
    dependency_scope: Optional[str] = Field(default=None, description="direct | transitive (software deps)")
    assumed_propagation_probability: Optional[float] = Field(
        default=None, ge=0, le=1,
        description="HYPOTHETICAL per-hop compromise probability assumption; not measured data.",
    )
    attributes: dict[str, Any] = Field(default_factory=dict)


class SecurityControl(BaseModel):
    id: str
    name: str
    type: ControlType
    category: ControlCategory
    deployed: bool = Field(description="True = part of baseline; False = candidate mitigation")
    targets_nodes: list[str] = Field(default_factory=list)
    targets_zones: list[str] = Field(default_factory=list)
    targets_relationships: list[str] = Field(default_factory=list)
    assumed_effectiveness: float = Field(ge=0, le=1, description="HYPOTHETICAL risk reduction assumption")
    implementation_cost: float = Field(0, ge=0, description="HYPOTHETICAL relative effort units (0 = already deployed / sunk)")
    operational_impact: float = Field(0, ge=0, le=1, description="HYPOTHETICAL usability/operations burden index 0-1")
    parameters: dict[str, Any] = Field(default_factory=dict)
    description: str = ""


class Selector(BaseModel):
    ids: list[str] = Field(default_factory=list)
    zones: list[str] = Field(default_factory=list)
    types: list[NodeType] = Field(default_factory=list)


class ContinuityRule(BaseModel):
    """Configurable essential college service flow.

    kind = "reachability": every node of ``sources`` must reach every node of ``targets``
        using only edges whose type is in ``allowed_edge_types``.
    kind = "required_dependencies": for every node matched by ``sources``, all outgoing
        edges of ``relationship_types`` flagged ``essential`` must remain intact
        (optionally restricted to targets matching ``targets``).
    """

    id: str
    name: str
    description: str = ""
    kind: str = Field(pattern=r"^(reachability|required_dependencies)$")
    sources: Selector
    targets: Selector = Field(default_factory=Selector)
    allowed_edge_types: list[RelationshipType] = Field(default_factory=list)
    relationship_types: list[RelationshipType] = Field(default_factory=list)

PERMISSION_RANK = {"none": 0, "read": 1, "write": 2, "execute": 2, "admin": 3}


class EntryPoint(BaseModel):
    node: str
    initial_probability: float = Field(ge=0, le=1, description="HYPOTHETICAL P(entry node compromised) per trial")
    rationale: str = ""


class VulnerabilityConditions(BaseModel):
    """How vulnerabilities on a *target* node raise hop success probability (never CVSS-as-probability)."""

    enabled: bool = True
    max_uplift: float = Field(0.5, ge=0, le=1, description="HYPOTHETICAL max per-vulnerability exploit success")
    unexploited_maturity_factor: float = Field(0.35, ge=0, le=1, description="scale when no public exploit exists")


class TransitionRule(BaseModel):
    """Declares that a relationship type is traversable by the attacker in this scenario.

    ``direction='forward'``: attacker on edge.source may move to edge.target (as stored).
    ``direction='reverse'``: attacker on edge.target may move to edge.source (e.g. a compromised
    package reaching the applications that depend on it).
    """

    id: str
    relationship_type: RelationshipType
    direction: str = Field("forward", pattern=r"^(forward|reverse)$")
    min_permission: Permission = Permission.NONE
    source_types: list[NodeType] = Field(default_factory=list, description="attacker-side node types (empty = any)")
    target_types: list[NodeType] = Field(default_factory=list, description="victim-side node types (empty = any)")
    requires_network_path: bool = Field(False, description="logical channel also needs a network_connection path")
    base_probability_override: Optional[float] = Field(None, ge=0, le=1)
    default_probability: float = Field(0.1, ge=0, le=1, description="used when the edge carries no probability")
    probability_scale: float = Field(1.0, ge=0)
    rationale: str = ""


class AttackScenario(BaseModel):
    id: str
    name: str
    category: str
    description: str
    mitre_techniques: list[str] = Field(default_factory=list)
    entry_points: list[EntryPoint]
    applicable_node_types: list[NodeType]
    transition_rules: list[TransitionRule]
    preconditions: list[str] = Field(default_factory=list)
    required_permissions: list[str] = Field(default_factory=list)
    condition_probabilities: dict[str, float] = Field(
        default_factory=dict,
        description="HYPOTHETICAL P(attacker satisfies an edge 'requires' condition); missing = unsatisfiable")
    vulnerability_conditions: VulnerabilityConditions = Field(default_factory=VulnerabilityConditions)
    probability_scale: float = Field(1.0, ge=0)
    relevant_control_types: list[ControlType] = Field(default_factory=list)
    target_assets: list[str] = Field(default_factory=list)
    potential_impact: list[str] = Field(default_factory=list)
    assumptions: str = "All probabilities are HYPOTHETICAL model assumptions, not measured values."


class DatasetMetadata(BaseModel):
    dataset_id: str
    name: str
    version: str
    schema_version: str = "1.0"
    source_adapter: str
    synthetic: bool
    description: str = ""
    disclaimer: str = ""


class NormalizedDataset(BaseModel):
    metadata: DatasetMetadata
    zones: list[Zone]
    nodes: list[Node]
    relationships: list[Relationship]
    controls: list[SecurityControl] = Field(default_factory=list)
    continuity_rules: list[ContinuityRule] = Field(default_factory=list)
    scenarios: list[AttackScenario] = Field(default_factory=list)

    def fingerprint(self) -> str:
        """Stable SHA-256 of the canonical JSON; identifies a dataset snapshot."""
        payload = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode()).hexdigest()
