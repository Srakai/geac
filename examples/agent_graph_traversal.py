"""
GEAC Example: Federated Multi-System Agent Graph Traversal

Demonstrates access control for LLM agents traversing across:
1. Multiple tenants within a system
2. Multiple independent systems with federation agreements
3. Cross-system data references with varying trust levels

This is the 2026+ scenario where agents navigate federated enterprise graphs:

    System A (HR)          System B (CRM)         System C (Partner)
         │                      │                       │
    Employee ──────────────► Contact ◄──────────── ExternalUser
         │                      │                       │
    Department                Deal                  Inventory
         │                      │                       │
    Project ◄─────────────► Activity               Shipment

Each system has its own auth domain. Federation enables cross-system traversal
with field-level access control at every boundary.

Run: python examples/agent_graph_traversal.py
"""

from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Set
from enum import Enum

from geac import (
    AccessContext,
    AccessAction,
    DataclassModel,
    DumpQuery,
    Mutator,
    build_schema,
    ModelSchema,
)


# =============================================================================
# Federation Infrastructure
# =============================================================================


class TrustLevel(str, Enum):
    """Trust level between federated systems."""

    NONE = "none"  # No access
    METADATA = "metadata"  # IDs and names only
    SUMMARY = "summary"  # Non-sensitive fields
    FULL = "full"  # Complete access (rare)


@dataclass
class FederationAgreement:
    """Defines trust between two systems."""

    source_system: str
    target_system: str
    trust_level: TrustLevel
    allowed_agent_patterns: List[str]  # e.g., ["agent-*-v3", "agent-enterprise-*"]
    field_restrictions: Dict[str, List[str]]  # model -> blocked fields
    expires_at: Optional[str] = None


@dataclass
class SystemIdentity:
    """Identity within a specific system's auth domain."""

    system_id: str
    principal_id: str
    roles: List[str] = field(default_factory=list)
    delegated_by: Optional[str] = None  # For agent delegation chains


@dataclass
class FederatedPrincipal:
    """
    Agent identity that spans multiple systems.
    Maps a single agent to identities in each federated system.
    """

    agent_id: str
    home_system: str
    system_identities: Dict[str, SystemIdentity] = field(default_factory=dict)
    active_agreements: List[FederationAgreement] = field(default_factory=list)

    def get_identity_for_system(self, system_id: str) -> Optional[SystemIdentity]:
        return self.system_identities.get(system_id)

    def get_trust_level(self, target_system: str) -> TrustLevel:
        for agreement in self.active_agreements:
            if agreement.target_system == target_system:
                return agreement.trust_level
        return TrustLevel.NONE


# =============================================================================
# System A: HR System (Internal)
# =============================================================================


@dataclass
class Employee(DataclassModel):
    """Employee in HR system - source of truth for identity."""

    id: str
    system_id: str  # "hr-system"
    name: str
    email: str
    department_id: str
    title: str
    salary: float
    ssn: str
    manager_id: Optional[str] = None
    external_crm_contact_id: Optional[str] = None  # Cross-system reference
    authorized_agents: List[str] = field(default_factory=list)

    @classmethod
    def get_schema(cls) -> ModelSchema:
        return (
            build_schema("Employee")
            .field("id")
            .public()
            .field("system_id")
            .public()
            .field("name")
            .readable_by("@id", "@manager_id", "@authorized_agents")
            .field("email")
            .readable_by("@id", "@manager_id", "@authorized_agents")
            .field("department_id")
            .readable_by("@id", "@manager_id", "@authorized_agents")
            .field("title")
            .readable_by("@id", "@manager_id", "@authorized_agents")
            .field("salary")
            .readable_by("@id", "@manager_id")  # NO agent access
            .field("ssn")
            .readable_by("@id")  # Only self
            .field("manager_id")
            .readable_by("@id", "@manager_id", "@authorized_agents")
            .field("external_crm_contact_id")
            .readable_by("@id", "@manager_id", "@authorized_agents")
            .field("authorized_agents")
            .readable_by("@id", "@manager_id")
            .build()
        )


@dataclass
class HRDepartment(DataclassModel):
    """Department in HR system."""

    id: str
    system_id: str
    name: str
    head_id: str
    budget: float
    cost_center: str
    employee_ids: List[str] = field(default_factory=list)
    authorized_agents: List[str] = field(default_factory=list)

    @classmethod
    def get_schema(cls) -> ModelSchema:
        return (
            build_schema("HRDepartment")
            .field("id")
            .public()
            .field("system_id")
            .public()
            .field("name")
            .readable_by("@head_id", "@employee_ids", "@authorized_agents")
            .field("head_id")
            .readable_by("@head_id", "@employee_ids", "@authorized_agents")
            .field("budget")
            .readable_by("@head_id")  # Financial - no agents
            .field("cost_center")
            .readable_by("@head_id")
            .field("employee_ids")
            .readable_by("@head_id", "@authorized_agents")
            .field("authorized_agents")
            .readable_by("@head_id")
            .build()
        )


# =============================================================================
# System B: CRM System (Internal)
# =============================================================================


@dataclass
class Contact(DataclassModel):
    """Contact in CRM system - may link to HR Employee or external Partner User."""

    id: str
    system_id: str  # "crm-system"
    name: str
    email: str
    phone: str
    company: str
    source: str  # "inbound", "outbound", "partner_referral"
    lead_score: float
    owner_id: str  # Employee who owns this contact
    hr_employee_ref: Optional[str] = None  # Cross-system ref to HR
    partner_user_ref: Optional[str] = None  # Cross-system ref to Partner
    authorized_agents: List[str] = field(default_factory=list)

    @classmethod
    def get_schema(cls) -> ModelSchema:
        return (
            build_schema("Contact")
            .field("id")
            .public()
            .field("system_id")
            .public()
            .field("name")
            .readable_by("@owner_id", "@authorized_agents")
            .field("email")
            .readable_by("@owner_id", "@authorized_agents")
            .field("phone")
            .readable_by("@owner_id")  # PII - no agents
            .field("company")
            .readable_by("@owner_id", "@authorized_agents")
            .field("source")
            .readable_by("@owner_id", "@authorized_agents")
            .field("lead_score")
            .readable_by("@owner_id")  # Proprietary metric
            .field("owner_id")
            .readable_by("@owner_id", "@authorized_agents")
            .field("hr_employee_ref")
            .readable_by("@owner_id", "@authorized_agents")
            .field("partner_user_ref")
            .readable_by("@owner_id", "@authorized_agents")
            .field("authorized_agents")
            .readable_by("@owner_id")
            .build()
        )


@dataclass
class Deal(DataclassModel):
    """Sales deal in CRM system."""

    id: str
    system_id: str
    name: str
    value: float
    stage: str
    contact_id: str
    owner_id: str
    close_date: str
    partner_shipment_ref: Optional[str] = None  # Cross-system ref to Partner
    authorized_agents: List[str] = field(default_factory=list)

    @classmethod
    def get_schema(cls) -> ModelSchema:
        return (
            build_schema("Deal")
            .field("id")
            .public()
            .field("system_id")
            .public()
            .field("name")
            .readable_by("@owner_id", "@authorized_agents")
            .field("value")
            .readable_by("@owner_id")  # Financial - no agents
            .field("stage")
            .readable_by("@owner_id", "@authorized_agents")
            .field("contact_id")
            .readable_by("@owner_id", "@authorized_agents")
            .field("owner_id")
            .readable_by("@owner_id", "@authorized_agents")
            .field("close_date")
            .readable_by("@owner_id", "@authorized_agents")
            .field("partner_shipment_ref")
            .readable_by("@owner_id", "@authorized_agents")
            .field("authorized_agents")
            .readable_by("@owner_id")
            .build()
        )


# =============================================================================
# System C: Partner System (External)
# =============================================================================


@dataclass
class PartnerUser(DataclassModel):
    """User in external partner system."""

    id: str
    system_id: str  # "partner-xyz"
    name: str
    email: str
    company_id: str
    role: str
    internal_notes: str  # Partner's internal data
    crm_contact_ref: Optional[str] = None  # Cross-system ref to our CRM
    federated_agent_access: List[str] = field(default_factory=list)

    @classmethod
    def get_schema(cls) -> ModelSchema:
        return (
            build_schema("PartnerUser")
            .field("id")
            .public()
            .field("system_id")
            .public()
            .field("name")
            .readable_by("@federated_agent_access")
            .field("email")
            .readable_by("@federated_agent_access")
            .field("company_id")
            .readable_by("@federated_agent_access")
            .field("role")
            .readable_by("@federated_agent_access")
            .field("internal_notes")
            .deny_all()  # NEVER share with federated agents
            .field("crm_contact_ref")
            .readable_by("@federated_agent_access")
            .field("federated_agent_access")
            .deny_all()
            .build()
        )


@dataclass
class PartnerInventory(DataclassModel):
    """Inventory in partner system - shared via federation."""

    id: str
    system_id: str
    product_name: str
    sku: str
    quantity: int
    warehouse_location: str
    cost_price: float  # Partner's cost - never share
    list_price: float
    federated_agent_access: List[str] = field(default_factory=list)

    @classmethod
    def get_schema(cls) -> ModelSchema:
        return (
            build_schema("PartnerInventory")
            .field("id")
            .public()
            .field("system_id")
            .public()
            .field("product_name")
            .readable_by("@federated_agent_access")
            .field("sku")
            .readable_by("@federated_agent_access")
            .field("quantity")
            .readable_by("@federated_agent_access")
            .field("warehouse_location")
            .deny_all()  # Operational secret
            .field("cost_price")
            .deny_all()  # Financial secret
            .field("list_price")
            .readable_by("@federated_agent_access")
            .field("federated_agent_access")
            .deny_all()
            .build()
        )


@dataclass
class Shipment(DataclassModel):
    """Shipment in partner system - linked to CRM deals."""

    id: str
    system_id: str
    tracking_number: str
    status: str
    destination: str
    carrier_account: str  # Partner's carrier account - secret
    items: List[str] = field(default_factory=list)  # inventory IDs
    crm_deal_ref: Optional[str] = None
    federated_agent_access: List[str] = field(default_factory=list)

    @classmethod
    def get_schema(cls) -> ModelSchema:
        return (
            build_schema("Shipment")
            .field("id")
            .public()
            .field("system_id")
            .public()
            .field("tracking_number")
            .readable_by("@federated_agent_access")
            .field("status")
            .readable_by("@federated_agent_access")
            .field("destination")
            .readable_by("@federated_agent_access")
            .field("items")
            .readable_by("@federated_agent_access")
            .field("crm_deal_ref")
            .readable_by("@federated_agent_access")
            .field("carrier_account")
            .deny_all()  # Operational secret
            .field("federated_agent_access")
            .deny_all()
            .build()
        )


# =============================================================================
# Federated Graph Registry
# =============================================================================


class FederatedGraphRegistry:
    """
    Central registry for cross-system object resolution.
    In production, this would be a distributed service with caching.
    """

    def __init__(self):
        self.systems: Dict[str, Dict[str, Any]] = (
            {}
        )  # system_id -> {object_id -> object}
        self.agreements: List[FederationAgreement] = []

    def register_object(self, system_id: str, obj: Any):
        if system_id not in self.systems:
            self.systems[system_id] = {}
        self.systems[system_id][obj.id] = obj

    def register_agreement(self, agreement: FederationAgreement):
        self.agreements.append(agreement)

    def resolve_reference(
        self,
        ref_id: str,
        target_system: str,
        requesting_principal: FederatedPrincipal,
    ) -> Optional[Dict[str, Any]]:
        """
        Resolve a cross-system reference with federation checks.
        Returns filtered view based on trust level.
        """
        # Check federation agreement
        trust = requesting_principal.get_trust_level(target_system)
        if trust == TrustLevel.NONE:
            return {"_error": "no_federation_agreement", "system": target_system}

        # Get object from target system
        if target_system not in self.systems:
            return {"_error": "system_not_found", "system": target_system}

        obj = self.systems[target_system].get(ref_id)
        if obj is None:
            return {"_error": "object_not_found", "id": ref_id}

        # Get identity for target system
        identity = requesting_principal.get_identity_for_system(target_system)
        principal_id = (
            identity.principal_id if identity else requesting_principal.agent_id
        )

        # Serialize with access control
        if hasattr(obj, "to_graph_node"):
            node = obj.to_graph_node()
            data = DumpQuery(node).with_principal(principal_id).execute()
        else:
            data = {"id": obj.id, "system_id": target_system}

        # Apply trust-level filtering
        if trust == TrustLevel.METADATA:
            # Only IDs and system info
            data = {k: v for k, v in data.items() if k in ["id", "system_id", "name"]}
        elif trust == TrustLevel.SUMMARY:
            # Remove sensitive fields based on agreement
            for agreement in requesting_principal.active_agreements:
                if agreement.target_system == target_system:
                    model_name = type(obj).__name__
                    blocked = agreement.field_restrictions.get(model_name, [])
                    data = {k: v for k, v in data.items() if k not in blocked}

        data["_federation"] = {
            "source_system": requesting_principal.home_system,
            "target_system": target_system,
            "trust_level": trust.value,
        }
        return data


# =============================================================================
# Federated Traversal Engine
# =============================================================================


class FederatedTraversalResult:
    """Tracks agent traversal across federated systems."""

    def __init__(self):
        self.by_system: Dict[str, List[Dict[str, Any]]] = {}
        self.cross_system_hops: List[Dict[str, str]] = []
        self.federation_blocks: List[str] = []
        self.access_denied: List[str] = []

    def record(self, system_id: str, obj_type: str, obj_id: str, fields: List[str]):
        if system_id not in self.by_system:
            self.by_system[system_id] = []
        self.by_system[system_id].append(
            {
                "type": obj_type,
                "id": obj_id,
                "fields": fields,
            }
        )

    def record_hop(self, from_system: str, to_system: str, ref_field: str):
        self.cross_system_hops.append(
            {
                "from": from_system,
                "to": to_system,
                "via": ref_field,
            }
        )

    def block(self, reason: str):
        self.federation_blocks.append(reason)


def federated_traverse(
    start_obj: DataclassModel,
    principal: FederatedPrincipal,
    registry: FederatedGraphRegistry,
    max_hops: int = 5,
) -> FederatedTraversalResult:
    """
    Traverse object graph across federated systems.
    Follows cross-system references while respecting federation agreements.
    """
    result = FederatedTraversalResult()
    visited: Set[str] = set()

    def traverse_object(obj: Any, current_system: str, hop_count: int):
        if hop_count > max_hops:
            result.block(f"max_hops_exceeded at {current_system}")
            return

        obj_key = f"{current_system}:{obj.id}"
        if obj_key in visited:
            return
        visited.add(obj_key)

        # Get identity for current system
        identity = principal.get_identity_for_system(current_system)
        principal_id = identity.principal_id if identity else principal.agent_id

        # Serialize with access control
        if hasattr(obj, "to_graph_node"):
            node = obj.to_graph_node()
            data = DumpQuery(node).with_principal(principal_id).execute()
            result.record(current_system, type(obj).__name__, obj.id, list(data.keys()))
        else:
            data = {"id": obj.id}
            result.record(current_system, type(obj).__name__, obj.id, ["id"])

        # Look for cross-system references
        ref_fields = [
            ("external_crm_contact_id", "crm-system"),
            ("hr_employee_ref", "hr-system"),
            ("partner_user_ref", "partner-acme"),
            ("crm_contact_ref", "crm-system"),
            ("partner_shipment_ref", "partner-acme"),
            ("crm_deal_ref", "crm-system"),
        ]

        for ref_field, target_system in ref_fields:
            ref_value = getattr(obj, ref_field, None)
            if ref_value and ref_field in data:  # Only follow if we can see the ref
                result.record_hop(current_system, target_system, ref_field)

                # Resolve cross-system reference
                resolved = registry.resolve_reference(
                    ref_value, target_system, principal
                )
                if resolved and "_error" not in resolved:
                    # Get actual object for further traversal
                    target_obj = registry.systems.get(target_system, {}).get(ref_value)
                    if target_obj:
                        traverse_object(target_obj, target_system, hop_count + 1)
                elif resolved and "_error" in resolved:
                    result.block(
                        f"{ref_field} -> {target_system}: {resolved['_error']}"
                    )

    # Start traversal
    traverse_object(start_obj, start_obj.system_id, 0)
    return result


# =============================================================================
# Demo Setup
# =============================================================================


def build_federated_systems() -> FederatedGraphRegistry:
    """Build interconnected multi-system test data."""
    registry = FederatedGraphRegistry()

    # HR System objects
    emp_alice = Employee(
        id="emp-alice",
        system_id="hr-system",
        name="Alice Johnson",
        email="alice@acme.com",
        department_id="dept-sales",
        title="Sales Director",
        salary=180000.0,
        ssn="111-22-3333",
        manager_id=None,
        external_crm_contact_id="contact-alice",  # Link to CRM
        authorized_agents=["agent-hr-v3", "agent-enterprise-v3"],
    )

    emp_bob = Employee(
        id="emp-bob",
        system_id="hr-system",
        name="Bob Smith",
        email="bob@acme.com",
        department_id="dept-sales",
        title="Account Executive",
        salary=120000.0,
        ssn="444-55-6666",
        manager_id="emp-alice",
        external_crm_contact_id="contact-bob",
        authorized_agents=["agent-enterprise-v3"],
    )

    dept_sales = HRDepartment(
        id="dept-sales",
        system_id="hr-system",
        name="Sales",
        head_id="emp-alice",
        budget=5000000.0,
        cost_center="CC-SALES",
        employee_ids=["emp-alice", "emp-bob"],
        authorized_agents=["agent-hr-v3", "agent-enterprise-v3"],
    )

    # CRM System objects
    contact_alice = Contact(
        id="contact-alice",
        system_id="crm-system",
        name="Alice Johnson",
        email="alice@acme.com",
        phone="555-0101",
        company="ACME Corp",
        source="internal",
        lead_score=0.0,  # Internal employee
        owner_id="emp-alice",
        hr_employee_ref="emp-alice",  # Link back to HR
        authorized_agents=["agent-crm-v3", "agent-enterprise-v3"],
    )

    contact_partner = Contact(
        id="contact-partner",
        system_id="crm-system",
        name="Charlie Partner",
        email="charlie@partner.com",
        phone="555-0202",
        company="Partner Inc",
        source="partner_referral",
        lead_score=85.0,
        owner_id="emp-bob",
        partner_user_ref="puser-charlie",  # Link to Partner system
        authorized_agents=["agent-crm-v3", "agent-enterprise-v3"],
    )

    deal_big = Deal(
        id="deal-001",
        system_id="crm-system",
        name="Enterprise License Deal",
        value=500000.0,
        stage="negotiation",
        contact_id="contact-partner",
        owner_id="emp-bob",
        close_date="2026-03-15",
        partner_shipment_ref="ship-001",  # Link to Partner shipment
        authorized_agents=["agent-crm-v3", "agent-enterprise-v3"],
    )

    # Partner System objects
    partner_charlie = PartnerUser(
        id="puser-charlie",
        system_id="partner-acme",
        name="Charlie Partner",
        email="charlie@partner.com",
        company_id="partner-inc",
        role="Account Manager",
        internal_notes="High value relationship, prioritize requests",
        crm_contact_ref="contact-partner",  # Link back to CRM
        federated_agent_access=["agent-enterprise-v3"],
    )

    inventory_widget = PartnerInventory(
        id="inv-001",
        system_id="partner-acme",
        product_name="Enterprise Widget",
        sku="WIDGET-ENT-001",
        quantity=500,
        warehouse_location="Warehouse 7, Aisle 3",  # Secret
        cost_price=50.0,  # Secret
        list_price=150.0,
        federated_agent_access=["agent-enterprise-v3"],
    )

    shipment = Shipment(
        id="ship-001",
        system_id="partner-acme",
        tracking_number="1Z999AA10123456784",
        status="in_transit",
        destination="ACME HQ, 123 Main St",
        carrier_account="UPS-PARTNER-ACCT-789",  # Secret
        items=["inv-001"],
        crm_deal_ref="deal-001",  # Link back to CRM
        federated_agent_access=["agent-enterprise-v3"],
    )

    # Register all objects
    for obj in [emp_alice, emp_bob, dept_sales]:
        registry.register_object("hr-system", obj)
    for obj in [contact_alice, contact_partner, deal_big]:
        registry.register_object("crm-system", obj)
    for obj in [partner_charlie, inventory_widget, shipment]:
        registry.register_object("partner-acme", obj)

    # Federation agreements
    registry.register_agreement(
        FederationAgreement(
            source_system="hr-system",
            target_system="crm-system",
            trust_level=TrustLevel.FULL,
            allowed_agent_patterns=["agent-enterprise-*"],
            field_restrictions={},
        )
    )

    registry.register_agreement(
        FederationAgreement(
            source_system="crm-system",
            target_system="hr-system",
            trust_level=TrustLevel.SUMMARY,
            allowed_agent_patterns=["agent-enterprise-*"],
            field_restrictions={"Employee": ["salary", "ssn"]},
        )
    )

    registry.register_agreement(
        FederationAgreement(
            source_system="crm-system",
            target_system="partner-acme",
            trust_level=TrustLevel.SUMMARY,
            allowed_agent_patterns=["agent-enterprise-*"],
            field_restrictions={
                "PartnerInventory": ["warehouse_location", "cost_price"],
                "Shipment": ["carrier_account"],
            },
        )
    )

    registry.register_agreement(
        FederationAgreement(
            source_system="partner-acme",
            target_system="crm-system",
            trust_level=TrustLevel.METADATA,  # Partner gets minimal access to our CRM
            allowed_agent_patterns=["agent-partner-*"],
            field_restrictions={},
        )
    )

    return registry


def build_federated_principal(
    agent_id: str,
    home_system: str,
    registry: FederatedGraphRegistry,
) -> FederatedPrincipal:
    """Build a federated principal with identities across systems."""
    principal = FederatedPrincipal(
        agent_id=agent_id,
        home_system=home_system,
    )

    # Add identities for each system the agent can access
    if "enterprise" in agent_id:
        principal.system_identities["hr-system"] = SystemIdentity(
            system_id="hr-system",
            principal_id=agent_id,
            roles=["agent", "hr-reader"],
        )
        principal.system_identities["crm-system"] = SystemIdentity(
            system_id="crm-system",
            principal_id=agent_id,
            roles=["agent", "crm-reader"],
        )
        principal.system_identities["partner-acme"] = SystemIdentity(
            system_id="partner-acme",
            principal_id=agent_id,
            roles=["federated-agent"],
        )
        # Add federation agreements
        principal.active_agreements = [
            a
            for a in registry.agreements
            if any(
                agent_id.startswith(p.replace("*", ""))
                for p in a.allowed_agent_patterns
            )
        ]

    return principal


# =============================================================================
# Demo
# =============================================================================


def main():
    registry = build_federated_systems()

    print("=" * 80)
    print("SCENARIO: Agent Traversing Federated Multi-System Object Graph")
    print("=" * 80)
    print("\nFederated Systems:")
    print("  [HR System] ←→ [CRM System] ←→ [Partner System]")
    print("\nTrust Levels:")
    print("  HR → CRM: FULL")
    print("  CRM → HR: SUMMARY (no salary, ssn)")
    print("  CRM → Partner: SUMMARY (no cost_price, warehouse)")
    print("  Partner → CRM: METADATA (ids only)")
    print("\n" + "-" * 80)

    # Test 1: Enterprise agent traversing from HR
    print("\n[1] Enterprise Agent Starting from HR System")
    principal = build_federated_principal("agent-enterprise-v3", "hr-system", registry)
    start_obj = registry.systems["hr-system"]["emp-alice"]

    result = federated_traverse(start_obj, principal, registry)

    print(f"    Systems visited: {list(result.by_system.keys())}")
    for system, nodes in result.by_system.items():
        print(f"\n    {system}:")
        for node in nodes:
            print(f"      {node['type']}:{node['id']} -> {node['fields']}")

    print(f"\n    Cross-system hops: {len(result.cross_system_hops)}")
    for hop in result.cross_system_hops:
        print(f"      {hop['from']} → {hop['to']} via {hop['via']}")

    if result.federation_blocks:
        print(f"\n    Federation blocks: {len(result.federation_blocks)}")
        for block in result.federation_blocks:
            print(f"      ✗ {block}")

    # Test 2: Start from CRM, traverse to Partner
    print("\n" + "-" * 80)
    print("\n[2] Enterprise Agent Starting from CRM Deal")
    start_obj = registry.systems["crm-system"]["deal-001"]

    result = federated_traverse(start_obj, principal, registry)

    print(f"    Systems visited: {list(result.by_system.keys())}")
    for system, nodes in result.by_system.items():
        print(f"\n    {system}:")
        for node in nodes:
            print(f"      {node['type']}:{node['id']} -> {node['fields']}")

    print(f"\n    Cross-system hops: {len(result.cross_system_hops)}")
    for hop in result.cross_system_hops:
        print(f"      {hop['from']} → {hop['to']} via {hop['via']}")

    # Test 3: Direct cross-system resolution with different trust levels
    print("\n" + "-" * 80)
    print("\n[3] Cross-System Resolution: Same Object, Different Trust Levels")

    partner_user = registry.systems["partner-acme"]["puser-charlie"]

    # Enterprise agent (SUMMARY trust)
    enterprise_principal = build_federated_principal(
        "agent-enterprise-v3", "crm-system", registry
    )
    enterprise_view = registry.resolve_reference(
        "puser-charlie", "partner-acme", enterprise_principal
    )

    print(f"    Enterprise agent (SUMMARY trust):")
    print(
        f"      Fields: {[k for k in enterprise_view.keys() if not k.startswith('_')]}"
    )
    print(f"      Trust: {enterprise_view.get('_federation', {}).get('trust_level')}")

    # Partner agent (would have different view)
    partner_principal = FederatedPrincipal(
        agent_id="agent-partner-v1",
        home_system="partner-acme",
    )
    partner_principal.active_agreements = [
        a for a in registry.agreements if a.source_system == "partner-acme"
    ]
    partner_view = registry.resolve_reference(
        "contact-partner", "crm-system", partner_principal
    )

    print(f"\n    Partner agent (METADATA trust to CRM):")
    print(f"      Fields: {[k for k in partner_view.keys() if not k.startswith('_')]}")
    print(f"      Trust: {partner_view.get('_federation', {}).get('trust_level')}")

    # Test 4: Unauthorized agent blocked
    print("\n" + "-" * 80)
    print("\n[4] Rogue Agent Attempting Cross-System Access")

    rogue_principal = FederatedPrincipal(
        agent_id="agent-rogue",
        home_system="evil-system",
    )
    rogue_view = registry.resolve_reference("emp-alice", "hr-system", rogue_principal)

    print(f"    Result: {rogue_view}")

    # Test 5: Show what Partner system CANNOT see in our systems
    print("\n" + "-" * 80)
    print("\n[5] Partner System's Limited View of Our Data")

    inventory = registry.systems["partner-acme"]["inv-001"]
    inv_node = inventory.to_graph_node()

    # Our agent sees this
    our_view = DumpQuery(inv_node).with_principal("agent-enterprise-v3").execute()
    print(f"    Our view of Partner inventory:")
    print(f"      {list(our_view.keys())}")
    print(f"      cost_price visible: {'cost_price' in our_view}")
    print(f"      warehouse visible: {'warehouse_location' in our_view}")

    # Partner agent accessing our CRM contact
    our_contact = registry.systems["crm-system"]["contact-partner"]
    partner_crm_view = registry.resolve_reference(
        "contact-partner", "crm-system", partner_principal
    )
    print(f"\n    Partner's view of our CRM contact (METADATA only):")
    print(f"      {[k for k in partner_crm_view.keys() if not k.startswith('_')]}")

    print("\n" + "=" * 80)
    print("KEY INSIGHTS FOR FEDERATED AGENT SYSTEMS:")
    print("-" * 80)
    print("  • Each system has its own auth domain - agents need identity per system")
    print("  • Federation agreements define trust levels between system pairs")
    print("  • Same object shows different fields based on requesting system's trust")
    print(
        "  • Cross-system refs can be followed but respect destination's access rules"
    )
    print("  • Partner systems get minimal visibility (METADATA) into internal systems")
    print("  • Sensitive fields (cost_price, salary) blocked at federation boundary")
    print("  • Agents must be explicitly allowed in federation agreements")
    print("=" * 80)


if __name__ == "__main__":
    main()
