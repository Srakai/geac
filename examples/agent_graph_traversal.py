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

Note: Pylance may show errors for ProtectedField-defined attributes because it
cannot statically analyze the dynamic field creation. The code runs correctly.
"""

from typing import List, Dict, Any, Optional, Set, Annotated
from enum import Enum
from pydantic import BaseModel

from geac import (
    AccessContext,
    AccessAction,
    DumpQuery,
    ModelSchema,
)

from geac.contrib.sqlmodel import (
    DeclarativeGeacModel,
    ProtectedField,
)
from sqlmodel import Field


# =============================================================================
# Federation Infrastructure
# =============================================================================


class TrustLevel(str, Enum):
    """Trust level between federated systems."""

    NONE = "none"  # No access
    METADATA = "metadata"  # IDs and names only
    SUMMARY = "summary"  # Non-sensitive fields
    FULL = "full"  # Complete access (rare)


class FederationAgreement(BaseModel):
    """Defines trust between two systems."""

    source_system: str
    target_system: str
    trust_level: TrustLevel
    allowed_agent_patterns: List[str]  # e.g., ["agent-*-v3", "agent-enterprise-*"]
    field_restrictions: Dict[str, List[str]] = {}  # model -> blocked fields
    expires_at: Optional[str] = None


class SystemIdentity(BaseModel):
    """Identity within a specific system's auth domain."""

    system_id: str
    principal_id: str
    roles: List[str] = []
    delegated_by: Optional[str] = None  # For agent delegation chains


class FederatedPrincipal(BaseModel):
    """
    Agent identity that spans multiple systems.
    Maps a single agent to identities in each federated system.
    """

    agent_id: str
    home_system: str
    system_identities: Dict[str, SystemIdentity] = {}
    active_agreements: List[FederationAgreement] = []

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


class Employee(DeclarativeGeacModel):
    """Employee in HR system - source of truth for identity."""

    class Config:
        table = False

    id: str = ProtectedField(default=..., permissions={"read": "*"})
    system_id: str = ProtectedField(default=..., permissions={"read": "*"})
    name: str = ProtectedField(
        default=..., permissions={"read": ["@id", "@manager_id", "@authorized_agents"]}
    )
    email: str = ProtectedField(
        default=..., permissions={"read": ["@id", "@manager_id", "@authorized_agents"]}
    )
    department_id: str = ProtectedField(
        default=..., permissions={"read": ["@id", "@manager_id", "@authorized_agents"]}
    )
    title: str = ProtectedField(
        default=..., permissions={"read": ["@id", "@manager_id", "@authorized_agents"]}
    )
    salary: float = ProtectedField(
        default=..., permissions={"read": ["@id", "@manager_id"]}
    )  # NO agent access
    ssn: str = ProtectedField(default=..., permissions={"read": ["@id"]})  # Only self
    manager_id: Optional[str] = ProtectedField(
        default=None, permissions={"read": ["@id", "@manager_id", "@authorized_agents"]}
    )
    external_crm_contact_id: Optional[str] = ProtectedField(
        default=None, permissions={"read": ["@id", "@manager_id", "@authorized_agents"]}
    )
    authorized_agents: List[str] = ProtectedField(
        default=[], permissions={"read": ["@id", "@manager_id"]}
    )


class HRDepartment(DeclarativeGeacModel):
    """Department in HR system."""

    class Config:
        table = False

    id: str = ProtectedField(default=..., permissions={"read": "*"})
    system_id: str = ProtectedField(default=..., permissions={"read": "*"})
    name: str = ProtectedField(
        default=...,
        permissions={"read": ["@head_id", "@employee_ids", "@authorized_agents"]},
    )
    head_id: str = ProtectedField(
        default=...,
        permissions={"read": ["@head_id", "@employee_ids", "@authorized_agents"]},
    )
    budget: float = ProtectedField(
        default=..., permissions={"read": ["@head_id"]}
    )  # Financial - no agents
    cost_center: str = ProtectedField(default=..., permissions={"read": ["@head_id"]})
    employee_ids: List[str] = ProtectedField(
        default=[], permissions={"read": ["@head_id", "@authorized_agents"]}
    )
    authorized_agents: List[str] = ProtectedField(
        default=[], permissions={"read": ["@head_id"]}
    )


# =============================================================================
# System B: CRM System (Internal)
# =============================================================================


class Contact(DeclarativeGeacModel):
    """Contact in CRM system - may link to HR Employee or external Partner User."""

    class Config:
        table = False

    id: str = ProtectedField(default=..., permissions={"read": "*"})
    system_id: str = ProtectedField(default=..., permissions={"read": "*"})
    name: str = ProtectedField(
        default=..., permissions={"read": ["@owner_id", "@authorized_agents"]}
    )
    email: str = ProtectedField(
        default=..., permissions={"read": ["@owner_id", "@authorized_agents"]}
    )
    phone: str = ProtectedField(
        default=..., permissions={"read": ["@owner_id"]}
    )  # PII - no agents
    company: str = ProtectedField(
        default=..., permissions={"read": ["@owner_id", "@authorized_agents"]}
    )
    source: str = ProtectedField(
        default=..., permissions={"read": ["@owner_id", "@authorized_agents"]}
    )
    lead_score: float = ProtectedField(
        default=..., permissions={"read": ["@owner_id"]}
    )  # Proprietary metric
    owner_id: str = ProtectedField(
        default=..., permissions={"read": ["@owner_id", "@authorized_agents"]}
    )
    hr_employee_ref: Optional[str] = ProtectedField(
        default=None, permissions={"read": ["@owner_id", "@authorized_agents"]}
    )
    partner_user_ref: Optional[str] = ProtectedField(
        default=None, permissions={"read": ["@owner_id", "@authorized_agents"]}
    )
    authorized_agents: List[str] = ProtectedField(
        default=[], permissions={"read": ["@owner_id"]}
    )


class Deal(DeclarativeGeacModel):
    """Sales deal in CRM system."""

    class Config:
        table = False

    id: str = ProtectedField(default=..., permissions={"read": "*"})
    system_id: str = ProtectedField(default=..., permissions={"read": "*"})
    name: str = ProtectedField(
        default=..., permissions={"read": ["@owner_id", "@authorized_agents"]}
    )
    value: float = ProtectedField(
        default=..., permissions={"read": ["@owner_id"]}
    )  # Financial - no agents
    stage: str = ProtectedField(
        default=..., permissions={"read": ["@owner_id", "@authorized_agents"]}
    )
    contact_id: str = ProtectedField(
        default=..., permissions={"read": ["@owner_id", "@authorized_agents"]}
    )
    owner_id: str = ProtectedField(
        default=..., permissions={"read": ["@owner_id", "@authorized_agents"]}
    )
    close_date: str = ProtectedField(
        default=..., permissions={"read": ["@owner_id", "@authorized_agents"]}
    )
    partner_shipment_ref: Optional[str] = ProtectedField(
        default=None, permissions={"read": ["@owner_id", "@authorized_agents"]}
    )
    authorized_agents: List[str] = ProtectedField(
        default=[], permissions={"read": ["@owner_id"]}
    )


# =============================================================================
# System C: Partner System (External)
# =============================================================================


class PartnerUser(DeclarativeGeacModel):
    """User in external partner system."""

    class Config:
        table = False

    id: str = ProtectedField(default=..., permissions={"read": "*"})
    system_id: str = ProtectedField(default=..., permissions={"read": "*"})
    name: str = ProtectedField(
        default=..., permissions={"read": ["@federated_agent_access"]}
    )
    email: str = ProtectedField(
        default=..., permissions={"read": ["@federated_agent_access"]}
    )
    company_id: str = ProtectedField(
        default=..., permissions={"read": ["@federated_agent_access"]}
    )
    role: str = ProtectedField(
        default=..., permissions={"read": ["@federated_agent_access"]}
    )
    internal_notes: str = ProtectedField(
        default=..., permissions={"read": None}
    )  # NEVER share with federated agents
    crm_contact_ref: Optional[str] = ProtectedField(
        default=None, permissions={"read": ["@federated_agent_access"]}
    )
    federated_agent_access: List[str] = ProtectedField(
        default=[], permissions={"read": None}
    )


class PartnerInventory(DeclarativeGeacModel):
    """Inventory in partner system - shared via federation."""

    class Config:
        table = False

    id: str = ProtectedField(default=..., permissions={"read": "*"})
    system_id: str = ProtectedField(default=..., permissions={"read": "*"})
    product_name: str = ProtectedField(
        default=..., permissions={"read": ["@federated_agent_access"]}
    )
    sku: str = ProtectedField(
        default=..., permissions={"read": ["@federated_agent_access"]}
    )
    quantity: int = ProtectedField(
        default=..., permissions={"read": ["@federated_agent_access"]}
    )
    warehouse_location: str = ProtectedField(
        default=..., permissions={"read": None}
    )  # Operational secret
    cost_price: float = ProtectedField(
        default=..., permissions={"read": None}
    )  # Financial secret
    list_price: float = ProtectedField(
        default=..., permissions={"read": ["@federated_agent_access"]}
    )
    federated_agent_access: List[str] = ProtectedField(
        default=[], permissions={"read": None}
    )


class Shipment(DeclarativeGeacModel):
    """Shipment in partner system - linked to CRM deals."""

    class Config:
        table = False

    id: str = ProtectedField(default=..., permissions={"read": "*"})
    system_id: str = ProtectedField(default=..., permissions={"read": "*"})
    tracking_number: str = ProtectedField(
        default=..., permissions={"read": ["@federated_agent_access"]}
    )
    status: str = ProtectedField(
        default=..., permissions={"read": ["@federated_agent_access"]}
    )
    destination: str = ProtectedField(
        default=..., permissions={"read": ["@federated_agent_access"]}
    )
    carrier_account: str = ProtectedField(
        default=..., permissions={"read": None}
    )  # Operational secret
    items: List[str] = ProtectedField(
        default=[], permissions={"read": ["@federated_agent_access"]}
    )
    crm_deal_ref: Optional[str] = ProtectedField(
        default=None, permissions={"read": ["@federated_agent_access"]}
    )
    federated_agent_access: List[str] = ProtectedField(
        default=[], permissions={"read": None}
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
    start_obj: DeclarativeGeacModel,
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
