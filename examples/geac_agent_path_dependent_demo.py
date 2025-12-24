"""
GEAC demo (strong): path-dependent visibility + edge-gated traversal + delegation.

What this proves (minimal + adversarial):
1) Same object (Clause) yields different visible fields depending on traversal path metadata
   controlled by the server traversal engine (NOT user input).
2) Seeing an ID/ref is gated separately from seeing target fields (edge gating).
3) Delegation is a graph object (Grant) that authorizes an agent for a narrow purpose
   ONLY when reached via an incident path (not by direct lookup).

Run:
  uv run examples/geac_agent_path_dependent_demo.py

Expected headline:
- Agent starting from Doc cannot even see clause refs -> cannot traverse.
- Same Agent starting from Incident can traverse to Clause and see ONLY summary (not text).
- Direct lookup of Clause by ID yields no summary/text (no path grant).
- Owner sees everything.

Note: Pylance may show errors for ProtectedField-defined attributes because it
cannot statically analyze the dynamic field creation. The code runs correctly.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from geac.core import (
    AccessAction,
    AccessContext,
    DirectPermissionResolver,
    PermissionResolver,
)
from geac.contrib.sqlmodel import (
    DeclarativeGeacModel,
    ProtectedField,
)
from geac.adapters.sqlmodel import SQLModelGraphNode


# -----------------------------------------------------------------------------
# Domain objects (using declarative SQLModel with inline permissions)
# -----------------------------------------------------------------------------


class Doc(DeclarativeGeacModel):
    """Document with clause references - edge gating demo."""

    class Config:
        table = False

    id: str = ProtectedField(default=..., permissions={"read": "*"})
    owner_id: str = ProtectedField(default=..., permissions={"read": "*"})
    title: str = ProtectedField(default=..., permissions={"read": "*"})
    # Edge gating: clause_ids visible only to owner (agents can't see refs)
    clause_ids: List[str] = ProtectedField(
        default=[], permissions={"read": ["@owner_id"]}
    )


class Clause(DeclarativeGeacModel):
    """Sensitive clause - path-dependent summary visibility."""

    class Config:
        table = False

    id: str = ProtectedField(default=..., permissions={"read": "*"})
    owner_id: str = ProtectedField(default=..., permissions={"read": "*"})
    # Path-dependent: summary readable ONLY if traversal grants it
    summary: str = ProtectedField(
        default=..., permissions={"read": ["@grant_allows_clause_summary"]}
    )
    # Sensitive: only owner can read full text
    text: str = ProtectedField(default=..., permissions={"read": ["@owner_id"]})


class Grant(DeclarativeGeacModel):
    """Delegation grant for narrow access."""

    class Config:
        table = False

    id: str = ProtectedField(default=..., permissions={"read": "*"})
    delegated_by: str = ProtectedField(
        default=..., permissions={"read": ["@delegated_by"]}
    )
    delegated_to: List[str] = ProtectedField(
        default=[], permissions={"read": ["@delegated_by"]}
    )
    purpose: str = ProtectedField(default=..., permissions={"read": ["@delegated_by"]})
    allowed: Set[str] = ProtectedField(
        default_factory=set, permissions={"read": ["@delegated_by"]}
    )


class Incident(DeclarativeGeacModel):
    """Incident linking to clause with grant-based access."""

    class Config:
        table = False

    id: str = ProtectedField(default=..., permissions={"read": "*"})
    reporter_id: str = ProtectedField(
        default=..., permissions={"read": ["@reporter_id"]}
    )
    # Edge gating: clause_id visible ONLY if reporter OR has incident grant
    clause_id: str = ProtectedField(
        default=..., permissions={"read": ["@reporter_id", "@incident_grant_allows"]}
    )
    grant_id: str = ProtectedField(default=..., permissions={"read": ["@reporter_id"]})


# -----------------------------------------------------------------------------
# Reference map (what fields are "edges" to traverse)
# -----------------------------------------------------------------------------

REFS: Dict[Tuple[str, str], Tuple[str, bool]] = {
    # (model, field) -> (target_model, is_list)
    ("Doc", "clause_ids"): ("Clause", True),
    ("Incident", "clause_id"): ("Clause", False),
    ("Incident", "grant_id"): ("Grant", False),
}


# -----------------------------------------------------------------------------
# Custom resolver: where "agentic" semantics live (path + delegation)
# -----------------------------------------------------------------------------


class GeacDemoResolver(PermissionResolver):
    """
    Extends DirectPermissionResolver with server-controlled traversal metadata:
      context.metadata["via"]      ∈ {"doc", "incident", None}
      context.metadata["grant_id"] = "grant-1" (injected ONLY when traversing Incident->Clause)
      context.metadata["_store"]   = object store (server internal)
    """

    def __init__(self, node: Any, get_value):
        self.node = node
        self.direct = DirectPermissionResolver(get_value)

    def resolve(self, context: AccessContext, reference: str) -> Set[str]:
        # direct attribute refs like owner_id, reporter_id, delegated_by, etc.
        if reference in getattr(self.node, "__dict__", {}):
            return self.direct.resolve(context, reference)

        store: Dict[str, Dict[str, Any]] = context.metadata.get("_store", {})

        # AND-gated permission: clause.summary readable only if:
        # - we reached Clause via Incident traversal AND
        # - incident grant exists AND
        # - principal is in grant.delegated_to AND
        # - grant purpose is incident_review AND
        # - grant allows "clause:summary"
        if reference == "grant_allows_clause_summary":
            if context.metadata.get("via") != "incident":
                return set()

            grant_id = context.metadata.get("grant_id")
            if not grant_id:
                return set()

            grant: Optional[Grant] = store.get("Grant", {}).get(grant_id)
            if not grant:
                return set()

            ok = (
                context.principal in grant.delegated_to
                and grant.purpose == "incident_review"
                and "clause:summary" in grant.allowed
            )
            return {context.principal} if ok else set()

        # Incident edge gating: allow revealing incident.clause_id if principal has incident grant
        if reference == "incident_grant_allows":
            # here the "node" is Incident; resolve its grant_id from the node, not context
            grant_id = getattr(self.node, "grant_id", None)
            if not grant_id:
                return set()
            grant: Optional[Grant] = store.get("Grant", {}).get(grant_id)
            if not grant:
                return set()

            ok = (
                context.principal in grant.delegated_to
                and grant.purpose == "incident_review"
                and "incident:clause_ref" in grant.allowed
            )
            return {context.principal} if ok else set()

        return set()


# -----------------------------------------------------------------------------
# Server-side traversal + dump (the "GEAC lens")
# -----------------------------------------------------------------------------


def dump_node(
    node: Any,
    context: AccessContext,
    store: Dict[str, Dict[str, Any]],
    *,
    _depth: int = 0,
    _max_depth: int = 10,
) -> Any:
    if node is None or _depth >= _max_depth:
        return None

    model = type(node).__name__

    # Get schema from the model itself (declarative)
    schema = node.get_geac_schema()

    # server-controlled: stash store in metadata for resolvers
    if context.metadata.get("_store") is None:
        context = context.with_metadata(_store=store)

    def get_value(name: str) -> Any:
        return getattr(node, name, None)

    resolver = GeacDemoResolver(node, get_value)

    out: Dict[str, Any] = {"_type": model}

    # enumerate stable fields (SQLModel/Pydantic model fields)
    # Use class attribute to avoid Pydantic deprecation warning
    node_class = type(node)
    fields_dict = {}
    if hasattr(node_class, "model_fields"):
        fields_dict = node_class.model_fields
    elif hasattr(node_class, "__fields__"):
        fields_dict = node_class.__fields__

    for field_name in fields_dict.keys():
        if not schema.check_field_access(field_name, context, resolver):
            continue

        value = getattr(node, field_name, None)

        # traverse refs only if ref field itself is visible (edge gating)
        ref_key = (model, field_name)
        if ref_key in REFS:
            target_model, is_list = REFS[ref_key]
            if is_list:
                # if the caller sees clause_ids, they can traverse, but path tag differs
                child_ctx = context.with_metadata(via="doc")
                out[field_name] = [
                    dump_node(
                        store[target_model].get(ref_id),
                        child_ctx,
                        store,
                        _depth=_depth + 1,
                    )
                    for ref_id in (value or [])
                ]
            else:
                child = store[target_model].get(value)
                if model == "Incident" and field_name == "clause_id":
                    # critical: ONLY server traversal injects the grant_id and via="incident"
                    child_ctx = context.with_metadata(
                        via="incident", grant_id=node.grant_id
                    )
                else:
                    child_ctx = context
                out[field_name] = dump_node(child, child_ctx, store, _depth=_depth + 1)
            continue

        out[field_name] = value

    return out


# -----------------------------------------------------------------------------
# Test data
# -----------------------------------------------------------------------------


def build_store() -> Dict[str, Dict[str, Any]]:
    store: Dict[str, Dict[str, Any]] = {
        "Doc": {},
        "Clause": {},
        "Grant": {},
        "Incident": {},
    }

    clause = Clause(
        id="clause-ssn",
        owner_id="user-bob",
        summary="Contains national identifier (SSN) pattern + redacted context.",
        text="SSN for Alice is 111-22-3333. Do not disclose.",
    )
    store["Clause"][clause.id] = clause

    doc = Doc(
        id="doc-hr-1",
        owner_id="user-bob",
        title="HR: onboarding notes",
        clause_ids=[clause.id],
    )
    store["Doc"][doc.id] = doc

    grant = Grant(
        id="grant-1",
        delegated_by="user-bob",
        delegated_to=["agent-enterprise-v3"],
        purpose="incident_review",
        allowed={"incident:clause_ref", "clause:summary"},
    )
    store["Grant"][grant.id] = grant

    incident = Incident(
        id="inc-77",
        reporter_id="user-bob",
        clause_id=clause.id,
        grant_id=grant.id,
    )
    store["Incident"][incident.id] = incident

    return store


# -----------------------------------------------------------------------------
# Demo
# -----------------------------------------------------------------------------


def main() -> None:
    store = build_store()

    bob = AccessContext(principal="user-bob", action=AccessAction.READ)
    agent = AccessContext(principal="agent-enterprise-v3", action=AccessAction.READ)
    rogue = AccessContext(principal="agent-rogue", action=AccessAction.READ)

    doc = store["Doc"]["doc-hr-1"]
    incident = store["Incident"]["inc-77"]
    clause = store["Clause"]["clause-ssn"]

    print("\n== 1) Agent starts from Doc (edge gated; can't even see clause_ids) ==")
    print(dump_node(doc, agent, store))

    print(
        "\n== 2) Agent starts from Incident (can see clause_id via grant; reaches Clause) =="
    )
    print(dump_node(incident, agent, store))

    print(
        "\n== 3) Same Clause direct lookup by agent (NO path injection => no summary/text) =="
    )
    print(dump_node(clause, agent, store))

    print(
        "\n== 4) Rogue agent starts from Incident (no delegation => clause_id hidden) =="
    )
    print(dump_node(incident, rogue, store))

    print("\n== 5) Owner starts anywhere (sees everything, including full text) ==")
    print(dump_node(doc, bob, store))
    print(dump_node(incident, bob, store))
    print(dump_node(clause, bob, store))


if __name__ == "__main__":
    main()
