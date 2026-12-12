"""Read-only GraphQL incident demo using PostgreSQL (run as a module)."""

import json
import os
from dataclasses import dataclass

import psycopg
from graphql import ExecutionResult, GraphQLError, build_schema, graphql_sync

from geac import AccessAction, Branch, GraphNode
from geac.contrib.sqlmodel import DeclarativeGeacModel, ProtectedField


@dataclass(frozen=True)
class IncidentGrant:
    incident_id: str
    role: str


def incident_grant(role, *, assignee_field=None):
    def qualifies(incident, context):
        grant = context.task
        return (
            isinstance(grant, IncidentGrant)
            and context.action == AccessAction.READ
            and grant.incident_id == incident.id
            and grant.role == role
            and (assignee_field is None or context.principal == getattr(incident, assignee_field))
        )
    return qualifies


def is_custodian(evidence, context):
    grant = context.task
    return (isinstance(grant, IncidentGrant) and context.action == AccessAction.READ
            and grant.incident_id == evidence.incident_id
            and context.principal == evidence.custodian_id)


class Document(DeclarativeGeacModel):
    id: str = ProtectedField(permissions={"read": None})
    root_access: bool = ProtectedField(default=False, permissions={"read": None})
    summary: str = ProtectedField(
        permissions={"read": ["role:inspect_document", "role:summarize_document"]},
    )
    details: str = ProtectedField(permissions={"read": ["role:inspect_document"]})
    audit: str = ProtectedField(permissions={"read": ["role:audit_document"]})


class Evidence(DeclarativeGeacModel):
    __geac_roles__ = {"custodian": is_custodian}

    id: str = ProtectedField(permissions={"read": ["role:label_evidence"]})
    incident_id: str
    document_id: str
    custodian_id: str | None = ProtectedField(permissions={"read": ["role:custodian"]})
    document: Document | None = ProtectedField(
        default=None,
        permissions={"read": ["role:inspect_evidence", "role:summarize_evidence"]},
        grant_on_read={
            "inspect_evidence": "inspect_document",
            "summarize_evidence": "summarize_document",
            "custodian": "audit_document",
        },
    )
    preview: Document | None = ProtectedField(
        default=None,
        permissions={"read": ["role:inspect_evidence", "role:summarize_evidence"]},
        grant_on_read={
            "inspect_evidence": "summarize_document",
            "summarize_evidence": "summarize_document",
        },
    )


class Incident(DeclarativeGeacModel):
    __geac_roles__ = {
        "investigator": incident_grant("investigator"),
        "reporter": incident_grant("reporter"),
        "reviewer": incident_grant("investigator", assignee_field="reviewer_id"),
    }

    id: str = ProtectedField(permissions={"read": None})
    reviewer_id: str | None
    root_access: bool = ProtectedField(
        default=False, permissions={"read": ["role:investigator", "role:reporter"]},
    )
    evidence: list[Evidence] = ProtectedField(
        default_factory=list,
        permissions={"read": ["role:investigator", "role:reporter"]},
        grant_on_read={
            "investigator": ["inspect_evidence", "label_evidence"],
            "reviewer": "label_evidence",
            "reporter": "summarize_evidence",
        },
    )


@dataclass(frozen=True)
class OperationReads:
    """Request-local data access; only the transport constructs this context."""

    db: psycopg.Connection
    principal: str
    grant: IncidentGrant | None

    def incident(self, id: str) -> Branch | None:
        if self.grant is None or self.grant.incident_id != id:
            return None
        row = self.db.execute("SELECT id, reviewer_id FROM incidents WHERE id = %s", (id,)).fetchone()
        if row is None:
            return None
        incident = Incident(id=row[0], reviewer_id=row[1])
        return self._root(incident.to_graph_node(), task=self.grant)

    def document(self, id: str) -> Branch | None:
        node = next(self._load_document(id), None)
        return self._root(node) if node is not None else None

    def _root(self, node: GraphNode, *, task: IncidentGrant | None = None) -> Branch | None:
        # root_access guards Query resolution and is not exposed as a scalar.
        branch = Branch(node, self.principal, task=task)
        return branch if branch.allows("root_access") else None

    def field(self, branch: Branch, name: str):
        return branch.read(name)

    def evidence(self, branch: Branch) -> tuple[Branch, ...] | None:
        return branch.follow(
            "evidence",
            lambda: self._load_evidence(branch.node.get_id()),
        )

    def evidence_document(self, branch: Branch, relationship: str) -> Branch | None:
        children = branch.follow(
            relationship,
            lambda: self._load_document(branch.node.get_field_value("document_id")),
        )
        return children[0] if children else None

    def _load_evidence(self, incident_id):
        rows = self.db.execute(
            "SELECT id, incident_id, document_id, custodian_id FROM evidence "
            "WHERE incident_id = %s ORDER BY id",
            (incident_id,),
        )
        return (
            Evidence(id=id, incident_id=incident, document_id=document, custodian_id=custodian)
            .to_graph_node()
            for id, incident, document, custodian in rows
        )

    def _load_document(self, document_id):
        rows = self.db.execute(
            "SELECT id, summary, details, audit FROM documents WHERE id = %s", (document_id,),
        )
        return (
            Document(id=id, summary=summary, details=details, audit=audit).to_graph_node()
            for id, summary, details, audit in rows
        )


def _resolve_field(branch, info, **_args):
    return info.context.field(branch, info.field_name)


def _schema():
    schema = build_schema("""
        type Query { incident(id: ID!): Incident, document(id: ID!): Document }
        type Incident { id: ID, evidence: [Evidence!] }
        type Evidence { id: ID, custodian_id: ID, document: Document, preview: Document }
        type Document { id: ID, summary: String, details: String, audit: String }
    """)
    schema.query_type.fields["incident"].resolve = lambda _, info, id: info.context.incident(id)
    schema.query_type.fields["document"].resolve = lambda _, info, id: info.context.document(id)
    incident_fields = schema.get_type("Incident").fields
    incident_fields["id"].resolve = _resolve_field
    incident_fields["evidence"].resolve = lambda branch, info: info.context.evidence(branch)
    evidence_fields = schema.get_type("Evidence").fields
    for name in ("id", "custodian_id"):
        evidence_fields[name].resolve = _resolve_field
    for name in ("document", "preview"):
        evidence_fields[name].resolve = (
            lambda branch, info: info.context.evidence_document(branch, info.field_name)
        )
    document_fields = schema.get_type("Document").fields
    for name in ("id", "summary", "details", "audit"):
        document_fields[name].resolve = _resolve_field
    return schema


SCHEMA = _schema()


def execute(db, operation, *, token, task_id=None, variables=None):
    """Authenticate a demo credential and validate the selected grant once per operation."""
    agent = db.execute("SELECT id FROM agents WHERE demo_token = %s", (token,)).fetchone()
    if agent is None:
        return ExecutionResult(errors=[GraphQLError("Unauthenticated")])
    principal = agent[0]
    grant = None
    if task_id is not None:
        row = db.execute(
            """SELECT incident_id, role FROM task_grants
               WHERE id = %s AND agent_id = %s AND action = %s
                 AND expires_at > statement_timestamp() AND revoked_at IS NULL""",
            (task_id, principal, AccessAction.READ.value),
        ).fetchone()
        if row is not None:
            grant = IncidentGrant(*row)
    return graphql_sync(
        SCHEMA,
        operation,
        context_value=OperationReads(db, principal, grant),
        variable_values=variables,
        # Unwired schema fields must not fall back to reading Branch attributes.
        field_resolver=lambda *_args, **_kwargs: None,
    )


def seed_demo(db):
    """Set up isolated demo tables; they disappear when the connection closes."""
    db.execute("""
        CREATE TEMP TABLE agents (id text PRIMARY KEY, demo_token text UNIQUE NOT NULL);
        CREATE TEMP TABLE incidents (id text PRIMARY KEY, reviewer_id text REFERENCES agents);
        CREATE TEMP TABLE documents (
            id text PRIMARY KEY, summary text NOT NULL, details text NOT NULL, audit text NOT NULL
        );
        CREATE TEMP TABLE evidence (
            id text PRIMARY KEY,
            incident_id text NOT NULL REFERENCES incidents,
            document_id text NOT NULL REFERENCES documents,
            custodian_id text REFERENCES agents
        );
        CREATE TEMP TABLE task_grants (
            id text PRIMARY KEY,
            agent_id text NOT NULL REFERENCES agents,
            incident_id text NOT NULL REFERENCES incidents,
            action text NOT NULL,
            role text NOT NULL CHECK (role IN ('investigator', 'reporter')),
            expires_at timestamptz NOT NULL,
            revoked_at timestamptz
        );
        INSERT INTO agents VALUES ('agent-1', 'demo-investigation'), ('agent-2', 'demo-reporting');
        INSERT INTO incidents VALUES ('incident-1', 'agent-1'), ('incident-2', NULL);
        INSERT INTO documents VALUES ('doc-1', 'Outage report', 'Internal recovery notes', 'Audit notes');
        INSERT INTO evidence VALUES ('evidence-1', 'incident-1', 'doc-1', 'agent-1'),
                                    ('evidence-2', 'incident-2', 'doc-1', NULL);
        INSERT INTO task_grants (id, agent_id, incident_id, action, role, expires_at) VALUES
          ('investigation', 'agent-1', 'incident-1', 'read', 'investigator', now() + interval '1 hour'),
          ('reporting', 'agent-2', 'incident-1', 'read', 'reporter', now() + interval '1 hour');
    """)


COMPARE_PATHS = """
query ComparePaths($incidentId: ID!, $documentId: ID!) {
  throughIncident: incident(id: $incidentId) {
    evidence { document { id summary details } }
  }
  direct: document(id: $documentId) { id summary details }
}
"""


def main():
    with psycopg.connect(os.environ["GEAC_POSTGRES_DSN"], autocommit=True) as db:
        seed_demo(db)
        for task in ("investigation", "reporting"):
            result = execute(
                db, COMPARE_PATHS, token=f"demo-{task}", task_id=task,
                variables={"incidentId": "incident-1", "documentId": "doc-1"},
            )
            print(f"{task}:\n{json.dumps(result.formatted, indent=2)}")
            if result.errors:
                raise SystemExit(1)


if __name__ == "__main__":
    main()
