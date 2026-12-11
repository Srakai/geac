"""Read-only GraphQL incident demo using PostgreSQL (run as a module)."""

import json
import os
from dataclasses import dataclass

import psycopg
from graphql import ExecutionResult, GraphQLError, build_schema, graphql_sync

from geac import AccessAction, Branch, DataclassGraphNode, GraphNode
from geac import build_schema as policy_schema


@dataclass(frozen=True)
class Incident:
    id: str

    policy = (
        policy_schema("Incident")
        .field("_root").readable_by_roles("investigator", "reporter")
        .field("id").public(AccessAction.READ)
        .field("evidence").readable_by_roles("investigator", "reporter")
        .build()
    )
    evidence_roles = {
        "investigator": "inspect_evidence",
        "reporter": "summarize_evidence",
    }


@dataclass(frozen=True)
class Evidence:
    id: str
    document_id: str

    policy = (
        policy_schema("Evidence")
        .field("document").readable_by_roles("inspect_evidence", "summarize_evidence")
        .build()
    )
    document_roles = {
        "inspect_evidence": "inspect_document",
        "summarize_evidence": "summarize_document",
    }


@dataclass(frozen=True)
class Document:
    id: str
    summary: str
    details: str

    policy = (
        policy_schema("Document")
        .field("_root").public(AccessAction.READ)
        .field("id").public(AccessAction.READ)
        .field("summary").readable_by_roles("inspect_document", "summarize_document")
        .field("details").readable_by_roles("inspect_document")
        .build()
    )


def as_node(record: Incident | Evidence | Document) -> DataclassGraphNode:
    return DataclassGraphNode(record, record.policy)


@dataclass(frozen=True)
class OperationReads:
    """Request-local data access; only the transport constructs this context."""

    db: psycopg.Connection
    principal: str
    grant: tuple[str, str] | None  # verified incident ID and role, if any

    def incident(self, id: str) -> Branch | None:
        if self.grant is None or self.grant[0] != id:
            return None
        row = self.db.execute("SELECT id FROM incidents WHERE id = %s", (id,)).fetchone()
        return self._root(as_node(Incident(*row)), frozenset({self.grant[1]})) if row else None

    def document(self, id: str) -> Branch | None:
        node = next(self._load_document(id), None)
        return self._root(node) if node is not None else None

    def _root(self, node: GraphNode, roles: frozenset[str] = frozenset()) -> Branch | None:
        # _root is the policy for resolving the record from Query, not a scalar.
        branch = Branch(node, self.principal, roles=roles)
        return branch if branch.allows("_root") else None

    def field(self, branch: Branch, name: str):
        return branch.read(name)

    def evidence(self, branch: Branch) -> tuple[Branch, ...] | None:
        return branch.follow(
            "evidence",
            lambda: self._load_evidence(branch.node.get_id()),
            role_map=Incident.evidence_roles,
        )

    def evidence_document(self, branch: Branch) -> Branch | None:
        children = branch.follow(
            "document",
            lambda: self._load_document(branch.node.get_field_value("document_id")),
            role_map=Evidence.document_roles,
        )
        return children[0] if children else None

    def _load_evidence(self, incident_id):
        rows = self.db.execute(
            "SELECT id, document_id FROM evidence WHERE incident_id = %s ORDER BY id",
            (incident_id,),
        )
        return (as_node(Evidence(*row)) for row in rows)

    def _load_document(self, document_id):
        rows = self.db.execute(
            "SELECT id, summary, details FROM documents WHERE id = %s", (document_id,),
        )
        return (as_node(Document(*row)) for row in rows)


def _resolve_field(branch, info, **_args):
    return info.context.field(branch, info.field_name)


def _schema():
    schema = build_schema("""
        type Query { incident(id: ID!): Incident, document(id: ID!): Document }
        type Incident { id: ID, evidence: [Evidence!] }
        type Evidence { document: Document }
        type Document { id: ID, summary: String, details: String }
    """)
    schema.query_type.fields["incident"].resolve = lambda _, info, id: info.context.incident(id)
    schema.query_type.fields["document"].resolve = lambda _, info, id: info.context.document(id)
    incident_fields = schema.get_type("Incident").fields
    incident_fields["id"].resolve = _resolve_field
    incident_fields["evidence"].resolve = lambda branch, info: info.context.evidence(branch)
    schema.get_type("Evidence").fields["document"].resolve = (
        lambda branch, info: info.context.evidence_document(branch)
    )
    document_fields = schema.get_type("Document").fields
    for name in ("id", "summary", "details"):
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
        grant = db.execute(
            """SELECT incident_id, role FROM task_grants
               WHERE id = %s AND agent_id = %s AND action = %s
                 AND expires_at > statement_timestamp() AND revoked_at IS NULL""",
            (task_id, principal, AccessAction.READ.value),
        ).fetchone()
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
        CREATE TEMP TABLE incidents (id text PRIMARY KEY);
        CREATE TEMP TABLE documents (id text PRIMARY KEY, summary text NOT NULL, details text NOT NULL);
        CREATE TEMP TABLE evidence (
            id text PRIMARY KEY,
            incident_id text NOT NULL REFERENCES incidents,
            document_id text NOT NULL REFERENCES documents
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
        INSERT INTO incidents VALUES ('incident-1'), ('incident-2');
        INSERT INTO documents VALUES ('doc-1', 'Outage report', 'Internal recovery notes');
        INSERT INTO evidence VALUES ('evidence-1', 'incident-1', 'doc-1'),
                                    ('evidence-2', 'incident-2', 'doc-1');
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
