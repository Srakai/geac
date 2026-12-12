import os

import pytest

psycopg = pytest.importorskip("psycopg")
pytest.importorskip("graphql")
pytest.importorskip("sqlmodel")

from examples import graphql_incidents as demo
from graphql import GraphQLField, GraphQLString

pytestmark = pytest.mark.integration

DIRECT = {"id": "doc-1", "summary": None, "details": None}
VARIABLES = {"incidentId": "incident-1", "documentId": "doc-1"}


@pytest.fixture
def db():
    dsn = os.environ.get("GEAC_POSTGRES_DSN")
    if not dsn:
        pytest.skip("set GEAC_POSTGRES_DSN to run PostgreSQL integration tests")
    with psycopg.connect(dsn, autocommit=True) as conn:
        demo.seed_demo(conn)
        yield conn


def run(db, operation=demo.COMPARE_PATHS, *, token="demo-investigation", task="investigation"):
    result = demo.execute(db, operation, token=token, task_id=task, variables=VARIABLES)
    assert result.errors is None, result.formatted
    return result.data


@pytest.mark.parametrize("task,details", [
    ("investigation", "Internal recovery notes"),
    ("reporting", None),
])
def test_same_document_has_different_visibility_by_path_and_root_order(db, task, details):
    nested = {"evidence": [{"document": {"id": "doc-1", "summary": "Outage report", "details": details}}]}
    expected = {"throughIncident": nested, "direct": DIRECT}
    assert run(db, token=f"demo-{task}", task=task) == expected

    reversed_roots = """
    query ComparePaths($incidentId: ID!, $documentId: ID!) {
      direct: document(id: $documentId) { id summary details }
      throughIncident: incident(id: $incidentId) { evidence { document { id summary details } } }
      ungranted: incident(id: "incident-2") { evidence { document { id summary details } } }
    }
    """
    assert run(db, reversed_roots, token=f"demo-{task}", task=task) == {
        **expected, "ungranted": None,
    }


def test_repeated_roots_and_edges_get_independent_visits(db, monkeypatch):
    db.execute("INSERT INTO evidence VALUES ('evidence-3', 'incident-1', 'doc-1', NULL)")
    original = demo.OperationReads.incident
    branches = []

    def record_visit(reads, id):
        branch = original(reads, id)
        branches.append(branch)
        return branch

    monkeypatch.setattr(demo.OperationReads, "incident", record_visit)
    result = run(db, """
    {
      first: incident(id: "incident-1") { evidence { document { id summary } } }
      again: incident(id: "incident-1") { evidence { document { id summary } } }
      inspect_document: document(id: "doc-1") { id summary }
    }
    """)
    assert len(branches) == 2 and branches[0] is not branches[1]
    nested = {"evidence": [{"document": {"id": "doc-1", "summary": "Outage report"}}] * 2}
    assert result == {
        "first": nested, "again": nested, "inspect_document": {"id": "doc-1", "summary": None},
    }


@pytest.mark.parametrize("update", [
    "UPDATE task_grants SET expires_at = now() - interval '1 second' WHERE id = 'investigation'",
    "UPDATE task_grants SET revoked_at = now() WHERE id = 'investigation'",
    "UPDATE task_grants SET action = 'write' WHERE id = 'investigation'",
])
def test_each_operation_rechecks_the_grant(db, update):
    assert run(db)["throughIncident"] is not None
    db.execute(update)
    assert run(db) == {"throughIncident": None, "direct": DIRECT}


@pytest.mark.parametrize("task", [None, "unknown-task", "reporting"])
def test_no_incident_access_without_a_grant_for_the_authenticated_agent(db, task):
    assert run(db, task=task) == {"throughIncident": None, "direct": DIRECT}


def test_agent_id_is_not_an_authentication_credential(db):
    result = demo.execute(db, '{ document(id: "doc-1") { id } }', token="agent-1")
    assert result.data is None
    assert result.errors[0].message == "Unauthenticated"


def test_no_mapping_leaves_evidence_without_document_access(db, monkeypatch):
    monkeypatch.setattr(demo.Incident.model_fields["evidence"], "_geac_grant_on_read", {})

    def denied_loader(*args):
        pytest.fail("the denied document edge must not invoke its loader")

    monkeypatch.setattr(demo.OperationReads, "_load_document", denied_loader)
    assert run(db, """
    { incident(id: "incident-1") { id evidence { document { summary } } } }
    """) == {"incident": {"id": "incident-1", "evidence": [{"document": None}]}}


def test_exposed_fields_need_explicit_policies_and_resolvers(db, monkeypatch):
    fields = demo.SCHEMA.get_type("Document").fields
    # Even though the row contains details, exposing it without a READ rule denies it.
    monkeypatch.setattr(demo.Document.model_fields["details"], "_geac_permissions", {})
    # An unwired field must not expose internal attributes on the branch wrapper.
    monkeypatch.setitem(fields, "principal", GraphQLField(GraphQLString))
    assert run(db, """
    { incident(id: "incident-1") { evidence { document { id details principal } } } }
    """) == {"incident": {"evidence": [{"document": {
        "id": "doc-1", "details": None, "principal": None,
    }}]}}


def test_combined_roles_stay_on_each_graphql_branch(db):
    db.execute("INSERT INTO evidence VALUES ('evidence-3', 'incident-1', 'doc-1', NULL)")
    fields = "{ id summary details audit }"
    full = f"document {fields}"
    limited = f"preview {fields}"
    direct = f'direct: document(id: "doc-1") {fields}'
    incident = 'incident(id: "incident-1") { evidence { id custodian_id %s %s } }'
    hidden = {**DIRECT, "audit": None}
    summary = {**hidden, "summary": "Outage report"}
    details = {**summary, "details": "Internal recovery notes"}
    expected = {
        "direct": hidden,
        "incident": {"evidence": [
            {"id": "evidence-1", "custodian_id": "agent-1",
             "document": {**details, "audit": "Audit notes"}, "preview": summary},
            {"id": "evidence-3", "custodian_id": None,
             "document": details, "preview": summary},
        ]},
    }
    assert run(db, "{ " + (incident % (full, limited)) + " " + direct + " }") == expected
    assert run(db, "{ " + direct + " " + (incident % (limited, full)) + " }") == expected
