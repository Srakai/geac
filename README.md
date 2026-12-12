# GEAC: Graph-Embedded Access Control

~~Production-grade~~, field-level access control for recursive object graphs.
Permissions are embedded in models, not external policies.

Supports attribute based access control (ABAC) via path-dependent permissions for multiple backends: SQLModel, Pydantic, SQLAlchemy, PynamoDB.

## Install

```bash
uv pip install geac                    # core only
uv pip install geac[sqlmodel,pydantic,sqlalchemy,pynamodb] # multiple adapters
```

## Usage

See [examples/geac_agent_path_dependent_demo.py](examples/geac_agent_path_dependent_demo.py) for full usage patterns.

```python
from geac.contrib.sqlmodel import DeclarativeGeacModel, ProtectedField
from geac.serialize import Serializer
from geac.core import AccessContext, AccessAction
from typing import List, Optional

class Incident(DeclarativeGeacModel):
    id: str = ProtectedField(default=..., permissions={"read": "*"})
    reporter_id: str = ProtectedField(default=..., permissions={"read": "*"})
    description: str = ProtectedField(default=..., permissions={"read": ["@reporter_id", "@assigned_id"]})
    assigned_id: str = ProtectedField(default=..., permissions={"read": "*"})

class Event(DeclarativeGeacModel):
    id: str = ProtectedField(default=..., permissions={"read": "*"})
    owner_id: str = ProtectedField(default=..., permissions={"read": "*"})
    title: str = ProtectedField(default=..., permissions={"read": "*"})
    metadata: List[str] = ProtectedField(default=[], permissions={"read": ["@owner_id", "@incident.assigned_id"]})
    incident: Optional[Incident] = ProtectedField(
        default=None,
        permissions={"read": ["@owner_id", "@incident.reporter_id"]},
    )

# Create an event with an incident
event = Event(
    id="event1",
    owner_id="user1",
    title="System Outage",
    metadata=["kernel", "is", "panik"],
    incident=Incident(
        id="incident1",
        reporter_id="user2",
        description="The system is down.",
        assigned_id="user3",
    ),
)
# Simulate an agent trying to read the event
context = AccessContext(principal="user3", action=AccessAction.READ)
serialized_event = Serializer().dump(event.to_graph_node(), context)
print(serialized_event)
```

## Branch-scoped roles

Declare role requirements and relationship mappings inline with SQLModel `ProtectedField`:

```python
from geac import Branch
from geac.contrib.sqlmodel import DeclarativeGeacModel, ProtectedField

class Citation(DeclarativeGeacModel):
    title: str = ProtectedField(default=..., permissions={"read": ["role:title_reader"]})

class Clause(DeclarativeGeacModel):
    __geac_roles__ = {"summary_reader": "@reader_ids"}

    reader_ids: list[str] = ProtectedField(default_factory=list, permissions={"read": []})
    citation: Citation = ProtectedField(
        default=...,
        permissions={"read": ["role:summary_reader"]},
        grant_on_read={"summary_reader": "title_reader"},
    )

clause = Clause(reader_ids=["alice"], citation=Citation(title="Source material"))
root = Branch(clause.to_graph_node(), principal="alice")
children = root.follow("citation", lambda: [clause.citation.to_graph_node()])
title = children[0].read("title") if children else None
```

`__geac_roles__` maps role names to attribute references or predicates called as
`predicate(model, context)`. The context carries the authenticated `principal`,
`action`, and any server-verified `task` passed to `Branch`. All matching rules apply.
Each `grant_on_read` entry accepts one destination name or a sequence of names.
`follow()` checks the relationship before loading, deduplicates destinations from
every active source role, and evaluates each child's local rules independently.
The child's schema uses the combined role set for its own fields and relationships.
A relationship without a mapping confers no incoming roles. A fresh root uses its own task
and local policy; it does not reuse any earlier visit's roles. `remaining_depth`
limits how many relationship hops can be followed from the current visit.

## Task-scoped GraphQL on PostgreSQL

The [incident example](examples/graphql_incidents.py) runs the same GraphQL operation as
two authenticated demo agents. Set `GEAC_POSTGRES_DSN` to a PostgreSQL connection string
with permission to create temporary tables, then run from the repository root:

```bash
export GEAC_POSTGRES_DSN='postgresql://localhost/geac'
uv run --extra graphql python -m examples.graphql_incidents
uv run --extra test --extra graphql python -m pytest
```

The demo seeds records and grants in temporary tables on the same connection. It prints
the following visibility for document `doc-1`:

| Agent | Through `incident → evidence → document` | Direct `document` lookup |
| --- | --- | --- |
| Investigator | ID, summary, details | ID; summary and details are `null` |
| Reporter | ID and summary; details are `null` | ID; summary and details are `null` |

The Python `execute()` entry point checks the demo credential and selected task grant
for each operation. In the extended fixture, the investigator also qualifies as a
reviewer on the incident and as custodian on one evidence record. The `document`
relationship can expose audit notes through that record, while `preview` reaches the
same document with only its ID and summary visible. GraphQL reads require explicit
GEAC policies and return `null` on denial. The example uses fixture credentials and
runs without an HTTP server. The PostgreSQL tests skip when the DSN is unset.
