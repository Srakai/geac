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
