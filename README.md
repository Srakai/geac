# GEAC: Graph-Embedded Access Control

Production-grade, field-level access control for recursive object graphs.
Permissions are embedded in models, not external policies.

## Install

```bash
uv pip install geac                    # core only
uv pip install geac[sqlalchemy]        # with SQLAlchemy adapter
uv pip install geac[pydantic,sqlmodel] # multiple adapters
uv pip install geac[all]               # everything
```

## Usage

See [examples/medical_records.py](examples/medical_records.py) for full usage patterns.

```python
# 1. Define Rules
schema = build_schema("User").field("ssn").readable_by("@owner_id").build()

# 2. Serialize (Alice sees ssn, Bob does not)
data = DumpQuery(user_node).with_principal("alice").execute()
```

## Testing

Run the test suite:
`python3 -m pytest test/test_geac.py`
