# GEAC: Graph-Embedded Access Control

Production-grade, field-level access control for recursive object graphs.
Permissions are embedded in models, not external policies.

## Install

```bash
uv pip install geac                    # core only
uv pip install geac[sqlmodel,pydantic,sqlalchemy,pynamodb] # multiple adapters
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

Run the comprehensive test suite:

```bash
# Install test dependencies
uv pip install -e ".[test]"

# Run all tests
pytest test/

# Run with coverage
pytest test/ --cov=geac --cov-report=term-missing
```

The test suite includes:
- **72 tests** with **64% code coverage**
- Complete adapter integration tests (SQLAlchemy, SQLModel, Pydantic, PynamoDB)
- Real-world scenario tests (medical records, collaborative documents, hierarchical access)
- Edge case and security validation
- Introspection and validation tools

See [test/README.md](test/README.md) for detailed testing documentation.

## Development

```bash
# Setup development environment with uv
pip install uv
uv venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
uv pip install -e ".[test]"

# Run tests
pytest test/

# Run tests with coverage
pytest test/ --cov=geac --cov-report=html
```
