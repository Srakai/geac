# GEAC Test Suite

Comprehensive test suite for the GEAC (Graph-Embedded Access Control) library.

## Overview

This test suite provides high-quality, scenario-driven tests covering all major components and integrations of GEAC:

- **72 total tests** with **64% code coverage**
- Tests focused on **quality over quantity** - each test validates specific scenarios
- **All adapter integrations** tested (SQLAlchemy, SQLModel, Pydantic, PynamoDB)
- **Real-world scenarios** including medical records, collaborative documents, and hierarchical access
- **Edge cases and security** scenarios thoroughly tested

## Test Organization

### Test Files

1. **`test_geac.py`** (18 tests) - Core functionality tests
   - Permission rules and policies
   - Schema management
   - Serialization and mutation
   - End-to-end integration

2. **`test_declarative.py`** (2 tests) - Declarative schema building
   - Schema construction from declarative models
   - Auto-reference resolution

3. **`test_adapters.py`** (15 tests) - ORM/Framework adapter tests
   - SQLAlchemy adapter (4 tests)
   - Pydantic adapter (4 tests)
   - SQLModel adapter (3 tests)
   - PynamoDB adapter (4 tests)

4. **`test_introspect.py`** (17 tests) - Introspection and validation
   - Schema analysis (5 tests)
   - Access simulation (6 tests)
   - Schema validation (3 tests)
   - Integration workflows (3 tests)

5. **`test_scenarios.py`** (20 tests) - Real-world integration scenarios
   - Multi-role access (4 tests)
   - Hierarchical permissions (4 tests)
   - Edge cases and security (5 tests)
   - Cycle detection and depth limits (2 tests)
   - Complex permission resolution (3 tests)
   - Real-world scenarios (2 tests)

## Running Tests

### Prerequisites

Install test dependencies using uv (recommended):

```bash
# Install uv
pip install uv

# Create virtual environment and install test dependencies
uv venv .venv
uv pip install -e ".[test]"
```

Or using pip directly:

```bash
pip install -e ".[test]"
```

### Run All Tests

```bash
pytest test/
```

### Run Specific Test Categories

```bash
# Core functionality
pytest test/test_geac.py

# Adapter integrations
pytest test/test_adapters.py -m adapter

# Integration scenarios
pytest test/test_scenarios.py -m integration

# Unit tests
pytest test/test_introspect.py -m unit
```

### Run with Coverage

```bash
# Terminal coverage report
pytest test/ --cov=geac --cov-report=term-missing

# HTML coverage report
pytest test/ --cov=geac --cov-report=html
# Open htmlcov/index.html in a browser
```

### Run Specific Tests

```bash
# Run a specific test class
pytest test/test_adapters.py::TestSQLAlchemyAdapter

# Run a specific test
pytest test/test_scenarios.py::TestMultiRoleAccess::test_author_full_access

# Run tests matching a pattern
pytest test/ -k "access_control"
```

## Test Markers

Tests are organized with pytest markers for easy filtering:

- `@pytest.mark.unit` - Unit tests for isolated functionality
- `@pytest.mark.integration` - Integration tests with external libraries
- `@pytest.mark.adapter` - Adapter-specific tests

## Key Test Scenarios Covered

### 1. Adapter Integration Tests
- Graph node creation for each ORM/framework
- Serialization with access control enforcement
- Mutation with write permission enforcement
- Field retrieval and introspection

### 2. Multi-Role Access Scenarios
- **Document collaboration**: Authors, editors, viewers, and outsiders with different permissions
- **Hierarchical organizations**: Admin vs member access levels
- **Dynamic permission resolution**: Using `@owner_id`, `@admin_ids`, etc.

### 3. Security and Edge Cases
- Empty principal lists (explicit deny)
- Bypass access control for system operations
- Field filters combined with access control
- Multiple dynamic references
- Null value handling in dynamic references
- Mixed static and dynamic principals

### 4. Real-World Scenarios
- **Medical Records**: Patient and doctor access with different visibility levels
- **Collaborative Documents**: Multi-user editing with version control
- **Hierarchical Access**: Organization admin and member roles

### 5. Graph Safety
- Cycle detection to prevent infinite loops
- Depth limit enforcement
- Serializer state management

## Coverage Report

Current coverage: **64%**

| Module | Coverage | Key Tested Areas |
|--------|----------|------------------|
| `core.py` | 86% | Permission rules, policies, context |
| `serialize.py` | 93% | Serialization, mutation, queries |
| `adapters/base.py` | 88% | Schema builder, fluent API |
| `adapters/sqlalchemy.py` | 91% | SQLAlchemy integration |
| `adapters/pydantic.py` | 82% | Pydantic integration |
| `adapters/pynamodb.py` | 77% | PynamoDB integration |
| `adapters/sqlmodel.py` | 62% | SQLModel integration |
| `declarative.py` | 84% | Declarative schema building |
| `introspect.py` | 70% | Analysis, simulation, validation |

**Not covered** (intentionally excluded):
- `cli_util.py` (0%) - CLI tool, requires manual testing
- `contrib/*` (0%) - Contrib modules, planned for future tests

## Writing New Tests

### Test Structure

```python
import pytest
from geac import AccessContext, AccessAction, ModelSchema
from geac.adapters import build_schema

@pytest.mark.unit  # or @pytest.mark.integration
class TestMyFeature:
    """Test suite for my feature."""
    
    @pytest.fixture
    def sample_schema(self):
        """Create a test schema."""
        return (
            build_schema("MyModel")
            .field("public_field").public()
            .field("protected_field").readable_by("@owner_id")
            .build()
        )
    
    def test_specific_behavior(self, sample_schema):
        """Test a specific behavior with clear assertions."""
        # Arrange
        context = AccessContext(principal="user123")
        
        # Act
        result = do_something(sample_schema, context)
        
        # Assert
        assert result == expected_value
```

### Best Practices

1. **Clear test names**: Use descriptive names that explain what is being tested
2. **Single responsibility**: Each test should validate one specific behavior
3. **Arrange-Act-Assert**: Structure tests with clear setup, execution, and verification
4. **Use fixtures**: Share common setup code using pytest fixtures
5. **Avoid test interdependence**: Tests should be runnable in any order
6. **Test edge cases**: Include boundary conditions and error scenarios
7. **Fresh serializers**: Create new `Serializer()` instances for each dump operation to avoid state reuse

### Important Note: Serializer State Management

Due to cycle detection, **always create a new Serializer instance** when dumping the same node multiple times:

```python
# ❌ Wrong - reuses state, causes false cycle detection
serializer = Serializer()
result1 = serializer.dump(node, context1)
result2 = serializer.dump(node, context2)  # Will show as cycle!

# ✅ Correct - fresh state for each operation
serializer1 = Serializer()
result1 = serializer1.dump(node, context1)

serializer2 = Serializer()
result2 = serializer2.dump(node, context2)
```

## Continuous Integration

Tests are designed to run in CI/CD pipelines:

```yaml
# Example GitHub Actions workflow
- name: Run tests
  run: |
    pip install uv
    uv pip install -e ".[test]"
    pytest test/ --cov=geac --cov-report=xml

- name: Upload coverage
  uses: codecov/codecov-action@v3
  with:
    file: ./coverage.xml
```

## Future Test Additions

Planned test enhancements:

- [ ] Contrib module tests (sqlalchemy, sqlmodel, pynamodb declarative helpers)
- [ ] CLI utility tests
- [ ] Performance benchmarks
- [ ] Stress tests for large graphs
- [ ] Concurrency and thread-safety tests
- [ ] Additional edge case scenarios

## Contributing

When adding new features:

1. Write tests first (TDD approach)
2. Ensure new tests follow existing patterns
3. Maintain or improve coverage percentage
4. Document complex test scenarios
5. Run full test suite before submitting PR

## Troubleshooting

### Import Errors
If you see import errors for optional dependencies (SQLAlchemy, Pydantic, etc.), tests will automatically skip:

```bash
# Install all adapters for complete testing
uv pip install -e ".[test]"
```

### Database Connection Issues
Adapter tests use in-memory databases - no external database required.

### Slow Tests
Some tests may be slower due to database setup. Use markers to skip them:

```bash
pytest test/ -m "not slow"
```

## License

Tests are part of the GEAC project and follow the same license.
