"""
GEAC: Tests
"""

import pytest
from dataclasses import dataclass
from typing import List

from geac import (
    AccessAction,
    AccessContext,
    PermissionRule,
    DirectPermissionResolver,
    FieldPolicy,
    ModelSchema,
    DataclassGraphNode,
    Serializer,
    Mutator,
    DumpQuery,
    build_schema,
)


# ============================================================================
# Test Fixtures
# ============================================================================


@dataclass
class TestUser:
    """Simple test model."""

    id: str
    name: str
    email: str
    ssn: str
    owner_id: str
    admin_ids: List[str] = None

    def __post_init__(self):
        if self.admin_ids is None:
            self.admin_ids = []


def create_test_schema() -> ModelSchema:
    """Create a test schema."""
    return (
        build_schema("TestUser")
        .field("id")
        .public()
        .field("name")
        .public()
        .field("email")
        .readable_by("@owner_id")
        .field("ssn")
        .readable_by("@owner_id")
        .writable_by("@owner_id")
        .field("admin_ids")
        .public()
        .build()
    )


# ============================================================================
# Permission Model Tests
# ============================================================================


class TestPermissionRule:
    """Test permission evaluation."""

    def test_public_permission(self):
        """Public rules allow everyone."""
        rule = PermissionRule(AccessAction.READ, allow_principals=None)
        context = AccessContext(principal="anyone")
        assert rule.check(context) is True

    def test_explicit_deny(self):
        """Empty principal list denies everyone."""
        rule = PermissionRule(AccessAction.READ, allow_principals=[])
        context = AccessContext(principal="anyone")
        assert rule.check(context) is False

    def test_whitelist(self):
        """Whitelist allows only specified principals."""
        rule = PermissionRule(AccessAction.READ, allow_principals=["alice", "bob"])
        assert rule.check(AccessContext(principal="alice")) is True
        assert rule.check(AccessContext(principal="bob")) is True
        assert rule.check(AccessContext(principal="charlie")) is False


class TestFieldPolicy:
    """Test field-level policies."""

    def test_policy_creation(self):
        """Create and add rules to policy."""
        policy = FieldPolicy("email")
        rule = PermissionRule(AccessAction.READ, allow_principals=["alice"])
        policy.add_rule(rule)

        assert policy.field_name == "email"
        assert AccessAction.READ in policy.rules

    def test_no_rule_defaults_to_allow(self):
        """Missing rule defaults to allow."""
        policy = FieldPolicy("name")
        context = AccessContext(principal="anyone")
        assert policy.check(context) is True

    def test_dynamic_resolution(self):
        """Resolve dynamic @ref principals."""

        def get_value(ref):
            if ref == "owner_id":
                return "alice"
            return None

        resolver = DirectPermissionResolver(get_value)
        policy = FieldPolicy("ssn")
        policy.add_rule(
            PermissionRule(AccessAction.READ, allow_principals=["@owner_id"])
        )

        context = AccessContext(principal="alice")
        assert policy.check(context, resolver) is True

        context = AccessContext(principal="bob")
        assert policy.check(context, resolver) is False


class TestModelSchema:
    """Test schema organization."""

    def test_add_and_retrieve_policies(self):
        """Add policies to schema."""
        schema = ModelSchema("User")
        policy = FieldPolicy("email")
        policy.add_rule(PermissionRule(AccessAction.READ, allow_principals=["alice"]))
        schema.add_policy(policy)

        assert schema.get_policy("email") is not None
        assert schema.get_policy("nonexistent") is None

    def test_field_access_check(self):
        """Check field access through schema."""
        schema = create_test_schema()

        # Public field
        assert (
            schema.check_field_access("name", AccessContext(principal="anyone")) is True
        )

        # Protected field
        user = TestUser(
            id="u1",
            name="Alice",
            email="alice@example.com",
            ssn="123-45-6789",
            owner_id="u1",
        )
        resolver = DirectPermissionResolver(lambda ref: getattr(user, ref))

        context_owner = AccessContext(principal="u1")
        assert schema.check_field_access("email", context_owner, resolver) is True

        context_other = AccessContext(principal="bob")
        assert schema.check_field_access("email", context_other, resolver) is False


# ============================================================================
# Serialization Tests
# ============================================================================


class TestSerializer:
    """Test recursive serialization with access control."""

    def test_simple_serialization(self):
        """Serialize basic fields."""
        user = TestUser(
            id="u1",
            name="Alice",
            email="alice@example.com",
            ssn="123-45-6789",
            owner_id="u1",
        )
        schema = create_test_schema()
        node = DataclassGraphNode(user, schema)

        serializer = Serializer()
        context = AccessContext(principal="u1")
        result = serializer.dump(node, context)

        assert result["id"] == "u1"
        assert result["name"] == "Alice"
        assert "email" in result  # Owner can read
        assert "ssn" in result  # Owner can read

    def test_access_denied(self):
        """Deny access to protected fields."""
        user = TestUser(
            id="u1",
            name="Alice",
            email="alice@example.com",
            ssn="123-45-6789",
            owner_id="u1",
        )
        schema = create_test_schema()
        node = DataclassGraphNode(user, schema)

        serializer = Serializer()
        context = AccessContext(principal="bob")  # Different principal
        result = serializer.dump(node, context)

        assert result["id"] == "u1"
        assert result["name"] == "Alice"
        assert "email" not in result  # Not owner
        assert "ssn" not in result  # Not owner

    def test_bypass_access_control(self):
        """Bypass all access checks."""
        user = TestUser(
            id="u1",
            name="Alice",
            email="alice@example.com",
            ssn="123-45-6789",
            owner_id="u1",
        )
        schema = create_test_schema()
        node = DataclassGraphNode(user, schema)

        serializer = Serializer()
        context = AccessContext(principal="unauthorized")
        result = serializer.dump(node, context, bypass_access=True)

        # All fields should be present
        assert result["ssn"] == "123-45-6789"
        assert result["email"] == "alice@example.com"

    def test_field_filter(self):
        """Filter fields during serialization."""
        user = TestUser(
            id="u1",
            name="Alice",
            email="alice@example.com",
            ssn="123-45-6789",
            owner_id="u1",
        )
        schema = create_test_schema()
        node = DataclassGraphNode(user, schema)

        serializer = Serializer()
        context = AccessContext(principal="u1")
        result = serializer.dump(
            node, context, field_filter=lambda f: f in ["id", "name"]
        )

        assert "id" in result
        assert "name" in result
        assert "email" not in result
        assert "ssn" not in result


class TestDumpQuery:
    """Test fluent query builder."""

    def test_fluent_builder(self):
        """Build query with fluent API."""
        user = TestUser(
            id="u1",
            name="Alice",
            email="alice@example.com",
            ssn="123-45-6789",
            owner_id="u1",
        )
        schema = create_test_schema()
        node = DataclassGraphNode(user, schema)

        result = (
            DumpQuery(node)
            .with_principal("u1")
            .only_fields("id", "name", "email")
            .execute()
        )

        assert "id" in result
        assert "name" in result
        assert "email" in result
        assert "ssn" not in result

    def test_exclude_fields(self):
        """Exclude specific fields."""
        user = TestUser(
            id="u1",
            name="Alice",
            email="alice@example.com",
            ssn="123-45-6789",
            owner_id="u1",
        )
        schema = create_test_schema()
        node = DataclassGraphNode(user, schema)

        result = DumpQuery(node).with_principal("u1").exclude_fields("ssn").execute()

        assert "ssn" not in result
        assert "email" in result


# ============================================================================
# Mutation Tests
# ============================================================================


class TestMutator:
    """Test field mutation with access control."""

    def test_write_allowed(self):
        """Allow write to writable fields."""
        user = TestUser(
            id="u1",
            name="Alice",
            email="alice@example.com",
            ssn="123-45-6789",
            owner_id="u1",
        )
        schema = create_test_schema()
        node = DataclassGraphNode(user, schema)

        mutator = Mutator()
        context = AccessContext(principal="u1", action=AccessAction.WRITE)
        mutator.update(node, {"ssn": "999-88-7777"}, context)

        assert user.ssn == "999-88-7777"

    def test_write_denied(self):
        """Deny write to read-only fields."""
        user = TestUser(
            id="u1",
            name="Alice",
            email="alice@example.com",
            ssn="123-45-6789",
            owner_id="u1",
        )
        schema = create_test_schema()
        node = DataclassGraphNode(user, schema)

        mutator = Mutator()
        context = AccessContext(principal="bob", action=AccessAction.WRITE)
        mutator.update(node, {"ssn": "HACKED"}, context)

        # Should not change
        assert user.ssn == "123-45-6789"

    def test_public_field_write(self):
        """Public fields are writable by anyone."""
        user = TestUser(
            id="u1",
            name="Alice",
            email="alice@example.com",
            ssn="123-45-6789",
            owner_id="u1",
        )
        schema = create_test_schema()
        node = DataclassGraphNode(user, schema)

        mutator = Mutator()
        context = AccessContext(principal="bob", action=AccessAction.WRITE)
        mutator.update(node, {"name": "Bob"}, context)

        # Should change because field is public
        assert user.name == "Bob"


# ============================================================================
# Integration Tests
# ============================================================================


class TestEndToEnd:
    """End-to-end integration tests."""

    def test_serialize_and_mutate(self):
        """Full cycle: serialize, check access, mutate."""
        user = TestUser(
            id="u1",
            name="Alice",
            email="alice@example.com",
            ssn="123-45-6789",
            owner_id="u1",
        )
        schema = create_test_schema()
        node = DataclassGraphNode(user, schema)

        # Owner reads full record
        owner_view = DumpQuery(node).with_principal("u1").execute()
        assert owner_view["ssn"] == "123-45-6789"

        # Owner updates SSN
        mutator = Mutator()
        mutator.update(
            node,
            {"ssn": "000-11-2222"},
            AccessContext(principal="u1", action=AccessAction.WRITE),
        )
        assert user.ssn == "000-11-2222"

        # Stranger reads partial record
        stranger_view = DumpQuery(node).with_principal("stranger").execute()
        assert "ssn" not in stranger_view
        assert "name" in stranger_view


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
