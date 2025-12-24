"""
Comprehensive tests for GEAC introspection and validation tools.

Tests cover schema analysis, access simulation, and validation features.
"""

import pytest
from dataclasses import dataclass

from geac import (
    AccessContext,
    AccessAction,
    PermissionRule,
    FieldPolicy,
    ModelSchema,
)
from geac.adapters import build_schema
from geac.introspect import (
    AccessLevel,
    FieldAccessAnalysis,
    SchemaAnalysis,
    SchemaIntrospector,
    AccessSimulator,
    SchemaValidator,
)


# ============================================================================
# Schema Analysis Tests
# ============================================================================


@pytest.mark.unit
class TestSchemaIntrospector:
    """Test schema introspection and analysis."""

    def test_analyze_public_fields(self):
        """Test identifying public fields."""
        schema = (
            build_schema("User")
            .field("id")
            .public()
            .field("name")
            .public()
            .field("email")
            .readable_by("@owner_id")
            .build()
        )

        analysis = SchemaIntrospector.analyze(schema)

        assert "id" in analysis.public_fields()
        assert "name" in analysis.public_fields()
        assert "email" not in analysis.public_fields()

    def test_analyze_private_fields(self):
        """Test identifying explicitly denied fields."""
        schema = (
            build_schema("User")
            .field("secret")
            .deny_all()
            .field("internal")
            .readonly()
            .writable_by()  # Empty list = deny
            .build()
        )

        analysis = SchemaIntrospector.analyze(schema)

        assert "secret" in analysis.private_fields()

    def test_analyze_restricted_fields(self):
        """Test identifying fields with selective access."""
        schema = (
            build_schema("User")
            .field("email")
            .readable_by("@owner_id")
            .field("ssn")
            .readable_by("@owner_id", "admin")
            .build()
        )

        analysis = SchemaIntrospector.analyze(schema)

        assert "email" in analysis.restricted_fields()
        assert "ssn" in analysis.restricted_fields()

    def test_field_access_analysis_details(self):
        """Test detailed field access analysis."""
        schema = (
            build_schema("User")
            .field("ssn")
            .readable_by("@owner_id")
            .writable_by("@owner_id")
            .build()
        )

        analysis = SchemaIntrospector.analyze(schema)
        field_analysis = analysis.fields["ssn"]

        assert field_analysis.field_name == "ssn"
        assert field_analysis.read_access == AccessLevel.RESTRICTED
        assert field_analysis.write_access == AccessLevel.RESTRICTED
        assert "@owner_id" in field_analysis.read_rules
        assert "@owner_id" in field_analysis.write_rules

    def test_analyze_asymmetric_permissions(self):
        """Test fields with different read/write permissions."""
        schema = (
            build_schema("User")
            .field("data")
            .public(AccessAction.READ)  # Anyone can read
            .writable_by("admin")  # Only admin can write
            .build()
        )

        analysis = SchemaIntrospector.analyze(schema)
        field_analysis = analysis.fields["data"]

        assert field_analysis.read_access == AccessLevel.PUBLIC
        assert field_analysis.write_access == AccessLevel.RESTRICTED


# ============================================================================
# Access Simulation Tests
# ============================================================================


@pytest.mark.unit
class TestAccessSimulator:
    """Test access control simulation."""

    def test_simulate_owner_access(self):
        """Test simulating owner access to fields."""
        schema = (
            build_schema("User")
            .field("email")
            .readable_by("@owner_id")
            .field("ssn")
            .readable_by("@owner_id")
            .writable_by("@owner_id")
            .build()
        )

        simulator = AccessSimulator(schema)

        # Owner can read
        assert simulator.can_read("alice", "email", {"owner_id": "alice"})
        assert simulator.can_read("alice", "ssn", {"owner_id": "alice"})

        # Owner can write SSN
        assert simulator.can_write("alice", "ssn", {"owner_id": "alice"})

    def test_simulate_non_owner_access(self):
        """Test simulating non-owner access to fields."""
        schema = (
            build_schema("User")
            .field("email")
            .readable_by("@owner_id")
            .field("ssn")
            .readable_by("@owner_id")
            .writable_by("@owner_id")
            .build()
        )

        simulator = AccessSimulator(schema)

        # Non-owner cannot read
        assert not simulator.can_read("bob", "email", {"owner_id": "alice"})
        assert not simulator.can_read("bob", "ssn", {"owner_id": "alice"})

        # Non-owner cannot write
        assert not simulator.can_write("bob", "ssn", {"owner_id": "alice"})

    def test_simulate_list_based_access(self):
        """Test simulating access based on list of principals."""
        schema = (
            build_schema("Document")
            .field("content")
            .readable_by("@allowed_users")
            .build()
        )

        simulator = AccessSimulator(schema)

        # User in list can read
        assert simulator.can_read("alice", "content", {"allowed_users": ["alice", "bob"]})
        assert simulator.can_read("bob", "content", {"allowed_users": ["alice", "bob"]})

        # User not in list cannot read
        assert not simulator.can_read("charlie", "content", {"allowed_users": ["alice", "bob"]})

    def test_simulate_static_principal_access(self):
        """Test simulating access with static principals."""
        schema = (
            build_schema("Admin")
            .field("logs")
            .readable_by("admin", "superuser")
            .build()
        )

        simulator = AccessSimulator(schema)

        # Static principals can read
        assert simulator.can_read("admin", "logs")
        assert simulator.can_read("superuser", "logs")

        # Others cannot
        assert not simulator.can_read("user", "logs")

    def test_audit_trail_generation(self):
        """Test generating comprehensive audit trail."""
        schema = (
            build_schema("User")
            .field("id")
            .public()
            .field("email")
            .readable_by("@owner_id")
            .field("ssn")
            .readable_by("@owner_id")
            .writable_by("@owner_id")
            .build()
        )

        simulator = AccessSimulator(schema)
        audit = simulator.audit_trail("alice", {"owner_id": "alice"})

        # Check audit structure
        assert "id" in audit
        assert "email" in audit
        assert "ssn" in audit

        # Check permissions
        assert audit["id"]["read"] is True  # Public
        assert audit["email"]["read"] is True  # Owner
        assert audit["ssn"]["read"] is True  # Owner
        assert audit["ssn"]["write"] is True  # Owner

    def test_audit_trail_for_unauthorized_user(self):
        """Test audit trail for user without permissions."""
        schema = (
            build_schema("User")
            .field("id")
            .public()
            .field("email")
            .readable_by("@owner_id")
            .field("ssn")
            .readable_by("@owner_id")
            .writable_by("@owner_id")
            .build()
        )

        simulator = AccessSimulator(schema)
        audit = simulator.audit_trail("bob", {"owner_id": "alice"})

        # Non-owner should not have access to protected fields
        assert audit["id"]["read"] is True  # Public
        assert audit["email"]["read"] is False  # Not owner
        assert audit["ssn"]["read"] is False  # Not owner
        assert audit["ssn"]["write"] is False  # Not owner


# ============================================================================
# Schema Validation Tests
# ============================================================================


@pytest.mark.unit
class TestSchemaValidator:
    """Test schema validation."""

    def test_validate_dynamic_references(self):
        """Test validation identifies dynamic references."""
        schema = (
            build_schema("User")
            .field("email")
            .readable_by("@owner_id")
            .field("data")
            .readable_by("@team_id")
            .build()
        )

        issues = SchemaValidator.validate(schema)

        # Should warn about dynamic references
        assert any("@owner_id" in issue for issue in issues)
        assert any("@team_id" in issue for issue in issues)

    def test_validate_public_field_ratio(self):
        """Test validation warns about too many public fields."""
        builder = build_schema("User")

        # Create schema with mostly public fields
        for i in range(10):
            builder.field(f"field_{i}").public()

        # Add one protected field
        builder.field("secret").readable_by("admin")

        schema = builder.build()
        issues = SchemaValidator.validate(schema)

        # Should warn about high ratio of public fields
        assert any("public fields" in issue.lower() for issue in issues)

    def test_validate_secure_schema(self):
        """Test validation of a properly secured schema."""
        schema = (
            build_schema("User")
            .field("id")
            .public()
            .field("email")
            .readable_by("@owner_id")
            .field("ssn")
            .readable_by("@owner_id")
            .writable_by("@owner_id")
            .field("internal")
            .deny_all()
            .build()
        )

        issues = SchemaValidator.validate(schema)

        # Should have warnings about dynamic refs but not about public ratio
        assert len(issues) >= 2  # At least owner_id refs
        assert not any("public fields" in issue.lower() and "consider restricting" in issue.lower() for issue in issues)


# ============================================================================
# Integration Tests
# ============================================================================


@pytest.mark.integration
class TestIntrospectionIntegration:
    """Integration tests for introspection tools."""

    def test_analyze_and_simulate_workflow(self):
        """Test complete workflow: analyze schema then simulate access."""
        schema = (
            build_schema("MedicalRecord")
            .field("patient_id")
            .public()
            .field("diagnosis")
            .readable_by("@patient_id", "@doctor_id")
            .writable_by("@doctor_id")
            .field("notes")
            .readable_by("@doctor_id")
            .writable_by("@doctor_id")
            .build()
        )

        # Analyze schema
        analysis = SchemaIntrospector.analyze(schema)

        assert "patient_id" in analysis.public_fields()
        assert "diagnosis" in analysis.restricted_fields()
        assert "notes" in analysis.restricted_fields()

        # Simulate access
        simulator = AccessSimulator(schema)

        # Patient can read diagnosis
        assert simulator.can_read("patient123", "diagnosis", {"patient_id": "patient123", "doctor_id": "doc456"})

        # Patient cannot read notes
        assert not simulator.can_read("patient123", "notes", {"patient_id": "patient123", "doctor_id": "doc456"})

        # Doctor can read and write both
        assert simulator.can_read("doc456", "diagnosis", {"patient_id": "patient123", "doctor_id": "doc456"})
        assert simulator.can_write("doc456", "diagnosis", {"patient_id": "patient123", "doctor_id": "doc456"})
        assert simulator.can_read("doc456", "notes", {"patient_id": "patient123", "doctor_id": "doc456"})
        assert simulator.can_write("doc456", "notes", {"patient_id": "patient123", "doctor_id": "doc456"})

    def test_validate_and_fix_workflow(self):
        """Test workflow of validating schema and understanding issues."""
        # Create a problematic schema
        schema = (
            build_schema("User")
            .field("email")
            .readable_by("@owner_id")
            .field("data")
            .readable_by("@nonexistent_ref")  # Problem!
            .build()
        )

        # Validate
        issues = SchemaValidator.validate(schema)

        # Should identify the nonexistent reference
        assert any("@nonexistent_ref" in issue for issue in issues)
        assert any("@owner_id" in issue for issue in issues)

    def test_complex_permission_scenario(self):
        """Test complex multi-role permission scenario."""
        schema = (
            build_schema("Document")
            .field("id")
            .public()
            .field("title")
            .public(AccessAction.READ)
            .writable_by("@author_id", "@editor_ids")
            .field("content")
            .readable_by("@author_id", "@editor_ids", "@viewer_ids")
            .writable_by("@author_id", "@editor_ids")
            .field("draft")
            .readable_by("@author_id")
            .writable_by("@author_id")
            .build()
        )

        simulator = AccessSimulator(schema)

        context = {
            "author_id": "alice",
            "editor_ids": ["bob", "charlie"],
            "viewer_ids": ["dave", "eve"],
        }

        # Author has full access
        assert simulator.can_read("alice", "draft", context)
        assert simulator.can_write("alice", "draft", context)
        assert simulator.can_write("alice", "content", context)

        # Editor can edit but not see drafts
        assert not simulator.can_read("bob", "draft", context)
        assert simulator.can_read("bob", "content", context)
        assert simulator.can_write("bob", "content", context)

        # Viewer can only read content
        assert simulator.can_read("dave", "content", context)
        assert not simulator.can_write("dave", "content", context)
        assert not simulator.can_read("dave", "draft", context)

        # Outsider has minimal access
        assert simulator.can_read("outsider", "title", context)  # Public
        assert not simulator.can_read("outsider", "content", context)
        assert not simulator.can_write("outsider", "title", context)
