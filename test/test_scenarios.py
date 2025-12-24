"""
Comprehensive integration and scenario tests for GEAC.

Tests cover realistic end-to-end workflows, edge cases, and complex scenarios.
"""

import pytest
from dataclasses import dataclass
from typing import List, Optional

from geac import (
    AccessContext,
    AccessAction,
    PermissionRule,
    FieldPolicy,
    ModelSchema,
    DataclassGraphNode,
    Serializer,
    Mutator,
    DumpQuery,
)
from geac.adapters import build_schema


# ============================================================================
# Test Fixtures
# ============================================================================


@dataclass
class Document:
    """Document with multiple access levels."""

    id: str
    title: str
    content: str
    author_id: str
    editor_ids: List[str]
    viewer_ids: List[str]
    draft: bool

    def __post_init__(self):
        if self.editor_ids is None:
            self.editor_ids = []
        if self.viewer_ids is None:
            self.viewer_ids = []


@dataclass
class Comment:
    """Comment on a document."""

    id: str
    document_id: str
    author_id: str
    content: str
    parent_comment_id: Optional[str] = None


@dataclass
class Organization:
    """Organization with hierarchical access."""

    id: str
    name: str
    admin_ids: List[str]
    member_ids: List[str]
    private_data: str

    def __post_init__(self):
        if self.admin_ids is None:
            self.admin_ids = []
        if self.member_ids is None:
            self.member_ids = []


# ============================================================================
# Multi-Role Access Tests
# ============================================================================


@pytest.mark.integration
class TestMultiRoleAccess:
    """Test scenarios with multiple roles and permissions."""

    @pytest.fixture
    def document_schema(self):
        """Schema for document with author, editors, and viewers."""
        return (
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
            .field("author_id")
            .public()
            .field("editor_ids")
            .public()
            .field("viewer_ids")
            .public()
            .build()
        )

    def test_author_full_access(self, document_schema):
        """Test author has full access to their document."""
        doc = Document(
            id="doc1",
            title="My Document",
            content="Secret content",
            author_id="alice",
            editor_ids=["bob"],
            viewer_ids=["charlie"],
            draft=True,
        )

        node = DataclassGraphNode(doc, document_schema)
        result = DumpQuery(node).with_principal("alice").execute()

        assert result["title"] == "My Document"
        assert result["content"] == "Secret content"
        assert result["draft"] is True

    def test_editor_limited_access(self, document_schema):
        """Test editor can edit but not see drafts."""
        doc = Document(
            id="doc1",
            title="My Document",
            content="Secret content",
            author_id="alice",
            editor_ids=["bob"],
            viewer_ids=["charlie"],
            draft=True,
        )

        node = DataclassGraphNode(doc, document_schema)
        result = DumpQuery(node).with_principal("bob").execute()

        assert result["title"] == "My Document"
        assert result["content"] == "Secret content"
        assert "draft" not in result  # Editor cannot see draft status

    def test_viewer_read_only_access(self, document_schema):
        """Test viewer can only read content."""
        doc = Document(
            id="doc1",
            title="My Document",
            content="Secret content",
            author_id="alice",
            editor_ids=["bob"],
            viewer_ids=["charlie"],
            draft=False,
        )

        node = DataclassGraphNode(doc, document_schema)

        # Viewer can read
        result = DumpQuery(node).with_principal("charlie").execute()
        assert result["content"] == "Secret content"

        # Viewer cannot write
        mutator = Mutator()
        context = AccessContext(principal="charlie", action=AccessAction.WRITE)
        mutator.update(node, {"content": "HACKED"}, context)
        assert doc.content == "Secret content"  # Unchanged

    def test_outsider_minimal_access(self, document_schema):
        """Test outsider only sees public fields."""
        doc = Document(
            id="doc1",
            title="My Document",
            content="Secret content",
            author_id="alice",
            editor_ids=["bob"],
            viewer_ids=["charlie"],
            draft=False,
        )

        node = DataclassGraphNode(doc, document_schema)
        result = DumpQuery(node).with_principal("outsider").execute()

        assert result["id"] == "doc1"
        assert result["title"] == "My Document"
        assert "content" not in result
        assert "draft" not in result


# ============================================================================
# Hierarchical Access Tests
# ============================================================================


@pytest.mark.integration
class TestHierarchicalAccess:
    """Test scenarios with hierarchical permissions."""

    @pytest.fixture
    def org_schema(self):
        """Schema for organization with admin/member hierarchy."""
        return (
            build_schema("Organization")
            .field("id")
            .public()
            .field("name")
            .public()
            .field("admin_ids")
            .readable_by("@admin_ids", "@member_ids")
            .writable_by("@admin_ids")
            .field("member_ids")
            .readable_by("@admin_ids", "@member_ids")
            .writable_by("@admin_ids")
            .field("private_data")
            .readable_by("@admin_ids")
            .writable_by("@admin_ids")
            .build()
        )

    def test_admin_full_access(self, org_schema):
        """Test admin has full access to organization."""
        org = Organization(
            id="org1",
            name="ACME Corp",
            admin_ids=["alice", "bob"],
            member_ids=["charlie", "dave"],
            private_data="Confidential",
        )

        node = DataclassGraphNode(org, org_schema)
        result = DumpQuery(node).with_principal("alice").execute()

        assert result["private_data"] == "Confidential"
        assert "charlie" in result["member_ids"]

    def test_member_limited_access(self, org_schema):
        """Test member cannot see private data."""
        org = Organization(
            id="org1",
            name="ACME Corp",
            admin_ids=["alice", "bob"],
            member_ids=["charlie", "dave"],
            private_data="Confidential",
        )

        node = DataclassGraphNode(org, org_schema)
        result = DumpQuery(node).with_principal("charlie").execute()

        assert result["name"] == "ACME Corp"
        assert "alice" in result["admin_ids"]
        assert "private_data" not in result

    def test_admin_can_modify_membership(self, org_schema):
        """Test admin can modify member list."""
        org = Organization(
            id="org1",
            name="ACME Corp",
            admin_ids=["alice"],
            member_ids=["charlie"],
            private_data="Confidential",
        )

        node = DataclassGraphNode(org, org_schema)
        mutator = Mutator()
        context = AccessContext(principal="alice", action=AccessAction.WRITE)

        # Admin can add member
        mutator.update(node, {"member_ids": ["charlie", "dave"]}, context)
        assert "dave" in org.member_ids

    def test_member_cannot_modify_membership(self, org_schema):
        """Test member cannot modify member list."""
        org = Organization(
            id="org1",
            name="ACME Corp",
            admin_ids=["alice"],
            member_ids=["charlie"],
            private_data="Confidential",
        )

        node = DataclassGraphNode(org, org_schema)
        mutator = Mutator()
        context = AccessContext(principal="charlie", action=AccessAction.WRITE)

        original_members = org.member_ids.copy()
        mutator.update(node, {"member_ids": ["charlie", "hacker"]}, context)
        assert org.member_ids == original_members  # Unchanged


# ============================================================================
# Edge Cases and Security Tests
# ============================================================================


@pytest.mark.integration
class TestEdgeCasesAndSecurity:
    """Test edge cases and security scenarios."""

    def test_empty_principal_list_denies_all(self):
        """Test that empty principal list denies everyone."""
        schema = build_schema("Secret").field("data").readable_by().build()  # Empty list

        @dataclass
        class Secret:
            data: str

        secret = Secret(data="classified")
        node = DataclassGraphNode(secret, schema)

        # Even "owner" cannot access
        result = DumpQuery(node).with_principal("owner").execute()
        assert "data" not in result

    def test_bypass_access_control(self):
        """Test bypass flag works for system operations."""
        schema = (
            build_schema("User")
            .field("id")
            .public()
            .field("ssn")
            .readable_by("admin")
            .build()
        )

        @dataclass
        class User:
            id: str
            ssn: str

        user = User(id="u1", ssn="123-45-6789")
        node = DataclassGraphNode(user, schema)

        # Normal user cannot access ssn
        serializer1 = Serializer()
        result = serializer1.dump(node, AccessContext(principal="user"))
        assert "ssn" not in result
        assert result["id"] == "u1"

        # Bypass for system operations (use new serializer to avoid state reuse)
        serializer2 = Serializer()
        result = serializer2.dump(node, AccessContext(principal="user"), bypass_access=True)
        assert result["ssn"] == "123-45-6789"
        assert result["id"] == "u1"

    def test_field_filter_with_access_control(self):
        """Test field filter works in conjunction with access control."""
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

        @dataclass
        class User:
            id: str
            name: str
            email: str
            owner_id: str

        user = User(id="u1", name="Alice", email="alice@example.com", owner_id="u1")
        node = DataclassGraphNode(user, schema)

        # Owner with field filter
        result = DumpQuery(node).with_principal("u1").only_fields("id", "name").execute()

        assert "id" in result
        assert "name" in result
        assert "email" not in result  # Filtered out
        assert "owner_id" not in result  # Filtered out

    def test_exclude_fields_with_access_control(self):
        """Test exclude fields works with access control."""
        schema = (
            build_schema("User")
            .field("id")
            .public()
            .field("name")
            .public()
            .field("email")
            .readable_by("@owner_id")
            .field("ssn")
            .readable_by("@owner_id")
            .build()
        )

        @dataclass
        class User:
            id: str
            name: str
            email: str
            ssn: str
            owner_id: str

        user = User(
            id="u1",
            name="Alice",
            email="alice@example.com",
            ssn="123-45-6789",
            owner_id="u1",
        )
        node = DataclassGraphNode(user, schema)

        # Owner excluding SSN
        result = DumpQuery(node).with_principal("u1").exclude_fields("ssn").execute()

        assert result["email"] == "alice@example.com"
        assert "ssn" not in result  # Excluded

    def test_multiple_dynamic_references(self):
        """Test field with multiple dynamic references."""
        schema = (
            build_schema("Record")
            .field("id")
            .public()
            .field("data")
            .readable_by("@owner_id", "@admin_ids")
            .field("owner_id")
            .public()
            .field("admin_ids")
            .public()
            .build()
        )

        @dataclass
        class Record:
            id: str
            data: str
            owner_id: str
            admin_ids: List[str]

        record = Record(
            id="rec1",
            data="sensitive",
            owner_id="alice",
            admin_ids=["bob", "charlie"],
        )
        node = DataclassGraphNode(record, schema)

        # Owner can access
        serializer1 = Serializer()
        result = serializer1.dump(node, AccessContext(principal="alice"))
        assert result["data"] == "sensitive"

        # Admin can access (use new serializer)
        serializer2 = Serializer()
        result = serializer2.dump(node, AccessContext(principal="bob"))
        assert result["data"] == "sensitive"

        # Another admin can access (use new serializer)
        serializer3 = Serializer()
        result = serializer3.dump(node, AccessContext(principal="charlie"))
        assert result["data"] == "sensitive"

        # Outsider cannot access (use new serializer)
        serializer4 = Serializer()
        result = serializer4.dump(node, AccessContext(principal="outsider"))
        assert "data" not in result


# ============================================================================
# Cycle Detection and Depth Limit Tests
# ============================================================================


@pytest.mark.integration
class TestCycleDetectionAndDepth:
    """Test cycle detection and depth limiting."""

    def test_cycle_detection_prevents_infinite_loop(self):
        """Test that cycle detection prevents infinite loops."""
        schema = build_schema("Node").field("id").public().field("parent").public().build()

        @dataclass
        class Node:
            id: str
            parent: Optional["Node"] = None

        # Create circular reference
        node1 = Node(id="n1")
        node2 = Node(id="n2", parent=node1)
        node1.parent = node2  # Create cycle

        # This should not hang
        graph_node = DataclassGraphNode(node1, schema)
        serializer = Serializer()
        result = serializer.dump(graph_node, AccessContext(principal="user"))

        # Should serialize without infinite loop
        assert result["id"] == "n1"

    def test_depth_limit_enforced(self):
        """Test that depth limit is enforced."""
        schema = build_schema("Node").field("id").public().field("child").public().build()

        @dataclass
        class Node:
            id: str
            child: Optional["Node"] = None

        # Create deep chain
        root = Node(id="n1")
        current = root
        for i in range(200):  # Deeper than default limit
            current.child = Node(id=f"n{i+2}")
            current = current.child

        graph_node = DataclassGraphNode(root, schema)
        serializer = Serializer()

        # Should not crash, but may truncate at depth limit
        result = serializer.dump(graph_node, AccessContext(principal="user"))
        assert result["id"] == "n1"


# ============================================================================
# Complex Permission Resolution Tests
# ============================================================================


@pytest.mark.integration
class TestComplexPermissionResolution:
    """Test complex permission resolution scenarios."""

    def test_permission_with_set_values(self):
        """Test permission resolution with set-based values."""
        schema = build_schema("Resource").field("data").readable_by("@allowed").build()

        @dataclass
        class Resource:
            data: str
            allowed: set

        resource = Resource(data="sensitive", allowed={"alice", "bob"})
        node = DataclassGraphNode(resource, schema)
        serializer = Serializer()

        # User in set can access
        result = serializer.dump(node, AccessContext(principal="alice"))
        assert result["data"] == "sensitive"

        # User not in set cannot access
        result = serializer.dump(node, AccessContext(principal="charlie"))
        assert "data" not in result

    def test_none_value_in_dynamic_reference(self):
        """Test handling of None values in dynamic references."""
        schema = build_schema("Resource").field("data").readable_by("@owner").build()

        @dataclass
        class Resource:
            data: str
            owner: Optional[str]

        # Owner is None
        resource = Resource(data="public?", owner=None)
        node = DataclassGraphNode(resource, schema)
        serializer = Serializer()

        # No one should be able to access
        result = serializer.dump(node, AccessContext(principal="anyone"))
        assert "data" not in result

    def test_mixed_static_and_dynamic_principals(self):
        """Test field with both static and dynamic principals."""
        schema = (
            build_schema("Resource")
            .field("id")
            .public()
            .field("data")
            .readable_by("admin", "superuser", "@owner_id")
            .field("owner_id")
            .public()
            .build()
        )

        @dataclass
        class Resource:
            id: str
            data: str
            owner_id: str

        resource = Resource(id="res1", data="sensitive", owner_id="alice")
        node = DataclassGraphNode(resource, schema)

        # Static principal can access
        serializer1 = Serializer()
        result = serializer1.dump(node, AccessContext(principal="admin"))
        assert result["data"] == "sensitive"

        # Dynamic principal (owner) can access (use new serializer)
        serializer2 = Serializer()
        result = serializer2.dump(node, AccessContext(principal="alice"))
        assert result["data"] == "sensitive"

        # Others cannot (use new serializer)
        serializer3 = Serializer()
        result = serializer3.dump(node, AccessContext(principal="bob"))
        assert "data" not in result


# ============================================================================
# Real-World Scenario Tests
# ============================================================================


@pytest.mark.integration
class TestRealWorldScenarios:
    """Test realistic real-world scenarios."""

    def test_medical_records_scenario(self):
        """Test medical records with patient/doctor access."""

        @dataclass
        class MedicalRecord:
            id: str
            patient_id: str
            doctor_id: str
            diagnosis: str
            treatment: str
            notes: str

        schema = (
            build_schema("MedicalRecord")
            .field("id")
            .public()
            .field("patient_id")
            .public()
            .field("diagnosis")
            .readable_by("@patient_id", "@doctor_id")
            .field("treatment")
            .readable_by("@patient_id", "@doctor_id")
            .writable_by("@doctor_id")
            .field("notes")
            .readable_by("@doctor_id")
            .writable_by("@doctor_id")
            .field("doctor_id")
            .public()
            .build()
        )

        record = MedicalRecord(
            id="rec1",
            patient_id="patient123",
            doctor_id="doctor456",
            diagnosis="Common cold",
            treatment="Rest and fluids",
            notes="Patient was uncooperative",
        )

        node = DataclassGraphNode(record, schema)

        # Patient can see diagnosis and treatment but not notes
        patient_view = DumpQuery(node).with_principal("patient123").execute()
        assert patient_view["diagnosis"] == "Common cold"
        assert patient_view["treatment"] == "Rest and fluids"
        assert "notes" not in patient_view

        # Doctor can see everything
        doctor_view = DumpQuery(node).with_principal("doctor456").execute()
        assert doctor_view["diagnosis"] == "Common cold"
        assert doctor_view["notes"] == "Patient was uncooperative"

        # Third party cannot see anything sensitive
        other_view = DumpQuery(node).with_principal("other").execute()
        assert "diagnosis" not in other_view
        assert "treatment" not in other_view

    def test_collaborative_document_scenario(self):
        """Test collaborative document editing scenario."""

        @dataclass
        class CollabDocument:
            id: str
            title: str
            content: str
            version: int
            author_id: str
            collaborator_ids: List[str]
            public: bool

        schema = (
            build_schema("CollabDocument")
            .field("id")
            .public()
            .field("title")
            .public()
            .field("content")
            .readable_by("@author_id", "@collaborator_ids")
            .writable_by("@author_id", "@collaborator_ids")
            .field("version")
            .public()
            .field("author_id")
            .public()
            .field("collaborator_ids")
            .public()
            .field("public")
            .public()
            .build()
        )

        doc = CollabDocument(
            id="doc1",
            title="Project Proposal",
            content="Draft content here",
            version=2,
            author_id="alice",
            collaborator_ids=["bob", "charlie"],
            public=False,
        )

        node = DataclassGraphNode(doc, schema)

        # Author can edit
        mutator = Mutator()
        context = AccessContext(principal="alice", action=AccessAction.WRITE)
        mutator.update(node, {"content": "Updated content"}, context)
        assert doc.content == "Updated content"

        # Collaborator can also edit
        context = AccessContext(principal="bob", action=AccessAction.WRITE)
        mutator.update(node, {"content": "Bob's edits"}, context)
        assert doc.content == "Bob's edits"

        # Non-collaborator cannot edit or read
        context = AccessContext(principal="outsider", action=AccessAction.WRITE)
        mutator.update(node, {"content": "HACKED"}, context)
        assert doc.content == "Bob's edits"  # Unchanged

        outsider_view = DumpQuery(node).with_principal("outsider").execute()
        assert "content" not in outsider_view
