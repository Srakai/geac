import unittest
import pytest
from geac.declarative import GeacProtectedMixin, build_schema_from_declarative_model
from geac import AccessContext, AccessAction, Branch


class MockField(GeacProtectedMixin):
    pass


class TestDeclarative(unittest.TestCase):
    def test_build_schema(self):
        # Define fields with permissions
        fields = [
            ("id", MockField(permissions={"write": None})),  # Public write
            ("name", MockField(permissions={"write": ["id"]})),  # Write by @id
            ("secret", MockField(permissions={"read": [], "write": []})),  # Deny all
            ("public_field", MockField(permissions={"read": None})),  # Public read
        ]

        schema = build_schema_from_declarative_model("TestModel", fields)

        # Test 'id' (public write)
        policy = schema.get_policy("id")
        self.assertIsNotNone(policy)
        self.assertTrue(policy.rules[AccessAction.WRITE].allow_principals is None)

        # Test 'name' (write by @id)
        policy = schema.get_policy("name")
        self.assertIsNotNone(policy)
        self.assertEqual(policy.rules[AccessAction.WRITE].allow_principals, ["@id"])

        # Test 'secret' (deny all)
        policy = schema.get_policy("secret")
        self.assertIsNotNone(policy)
        # Empty list means deny
        # Note: In our implementation, we might not set the rule if list is empty?
        # Let's check declarative.py logic.
        # If list is empty, we call readable_by() with no args?
        # Wait, I didn't implement empty list handling fully in declarative.py yet.
        # I left a "pass" there. Let's fix that first.

    def test_auto_reference(self):
        # Test that "owner" becomes "@owner" if "owner" is a field
        fields = [
            ("owner", MockField()),
            ("data", MockField(permissions={"read": ["owner"]})),
        ]

        schema = build_schema_from_declarative_model("TestModel", fields)
        policy = schema.get_policy("data")
        self.assertEqual(policy.rules[AccessAction.READ].allow_principals, ["@owner"])


def test_sqlmodel_inline_citation_roles():
    pytest.importorskip("sqlmodel")
    from geac.contrib.sqlmodel import DeclarativeGeacModel, ProtectedField

    class Citation(DeclarativeGeacModel):
        title: str = ProtectedField(
            default=...,
            permissions={"read": ["role:title_reader"]},
        )

    class Clause(DeclarativeGeacModel):
        __geac_roles__ = {"summary_reader": "@reader_ids"}

        reader_ids: list[str] = ProtectedField(
            default_factory=list,
            permissions={"read": []},
        )
        citation: Citation = ProtectedField(
            default=...,
            permissions={"read": ["role:summary_reader"]},
            grant_on_read={"summary_reader": "title_reader"},
        )

    clause = Clause(reader_ids=["alice"], citation=Citation(title="Source material"))
    alice = Branch(clause.to_graph_node(), "alice")
    assert alice.roles == {"summary_reader"}
    assert alice.read("reader_ids") is None
    (cited,) = alice.follow("citation", lambda: [clause.citation.to_graph_node()])
    assert cited.roles == {"title_reader"}
    assert cited.read("title") == "Source material"
    assert Branch(cited.node, "alice").read("title") is None
    assert Branch(cited.node, "role:title_reader").read("title") is None

    for principal in ("bob", "role:summary_reader"):
        denied = Branch(clause.to_graph_node(), principal)
        assert denied.follow("citation", lambda: pytest.fail("loaded a denied citation")) is None


if __name__ == "__main__":
    unittest.main()
