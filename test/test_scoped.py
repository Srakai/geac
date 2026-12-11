from dataclasses import FrozenInstanceError, dataclass

import pytest

from geac import AccessAction, AccessContext, Branch, DataclassGraphNode, Serializer, build_schema


@dataclass
class Record:
    id: str
    owner_id: str = "owner"
    secret: str = "protected"
    unlisted: str = "legacy only"


@pytest.fixture
def node():
    policy = (
        build_schema("Record")
        .field("id").public(AccessAction.READ)
        .field("secret").readable_by("@owner_id").readable_by_roles("reader")
        .field("public_edge").public(AccessAction.READ)
        .field("restricted_edge").readable_by_roles("reader")
        .field("write_only").writable_by("owner")
        .build()
    )
    return DataclassGraphNode(Record("record-1"), policy)


def test_strict_check_preserves_dynamic_principal_and_legacy_behavior(node):
    owner = Branch(node, "owner")
    visitor = Branch(node, "visitor")
    assert owner.read("secret") == "protected"
    assert visitor.read("secret") is None
    assert owner.read("unlisted") is None
    assert not owner.allows("write_only")
    assert not Branch(node, "owner", AccessAction.WRITE).allows("id")

    # Legacy callers still see undeclared fields and cannot supply roles via metadata.
    legacy = Serializer().dump(node, AccessContext("visitor", metadata={"roles": ["reader"]}))
    assert legacy["unlisted"] == "legacy only"
    assert "secret" not in legacy


def test_role_is_bound_to_an_immutable_visit(node):
    roles = {"reader"}
    allowed = Branch(node, "visitor", roles=roles)
    roles.clear()
    with pytest.raises(FrozenInstanceError):
        allowed.roles = frozenset()
    assert allowed.read("secret") == "protected"
    assert Branch(node, "visitor").read("secret") is None
    node.instance.id = "another-record"
    assert allowed.read("secret") is None


def test_only_an_explicit_protected_transition_derives_child_roles(node):
    parent = Branch(node, "visitor", roles=frozenset({"reader"}))
    child = DataclassGraphNode(Record("child"), node.schema)
    load = lambda: [child]
    assert parent.read("id") == "record-1"
    assert parent.follow("public_edge", load, role_map={"reader": "reader"})[0].roles == frozenset()
    assert parent.follow("restricted_edge", load)[0].read("secret") is None
    (mapped,) = parent.follow("restricted_edge", load, role_map={"reader": "child-role"})
    assert mapped.roles == frozenset({"child-role"})
    assert mapped.read("secret") is None  # The parent's reader role did not carry over.
    assert parent.roles == frozenset({"reader"})


def test_denied_edges_do_not_call_loader(node):
    def load():
        pytest.fail("a denied edge must not load children")

    branch = Branch(node, "visitor")
    assert branch.follow("restricted_edge", load) is None
    assert branch.follow("undeclared_edge", load) is None
