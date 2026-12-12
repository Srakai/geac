from dataclasses import FrozenInstanceError, dataclass

import pytest

from geac import (
    AccessAction, AccessContext, Branch, DataclassGraphNode, FieldPolicy,
    PermissionRule, Serializer, build_schema,
)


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
        .field("public_edge").public(AccessAction.READ)
        .field("write_only").writable_by("owner")
        .build()
    )
    for field, principals in [("secret", ["@owner_id"]), ("mapped_edge", []), ("unmapped_edge", [])]:
        rule = PermissionRule(AccessAction.READ, principals, allow_roles=("reader",))
        policy.add_policy(FieldPolicy(field).add_rule(rule))
    policy._add_role_mapping("public_edge", "reader", "child-role")
    policy._add_role_mapping("mapped_edge", "reader", "child-role")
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


def test_only_explicit_mappings_derive_child_roles(node):
    parent = Branch(node, "visitor", roles=frozenset({"reader"}))
    child = DataclassGraphNode(Record("child"), node.schema)
    load = lambda: [child]
    assert parent.read("id") == "record-1"
    assert parent.follow("public_edge", load)[0].roles == {"child-role"}
    assert Branch(node, "visitor").follow("public_edge", load)[0].roles == frozenset()
    assert parent.follow("unmapped_edge", load)[0].roles == frozenset()
    (mapped,) = parent.follow("mapped_edge", load)
    assert mapped.roles == frozenset({"child-role"})
    assert mapped.read("secret") is None  # The parent's reader role did not carry over.
    assert parent.roles == frozenset({"reader"})


def test_denied_edges_do_not_call_loader(node):
    def load():
        pytest.fail("a denied edge must not load children")

    branch = Branch(node, "visitor")
    assert branch.follow("mapped_edge", load) is None
    assert branch.follow("undeclared_edge", load) is None


def test_local_and_inherited_roles_on_a_workspace_graph():
    pytest.importorskip("sqlmodel")
    from geac.contrib.sqlmodel import DeclarativeGeacModel, ProtectedField

    @dataclass(frozen=True)
    class Session:
        workspace_id: str
        editor_id: str

    visits = []

    def owns_folder(folder, context):
        visits.append(folder.id)
        return context.principal == folder.owner_id

    class Artifact(DeclarativeGeacModel):
        __geac_roles__ = {"catalog_reader": lambda obj, ctx: ctx.principal == "alice" and ctx.task is None}
        id: str
        label: str = ProtectedField(permissions={"read": ["role:describe", "role:catalog_reader"]})
        payload: str = ProtectedField(permissions={"read": ["role:download"]})
        related: list["Artifact"] = ProtectedField(
            default_factory=list,
            permissions={"read": ["role:describe", "role:download"]},
            grant_on_read={"download": "describe"},
        )

    class Folder(DeclarativeGeacModel):
        __geac_roles__ = {"owner": owns_folder}
        id: str = ProtectedField(permissions={"read": ["role:tag"]})
        owner_id: str = ProtectedField(permissions={"read": ["role:owner"]})
        artifacts: list[Artifact] = ProtectedField(
            default_factory=list, permissions={"read": ["role:browse"]},
            grant_on_read={"browse": "describe", "owner": "download"},
        )

    class Workspace(DeclarativeGeacModel):
        __geac_roles__ = {
            "editor": lambda obj, ctx: ctx.task == Session(obj.id, ctx.principal),
            "lead": "@lead_id",
        }
        id: str
        lead_id: str
        folders: list[Folder] = ProtectedField(
            default_factory=list, permissions={"read": ["role:editor", "role:lead"]},
            grant_on_read={"editor": ("browse", "tag"), "lead": "tag"},
        )
        private_folders: list[Folder] = ProtectedField(
            default_factory=list, permissions={"read": ["role:auditor"]},
            grant_on_read={"editor": "browse"},
        )

    workspace = Workspace(id="w", lead_id="alice").to_graph_node()
    folders = [
        Folder(id="f1", owner_id="alice").to_graph_node(),
        Folder(id="f2", owner_id="bob").to_graph_node(),
    ]
    shared = Artifact(id="a", label="Manual", payload="Contents").to_graph_node()
    related = Artifact(id="b", label="Appendix", payload="More contents").to_graph_node()
    root = Branch(workspace, "alice", task=Session("w", "alice"), remaining_depth=3)
    assert root.principal == "alice" and root.roles == {"editor", "lead"}
    assert root.follow("private_folders", lambda: folders) is None
    assert visits == []

    first, second = root.follow("folders", lambda: folders)
    assert visits == ["f1", "f2"]
    assert first.roles == {"browse", "tag", "owner"}
    assert second.roles == {"browse", "tag"}
    assert [branch.read("id") for branch in (first, second)] == ["f1", "f2"]
    assert [branch.read("owner_id") for branch in (first, second)] == ["alice", None]
    assert Branch(workspace, "alice").follow("folders", lambda: folders)[1].roles == {"tag"}

    (full,) = first.follow("artifacts", lambda: [shared])
    (limited,) = second.follow("artifacts", lambda: [shared])
    assert full.roles == {"describe", "download"}
    assert limited.roles == {"describe"}
    direct = Branch(shared, "alice")
    assert direct.roles == {"catalog_reader"} and direct.read("label") == "Manual"
    assert [branch.read("payload") for branch in (full, limited, direct)] == [
        "Contents", None, None,
    ]
    assert limited.read("label") == "Manual"
    (at_limit,) = full.follow("related", lambda: [related])
    assert at_limit.read("label") == "Appendix"
    # Even a mapped, authorized edge cannot pass the traversal limit.
    assert at_limit.allows("related")
    assert at_limit.follow("related", lambda: pytest.fail("over limit")) is None
