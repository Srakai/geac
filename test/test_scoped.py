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
        .map_roles("reader", "reader")
        .field("mapped_edge").readable_by_roles("reader")
        .map_roles("reader", "child-role")
        .field("unmapped_edge").readable_by_roles("reader")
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
    assert parent.follow("public_edge", load)[0].roles == frozenset()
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
    @dataclass(frozen=True)
    class Workspace:
        id: str
        lead_id: str

    @dataclass(frozen=True)
    class Folder:
        id: str
        owner_id: str

    @dataclass(frozen=True)
    class Artifact:
        id: str
        label: str
        payload: str

    @dataclass(frozen=True)
    class Session:
        workspace_id: str
        editor_id: str

    visits = []

    def owns_folder(node, context):
        visits.append(node.get_id())
        return context.principal == node.get_field_value("owner_id")

    workspace_policy = (
        build_schema("Workspace")
        .role("editor", lambda node, ctx: ctx.task == Session(node.get_id(), ctx.principal))
        .role("lead", lambda node, ctx: ctx.principal == node.get_field_value("lead_id"))
        .field("folders").readable_by_roles("editor", "lead")
        .map_roles("editor", "browse", "tag")
        .map_roles("lead", "tag")
        .field("private_folders").readable_by_roles("auditor")
        .map_roles("editor", "browse")
        .build()
    )
    folder_policy = (
        build_schema("Folder")
        .role("owner", owns_folder)
        .field("id").readable_by_roles("tag")
        .field("owner_id").readable_by_roles("owner")
        .field("artifacts").readable_by_roles("browse")
        .map_roles("browse", "describe")
        .map_roles("owner", "download")
        .build()
    )
    artifact_policy = (
        build_schema("Artifact")
        .role("catalog_reader", lambda _node, ctx: ctx.principal == "alice" and ctx.task is None)
        .field("label").readable_by_roles("describe", "catalog_reader")
        .field("payload").readable_by_roles("download")
        .field("related").readable_by_roles("describe", "download")
        .map_roles("download", "describe")
        .build()
    )
    workspace = DataclassGraphNode(Workspace("w", "alice"), workspace_policy)
    folders = [
        DataclassGraphNode(Folder("f1", "alice"), folder_policy),
        DataclassGraphNode(Folder("f2", "bob"), folder_policy),
    ]
    shared = DataclassGraphNode(Artifact("a", "Manual", "Contents"), artifact_policy)
    related = DataclassGraphNode(Artifact("b", "Appendix", "More contents"), artifact_policy)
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
