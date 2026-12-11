"""Strict field access for server-created, branch-scoped graph visits."""

from dataclasses import dataclass, field
from typing import Any, Callable, FrozenSet, Iterable, Tuple

from .core import AccessAction, AccessContext, PermissionRule, RoleContext
from .serialize import GraphNode


def _identity(node: GraphNode) -> Tuple[str, str]:
    return node.get_schema().model_name, node.get_id()


@dataclass(frozen=True)
class Branch:
    """Bind roles to one node visit; construct only from trusted server data.

    A fresh root evaluates its local rules against the verified task for that
    root. Each child combines its own local roles with roles mapped by its
    incoming edge. Any initial roles and task facts must come from the server.
    remaining_depth is the number of further relationship hops allowed.
    """

    node: GraphNode
    principal: str
    action: AccessAction = AccessAction.READ
    roles: FrozenSet[str] = frozenset()
    task: object | None = None
    remaining_depth: int = 100
    _identity: Tuple[str, str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_identity", _identity(self.node))
        local = self.node.get_schema().local_roles(
            self.node, RoleContext(self.principal, self.action, self.task)
        )
        object.__setattr__(self, "roles", local.union(self.roles))

    def allows(self, field_name: str) -> bool:
        """Deny unless the model declares a rule for this field and action."""
        return self._allowed_rule(field_name) is not None

    def _allowed_rule(self, field_name: str) -> PermissionRule | None:
        if _identity(self.node) != self._identity:
            return None
        policy = self.node.get_schema().get_policy(field_name)
        rule = policy.rules.get(self.action) if policy is not None else None
        if rule is not None and policy.check(
            AccessContext(self.principal, self.action),
            self.node.get_permission_resolver(),
            roles=self.roles,
        ):
            return rule
        return None

    def read(self, field_name: str) -> Any:
        """Read a scalar without deriving roles."""
        if self.action == AccessAction.READ and self.allows(field_name):
            return self.node.get_field_value(field_name)
        return None

    def follow(
        self,
        field_name: str,
        load: Callable[[], Iterable[GraphNode]],
    ) -> Tuple["Branch", ...] | None:
        """Authorize an edge before loading children; bind roles to each visit."""
        if self.action != AccessAction.READ or self.remaining_depth <= 0:
            return None
        rule = self._allowed_rule(field_name)
        if rule is None:
            return None
        # A public edge conveys no incoming roles. The child still evaluates
        # its own rules against the authenticated task context.
        incoming = (
            self.node.get_schema().mapped_roles(field_name, self.roles)
            if rule.allow_principals is not None
            else frozenset()
        )
        return tuple(
            Branch(
                child, self.principal, self.action, roles=incoming, task=self.task,
                remaining_depth=self.remaining_depth - 1,
            )
            for child in load()
        )
