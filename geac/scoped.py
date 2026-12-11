"""Strict field access for server-created, branch-scoped graph visits."""

from dataclasses import dataclass, field
from typing import Any, Callable, FrozenSet, Iterable, Mapping, Tuple

from .core import AccessAction, AccessContext, PermissionRule
from .serialize import GraphNode


def _identity(node: GraphNode) -> Tuple[str, str]:
    return node.get_schema().model_name, node.get_id()


@dataclass(frozen=True)
class Branch:
    """Bind roles to one node visit; construct only from trusted server data.

    Use a fresh branch at each root. Children receive only roles explicitly
    derived by the incoming edge, never the parent's roles themselves.
    """

    node: GraphNode
    principal: str
    action: AccessAction = AccessAction.READ
    roles: FrozenSet[str] = frozenset()
    _identity: Tuple[str, str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "roles", frozenset(self.roles))
        object.__setattr__(self, "_identity", _identity(self.node))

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
        *,
        role_map: Mapping[str, str] | None = None,
    ) -> Tuple["Branch", ...] | None:
        """Authorize an edge before loading children; bind roles to each visit."""
        if self.action != AccessAction.READ:
            return None
        rule = self._allowed_rule(field_name)
        if rule is None:
            return None
        # A public read deliberately conveys no task authority, even when the
        # parent has roles active for other fields.
        child_roles = frozenset(
            role_map[role]
            for role in self.roles
            if role_map is not None
            and rule.allow_principals is not None
            and role in role_map
        )
        return tuple(
            Branch(child, self.principal, self.action, child_roles) for child in load()
        )
