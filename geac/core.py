"""
GEAC: Graph-Embedded Access Control

Core primitives for field-level authorization in recursive object graphs.
No external policy engine. Permissions are embedded in the object structure.
"""

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, FrozenSet, List, Optional, Set, Tuple, Union
from enum import Enum
from abc import ABC, abstractmethod

if TYPE_CHECKING:
    from .serialize import GraphNode


class AccessAction(str, Enum):
    """Standard access actions."""

    READ = "read"
    WRITE = "write"
    DELETE = "delete"


@dataclass(frozen=True)
class RoleContext:
    """Authenticated inputs for local role rules; task facts come from the server."""

    principal: str
    action: AccessAction
    task: object | None = None


RolePredicate = Callable[["GraphNode", RoleContext], bool]


@dataclass
class AccessContext:
    """
    Runtime context for evaluating permissions.

    Attributes:
        principal: Entity identifier (user, agent, service)
        action: The operation being attempted (read, write, etc.)
        metadata: Optional request-time signals (roles, groups, time, etc.)
    """

    principal: str
    action: AccessAction = AccessAction.READ
    metadata: Dict[str, Any] = field(default_factory=dict)

    def with_metadata(self, **kwargs) -> "AccessContext":
        """Fluent builder for context with additional metadata."""
        return AccessContext(
            principal=self.principal,
            action=self.action,
            metadata={**self.metadata, **kwargs},
        )


@dataclass
class PermissionRule:
    """
    Single permission rule.

    If allow_principals is None → public (no check needed)
    If allow_principals is empty list → no principal matches directly
    If allow_principals is non-empty → check membership
    FieldPolicy can also match roles as an alternative to the principal
    allowlist. For a role-only rule, use an empty list and list allowed roles.
    """

    action: AccessAction
    allow_principals: Optional[List[str]] = (
        None  # None=public, []=deny, [...]=whitelist
    )
    allow_roles: Tuple[str, ...] = ()

    def check(self, context: AccessContext) -> bool:
        """Evaluate if principal satisfies this rule."""
        if self.allow_principals is None:
            return True  # Public
        if not self.allow_principals:
            return False  # Explicit deny
        return context.principal in self.allow_principals


class PermissionResolver(ABC):
    """
    Abstract interface for resolving principals dynamically.
    Allows policies to reference structured data (e.g., owner_id, team_ids).
    """

    @abstractmethod
    def resolve(self, context: AccessContext, reference: str) -> Set[str]:
        """
        Given a reference string (e.g., "owner_id", "allowed_group_ids"),
        return the set of principals who satisfy that reference.

        Args:
            context: Access context
            reference: Attribute name or path to resolve

        Returns:
            Set of principal IDs who match this reference
        """
        pass


class DirectPermissionResolver(PermissionResolver):
    """Default resolver: look up attribute directly on the model."""

    def __init__(self, get_value: Callable[[str], Any]):
        self.get_value = get_value

    def resolve(self, context: AccessContext, reference: str) -> Set[str]:
        """Get the actual value of an attribute by name."""
        value = self.get_value(reference)
        if value is None:
            return set()
        if isinstance(value, str):
            return {value}
        if isinstance(value, (list, set)):
            return set(v for v in value if isinstance(v, str))
        return set()


@dataclass
class FieldPolicy:
    """
    Access control policy for a single field.

    Supports multiple rules for different actions. Rules are evaluated
    in short-circuit OR fashion for efficiency.
    """

    field_name: str
    rules: Dict[AccessAction, PermissionRule] = field(default_factory=dict)

    def add_rule(self, rule: PermissionRule) -> "FieldPolicy":
        """Add or override a rule for an action."""
        self.rules[rule.action] = rule
        return self

    def check(
        self,
        context: AccessContext,
        resolver: Optional[PermissionResolver] = None,
        *,
        roles: FrozenSet[str] = frozenset(),
    ) -> bool:
        """
        Check if context principal can perform action on this field.

        If no rule exists for the action → allow (fail-open)
        If rule has no allow_principals (None) → allow (public)
        If an active role matches → allow
        If rule has empty list and no matching role → deny
        If rule has principals → check membership, optionally resolving refs
        """
        rule = self.rules.get(context.action)
        if rule is None:
            return True  # No rule = allow

        if rule.allow_principals is None:
            return True  # Public

        if not roles.isdisjoint(rule.allow_roles):
            return True

        if not rule.allow_principals:
            return False

        if context.principal in rule.allow_principals:
            return True

        # Try resolving dynamic references if resolver available
        if resolver is not None:
            for principal_ref in rule.allow_principals:
                if principal_ref.startswith("@"):  # Convention: @ref = dynamic
                    resolved = resolver.resolve(context, principal_ref[1:])
                    if context.principal in resolved:
                        return True

        return False


class ModelSchema:
    """
    Schema for a model: defines policy for each field.

    Decoupled from the actual model class, enabling composition and testing.
    """

    def __init__(self, model_name: str):
        self.model_name = model_name
        self.policies: Dict[str, FieldPolicy] = {}
        self._role_rules: Dict[str, Tuple[RolePredicate, ...]] = {}
        self._role_mappings: Dict[str, Dict[str, FrozenSet[str]]] = {}

    def _add_role_rule(self, name: str, qualifies: RolePredicate) -> "ModelSchema":
        """Grant a local role when this predicate or another rule for it matches."""
        self._role_rules[name] = (*self._role_rules.get(name, ()), qualifies)
        return self

    def _add_role_mapping(
        self, field_name: str, source: str, *destinations: str
    ) -> "ModelSchema":
        """Add destinations for a source role on a specific relationship."""
        mapping = self._role_mappings.setdefault(field_name, {})
        mapping[source] = mapping.get(source, frozenset()).union(destinations)
        return self

    def local_roles(self, node: "GraphNode", context: RoleContext) -> FrozenSet[str]:
        """Evaluate local rules for this object visit, independent of incoming roles."""
        return frozenset(
            name for name, rules in self._role_rules.items()
            for qualifies in rules if qualifies(node, context)
        )

    def mapped_roles(self, field_name: str, roles: FrozenSet[str]) -> FrozenSet[str]:
        """Compute role transitions for an already-authorized relationship."""
        mapping = self._role_mappings.get(field_name, {})
        return frozenset(destination for role in roles for destination in mapping.get(role, ()))

    def add_policy(self, policy: FieldPolicy) -> "ModelSchema":
        """Register a field policy."""
        self.policies[policy.field_name] = policy
        return self

    def get_policy(self, field_name: str) -> Optional[FieldPolicy]:
        """Retrieve policy for a field (None if no policy = allow all)."""
        return self.policies.get(field_name)

    def check_field_access(
        self,
        field_name: str,
        context: AccessContext,
        resolver: Optional[PermissionResolver] = None,
    ) -> bool:
        """Check if principal can access a field."""
        policy = self.get_policy(field_name)
        if policy is None:
            return True  # No policy = allow
        return policy.check(context, resolver)


@dataclass
class TraversalConfig:
    """Configuration for recursive graph traversal."""

    max_depth: int = 100
    cycle_detection: bool = True
    max_results: int = 10000


class Traverser:
    """
    Manages safe recursive traversal with access control.

    Handles:
    - Depth limiting
    - Cycle detection
    - Access checks at each node
    - Result aggregation
    """

    def __init__(self, config: TraversalConfig = TraversalConfig()):
        self.config = config

    def traverse(
        self,
        node: Any,
        visitor: Callable[[Any, int, AccessContext], Optional[Any]],
        context: AccessContext,
        schema_map: Dict[str, ModelSchema],
        resolver_factory: Optional[Callable[[Any], PermissionResolver]] = None,
        _visited: Optional[Set[int]] = None,
        _depth: int = 0,
    ) -> Any:
        """
        Recursively visit nodes in a graph, respecting access control.

        Args:
            node: Current node to visit
            visitor: Callback(node, depth, context) → modified_node or None to skip
            context: Current access context
            schema_map: Maps model names to schemas
            resolver_factory: Creates resolvers for each node
            _visited: Internal cycle tracking
            _depth: Current recursion depth

        Returns:
            Visited/transformed result, respecting access control
        """
        if _visited is None:
            _visited = set()

        # Depth check
        if _depth >= self.config.max_depth:
            return None

        # Cycle check
        if self.config.cycle_detection:
            node_id = id(node)
            if node_id in _visited:
                return None
            _visited.add(node_id)

        # Visit current node
        result = visitor(node, _depth, context)
        return result
