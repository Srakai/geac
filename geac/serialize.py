"""
GEAC: Serialization and Mutation

Recursive dump and update operations with embedded access control.
"""

from typing import Any, Dict, List, Optional, Callable, Tuple
from abc import ABC, abstractmethod
from dataclasses import is_dataclass, fields as dataclass_fields
from .core import (
    AccessContext,
    AccessAction,
    ModelSchema,
    PermissionResolver,
    DirectPermissionResolver,
)


class GraphNode(ABC):
    """
    Abstract interface for objects in the GEAC graph.

    Implementations should define:
    - get_id(): unique identifier for cycle detection
    - get_schema(): ModelSchema for this node
    - get_field_value(name): retrieve field by name
    - set_field_value(name, value): mutate field
    """

    @abstractmethod
    def get_id(self) -> str:
        """Unique identifier for this node."""
        pass

    @abstractmethod
    def get_schema(self) -> ModelSchema:
        """Access control schema for this node."""
        pass

    @abstractmethod
    def get_field_value(self, name: str) -> Any:
        """Retrieve field value by name."""
        pass

    @abstractmethod
    def set_field_value(self, name: str, value: Any) -> None:
        """Mutate field value."""
        pass

    @abstractmethod
    def get_all_fields(self) -> Dict[str, Any]:
        """Get all field names and values."""
        pass

    def get_permission_resolver(self) -> Optional[PermissionResolver]:
        """
        Create a resolver for dynamic permission references.
        Default: use direct attribute lookup.
        """
        return DirectPermissionResolver(self.get_field_value)


class DataclassGraphNode(GraphNode):
    """Adapter for dataclass-based models."""

    def __init__(self, instance: Any, schema: ModelSchema):
        self.instance = instance
        self.schema = schema

    def get_id(self) -> str:
        # Try common id fields
        for attr in ["id", "uuid", "pk"]:
            if hasattr(self.instance, attr):
                val = getattr(self.instance, attr)
                if val is not None:
                    return str(val)
        return str(id(self.instance))

    def get_schema(self) -> ModelSchema:
        return self.schema

    def get_field_value(self, name: str) -> Any:
        return getattr(self.instance, name, None)

    def set_field_value(self, name: str, value: Any) -> None:
        setattr(self.instance, name, value)

    def get_all_fields(self) -> Dict[str, Any]:
        if is_dataclass(self.instance):
            return {
                f.name: getattr(self.instance, f.name)
                for f in dataclass_fields(self.instance)
            }
        return self.instance.__dict__.copy()


class SerializationState:
    """Tracks serialization to prevent cycles and enforce depth limits."""

    def __init__(self, max_depth: int = 100):
        self.max_depth = max_depth
        self.visited: Dict[str, bool] = {}  # node_id -> already_serialized
        self.depth_stack: List[str] = []

    def enter(self, node_id: str) -> bool:
        """Enter a node. Return False if cycle detected."""
        if node_id in self.visited:
            return False  # Cycle
        if len(self.depth_stack) >= self.max_depth:
            return False  # Depth exceeded
        self.visited[node_id] = True
        self.depth_stack.append(node_id)
        return True

    def exit(self, node_id: str) -> None:
        """Exit a node after processing."""
        if self.depth_stack and self.depth_stack[-1] == node_id:
            self.depth_stack.pop()


class Serializer:
    """
    Recursive serialization respecting access control.

    Converts GraphNode instances to dicts, enforcing read permissions
    at each field and recursively on references.
    """

    def __init__(self):
        self.state = SerializationState()

    def dump(
        self,
        node: GraphNode,
        context: AccessContext,
        bypass_access: bool = False,
        field_filter: Optional[Callable[[str], bool]] = None,
    ) -> Dict[str, Any]:
        """
        Serialize a node to dict.

        Args:
            node: GraphNode to serialize
            context: Access context (principal, action, metadata)
            bypass_access: If True, ignore all access control
            field_filter: Optional predicate(field_name) → bool to include field

        Returns:
            Dict representation with access control applied
        """
        node_id = node.get_id()
        if not self.state.enter(node_id):
            return {"_error": "cycle_or_depth_limit"}

        try:
            schema = node.get_schema()
            resolver = node.get_permission_resolver()
            result = {}

            for field_name, field_value in node.get_all_fields().items():
                # Apply field filter if provided
                if field_filter is not None and not field_filter(field_name):
                    continue

                # Check access control
                if not bypass_access:
                    can_read = schema.check_field_access(field_name, context, resolver)
                    if not can_read:
                        continue  # Skip inaccessible fields

                # Serialize field value
                result[field_name] = self._serialize_value(
                    field_value, context, bypass_access, node
                )

            return result
        finally:
            self.state.exit(node_id)

    def _serialize_value(
        self,
        value: Any,
        context: AccessContext,
        bypass_access: bool,
        parent_node: GraphNode,
    ) -> Any:
        """Recursively serialize a single value."""
        if value is None:
            return None

        if isinstance(value, (str, int, float, bool)):
            return value

        if isinstance(value, (list, tuple)):
            return [
                self._serialize_value(v, context, bypass_access, parent_node)
                for v in value
            ]

        if isinstance(value, dict):
            return {
                k: self._serialize_value(v, context, bypass_access, parent_node)
                for k, v in value.items()
            }

        # Assume it's a GraphNode-like object
        if isinstance(value, GraphNode):
            return self.dump(value, context, bypass_access)

        # Fallback for other objects
        return str(value)


class MutationContext:
    """Tracks state during a multi-field update operation."""

    def __init__(self, root_node: GraphNode, context: AccessContext):
        self.root_node = root_node
        self.access_context = context
        self.mutations: List[Tuple[str, str, Any]] = (
            []
        )  # (node_id, field_name, new_value)

    def record(self, node_id: str, field_name: str, new_value: Any) -> None:
        """Record a mutation for audit/replay."""
        self.mutations.append((node_id, field_name, new_value))


class Mutator:
    """
    Recursive mutation respecting access control.

    Updates nodes in a graph, enforcing write permissions at each field
    and handling recursive updates safely.
    """

    def __init__(self, max_depth: int = 100):
        self.max_depth = max_depth

    def update(
        self,
        node: GraphNode,
        updates: Dict[str, Any],
        context: AccessContext,
        bypass_access: bool = False,
        mutation_log: Optional[MutationContext] = None,
    ) -> None:
        """
        Update node fields from a dict.

        Args:
            node: GraphNode to mutate
            updates: Dict of {field_name: new_value}
            context: Access context
            bypass_access: If True, ignore write permissions
            mutation_log: Optional tracker for audit trail
        """
        if mutation_log is None:
            mutation_log = MutationContext(node, context)

        schema = node.get_schema()
        resolver = node.get_permission_resolver()
        node_id = node.get_id()

        for field_name, new_value in updates.items():
            # Check access control for write
            if not bypass_access:
                can_write = schema.check_field_access(
                    field_name,
                    context.with_metadata(action=AccessAction.WRITE),
                    resolver,
                )
                if not can_write:
                    continue  # Skip write-protected fields

            # Mutate the field
            node.set_field_value(field_name, new_value)
            mutation_log.record(node_id, field_name, new_value)


class DumpQuery:
    """
    Fluent builder for configuring serialization behavior.
    """

    def __init__(self, node: GraphNode):
        self.node = node
        self.context = AccessContext(principal="anonymous")
        self.bypass_access = False
        self.field_filter: Optional[Callable[[str], bool]] = None
        self.serializer = Serializer()

    def with_principal(self, principal: str) -> "DumpQuery":
        """Set the principal for access checks."""
        self.context = AccessContext(principal=principal)
        return self

    def with_action(self, action: AccessAction) -> "DumpQuery":
        """Set the action being performed."""
        self.context = AccessContext(principal=self.context.principal, action=action)
        return self

    def with_metadata(self, **kwargs) -> "DumpQuery":
        """Add metadata to access context."""
        self.context = self.context.with_metadata(**kwargs)
        return self

    def bypass_access_control(self) -> "DumpQuery":
        """Serialize everything regardless of permissions."""
        self.bypass_access = True
        return self

    def only_fields(self, *field_names: str) -> "DumpQuery":
        """Only serialize specified fields."""
        allowed = set(field_names)
        self.field_filter = lambda f: f in allowed
        return self

    def exclude_fields(self, *field_names: str) -> "DumpQuery":
        """Exclude specified fields from serialization."""
        excluded = set(field_names)
        self.field_filter = lambda f: f not in excluded
        return self

    def execute(self) -> Dict[str, Any]:
        """Perform the serialization."""
        return self.serializer.dump(
            self.node, self.context, self.bypass_access, self.field_filter
        )
