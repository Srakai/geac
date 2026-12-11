"""
GEAC: Base Adapters

Core adapter implementations that don't require external dependencies.
"""

from dataclasses import dataclass, field as dc_field
from typing import Any, Dict, Optional
from abc import abstractmethod

from ..core import (
    ModelSchema,
    AccessAction,
    PermissionRule,
    FieldPolicy,
    RolePredicate,
)
from ..serialize import GraphNode, DataclassGraphNode


@dataclass
class DataclassModel:
    """
    Mixin for dataclass-based models with GEAC support.

    Usage:
        @dataclass
        class User(DataclassModel):
            id: str
            name: str
            email: str

            @classmethod
            def get_schema(cls) -> ModelSchema:
                return (build_schema("User")
                    .field("email").readable_by("@owner_id")
                    .build()
                )
    """

    @classmethod
    @abstractmethod
    def get_schema(cls) -> ModelSchema:
        """Define access control for this model class."""
        pass

    def to_graph_node(self) -> GraphNode:
        """Convert to GraphNode for serialization."""
        return DataclassGraphNode(self, self.get_schema())


def build_schema(model_name: str) -> "SchemaBuilder":
    """Fluent builder for ModelSchema."""
    return SchemaBuilder(model_name)


class SchemaBuilder:
    """
    Fluent DSL for defining model schemas.

    Example:
        schema = (build_schema("User")
            .field("email").read_only().for_principals("@owner_id")
            .field("ssn").read_only().deny_all()
            .field("name").readable_by("@owner_id").writable_by("@owner_id")
            .build()
        )
    """

    def __init__(self, model_name: str):
        self.schema = ModelSchema(model_name)
        self._current_field: Optional[str] = None
        self._current_rules: Dict[AccessAction, PermissionRule] = {}

    def field(self, name: str) -> "SchemaBuilder":
        """Start defining a field."""
        self._save_current_field()
        self._current_field = name
        self._current_rules = {}
        return self

    def role(self, name: str, qualifies: RolePredicate) -> "SchemaBuilder":
        """Declare a model-local role rule evaluated on each visit."""
        self.schema.add_role_rule(name, qualifies)
        return self

    def map_roles(self, source: str, *destinations: str) -> "SchemaBuilder":
        """Map a source role to destination roles on the current relationship."""
        if self._current_field is None:
            raise ValueError("map_roles requires a relationship field")
        self.schema.add_role_mapping(self._current_field, source, *destinations)
        return self

    def readonly(self) -> "SchemaBuilder":
        """Mark current field as read-only."""
        if self._current_field:
            self._current_rules[AccessAction.WRITE] = PermissionRule(
                AccessAction.WRITE, allow_principals=[]  # Deny writes
            )
        return self

    def read_only(self) -> "SchemaBuilder":
        """Alias for readonly()."""
        return self.readonly()

    def write_only(self) -> "SchemaBuilder":
        """Mark current field as write-only."""
        if self._current_field:
            self._current_rules[AccessAction.READ] = PermissionRule(
                AccessAction.READ, allow_principals=[]  # Deny reads
            )
        return self

    def deny_all(self) -> "SchemaBuilder":
        """Deny all access to current field."""
        if self._current_field:
            self._current_rules[AccessAction.READ] = PermissionRule(
                AccessAction.READ, allow_principals=[]
            )
            self._current_rules[AccessAction.WRITE] = PermissionRule(
                AccessAction.WRITE, allow_principals=[]
            )
        return self

    def for_principals(self, *principals: str) -> "SchemaBuilder":
        """Allow read access for specified principals (or @ref for dynamic)."""
        if self._current_field:
            self._current_rules[AccessAction.READ] = PermissionRule(
                AccessAction.READ, allow_principals=list(principals)
            )
        return self

    def readable_by(self, *principals: str) -> "SchemaBuilder":
        """Explicitly allow read by principals."""
        return self.for_principals(*principals)

    def readable_by_roles(self, *roles: str) -> "SchemaBuilder":
        """Allow read by a matching branch role, in addition to any principals."""
        if self._current_field:
            rule = self._current_rules.get(AccessAction.READ)
            principals = rule.allow_principals if rule is not None else []
            self._current_rules[AccessAction.READ] = PermissionRule(
                AccessAction.READ, principals, allow_roles=roles
            )
        return self

    def writable_by(self, *principals: str) -> "SchemaBuilder":
        """Allow write access for specified principals."""
        if self._current_field:
            self._current_rules[AccessAction.WRITE] = PermissionRule(
                AccessAction.WRITE, allow_principals=list(principals)
            )
        return self

    def deletable_by(self, *principals: str) -> "SchemaBuilder":
        """Allow delete access for specified principals."""
        if self._current_field:
            self._current_rules[AccessAction.DELETE] = PermissionRule(
                AccessAction.DELETE, allow_principals=list(principals)
            )
        return self

    def public(self, action: Optional[AccessAction] = None) -> "SchemaBuilder":
        """
        Make current field public (no access control).
        If action is specified, only that action is made public.
        """
        if self._current_field:
            if action is None or action == AccessAction.READ:
                self._current_rules[AccessAction.READ] = PermissionRule(
                    AccessAction.READ, allow_principals=None
                )
            if action is None or action == AccessAction.WRITE:
                self._current_rules[AccessAction.WRITE] = PermissionRule(
                    AccessAction.WRITE, allow_principals=None
                )
        return self

    def _save_current_field(self) -> None:
        """Finalize current field definition."""
        if self._current_field and self._current_rules:
            policy = FieldPolicy(self._current_field)
            for action, rule in self._current_rules.items():
                policy.add_rule(rule)
            self.schema.add_policy(policy)

    def build(self) -> ModelSchema:
        """Finalize and return schema."""
        self._save_current_field()
        return self.schema
