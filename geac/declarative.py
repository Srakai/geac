"""
GEAC Declarative

Shared primitives for defining permissions inline with model fields.
This module provides the core mixins and logic to extract permissions
from class attributes, independent of the underlying ORM/driver.
"""

from collections.abc import Mapping, Sequence
from typing import Any, Dict, Optional, Type, Iterable, Tuple
from .core import (
    AccessAction,
    AccessContext,
    FieldPolicy,
    ModelSchema,
    PermissionRule,
    RolePredicate,
)


class GeacProtectedMixin:
    """
    Mixin to add permission metadata to any field/attribute class.

    Usage:
        class MyField(GeacProtectedMixin, BaseField):
            pass

        field = MyField(permissions={"read": ["@owner"], "write": None})
    """

    def __init__(self, *args, permissions: Optional[Dict[str, Any]] = None, **kwargs):
        self._geac_permissions = permissions or {}
        # Forward remaining arguments to the next class in MRO
        super().__init__(*args, **kwargs)


def create_protected_class(
    base_cls: Type, mixin: Type = GeacProtectedMixin, name_prefix: str = "Protected"
) -> Type:
    """
    Dynamically create a protected subclass of a base class.

    Args:
        base_cls: The class to extend (e.g. UnicodeAttribute, Column).
        mixin: The mixin class containing GEAC logic.
        name_prefix: Prefix for the new class name.

    Returns:
        A new class that inherits from mixin and base_cls.
    """
    name = f"{name_prefix}{base_cls.__name__}"
    return type(name, (mixin, base_cls), {})


def _compile_permissions(
    name: str, permissions: Mapping[str, Any], known_fields: set[str]
) -> FieldPolicy:
    policy = FieldPolicy(name)
    for action in AccessAction:
        if action not in permissions:
            continue
        allow = permissions[action]
        # Preserve the existing declarative public READ/WRITE semantics.
        if allow is None and action in (AccessAction.READ, AccessAction.WRITE):
            policy.add_rule(PermissionRule(action))
        elif isinstance(allow, list):
            principals = []
            roles = []
            for entry in allow:
                if isinstance(entry, str) and entry.startswith("role:"):
                    roles.append(entry.removeprefix("role:"))
                elif isinstance(entry, str) and not entry.startswith("@") and entry in known_fields:
                    principals.append(f"@{entry}")
                else:
                    principals.append(entry)
            policy.add_rule(PermissionRule(action, principals, allow_roles=tuple(roles)))
    return policy


def _reference_rule(reference: str) -> RolePredicate:
    def qualifies(node, context):
        resolver = node.get_permission_resolver()
        access = AccessContext(context.principal, context.action)
        return resolver is not None and context.principal in resolver.resolve(access, reference)

    return qualifies


def build_schema_from_declarative_model(
    model_name: str,
    attributes: Iterable[Tuple[str, Any]],
    *,
    roles: Mapping[str, str | RolePredicate] | None = None,
) -> ModelSchema:
    """Compile declarative field metadata and adapter-bound local role rules."""
    schema = ModelSchema(model_name)
    attr_list = list(attributes)
    known_fields = {name for name, _ in attr_list}
    for name, attr in attr_list:
        policy = _compile_permissions(name, getattr(attr, "_geac_permissions", {}), known_fields)
        if policy.rules:
            schema.add_policy(policy)
        for source, destinations in getattr(attr, "_geac_grant_on_read", {}).items():
            if isinstance(destinations, str):
                destinations = (destinations,)
            if not isinstance(destinations, Sequence) or not all(
                isinstance(role, str) and role for role in destinations
            ):
                raise ValueError(f"Invalid grant_on_read destinations for {model_name}.{name}")
            schema._add_role_mapping(name, source, *destinations)

    for name, rule in (roles or {}).items():
        if isinstance(rule, str) and rule.startswith("@") and len(rule) > 1:
            schema._add_role_rule(name, _reference_rule(rule[1:]))
        elif callable(rule):
            schema._add_role_rule(name, rule)
        else:
            raise ValueError(f"Invalid local role rule for {model_name}.{name}")
    return schema
