"""
GEAC Declarative

Shared primitives for defining permissions inline with model fields.
This module provides the core mixins and logic to extract permissions
from class attributes, independent of the underlying ORM/driver.
"""

from typing import Any, Dict, Optional, Type, Iterable, Tuple, List
from .core import AccessAction, ModelSchema
from .adapters import build_schema, SchemaBuilder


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


def process_permission_dict(
    builder: SchemaBuilder,
    permissions: Dict[str, Any],
    known_fields: Optional[Iterable[str]] = None,
):
    """
    Apply a permissions dictionary to the current field in a SchemaBuilder.

    Args:
        builder: The SchemaBuilder with a field already selected.
        permissions: Dictionary mapping actions ('read', 'write', 'delete') to allow lists.
        known_fields: Optional list of known field names to auto-detect references (add '@').
    """

    def process_allow(action: AccessAction, allow: Any):
        if allow is None:
            # Public
            builder.public(action)
        elif isinstance(allow, list):
            if not allow:
                # Empty list = Deny
                if action == AccessAction.READ:
                    builder.readable_by()
                elif action == AccessAction.WRITE:
                    builder.writable_by()
                elif action == AccessAction.DELETE:
                    builder.deletable_by()
            else:
                # List of principals/references
                processed_allow = []
                for p in allow:
                    # Auto-detect references if they match known fields and don't start with @
                    if (
                        isinstance(p, str)
                        and not p.startswith("@")
                        and known_fields
                        and p in known_fields
                    ):
                        processed_allow.append(f"@{p}")
                    else:
                        processed_allow.append(p)

                if action == AccessAction.READ:
                    builder.readable_by(*processed_allow)
                elif action == AccessAction.WRITE:
                    builder.writable_by(*processed_allow)
                elif action == AccessAction.DELETE:
                    builder.deletable_by(*processed_allow)

    if "read" in permissions:
        process_allow(AccessAction.READ, permissions["read"])
    if "write" in permissions:
        process_allow(AccessAction.WRITE, permissions["write"])
    if "delete" in permissions:
        process_allow(AccessAction.DELETE, permissions["delete"])


def build_schema_from_declarative_model(
    model_name: str, attributes: Iterable[Tuple[str, Any]]
) -> ModelSchema:
    """
    Build a ModelSchema by inspecting attributes for GeacProtectedMixin.

    Args:
        model_name: Name of the model.
        attributes: Iterable of (name, attribute_instance) pairs.
    """
    builder = build_schema(model_name)

    # First pass: collect all field names to help with reference resolution
    # We only care about fields that are relevant to the model.
    # If attributes comes from __dict__, it might contain methods etc.
    # We assume the caller filters 'attributes' to only be relevant fields,
    # OR we filter here by checking if it looks like a field (e.g. has _geac_permissions).

    # Let's materialize the list so we can iterate twice
    attr_list = list(attributes)

    # Filter to only GEAC protected fields for the "known fields" list?
    # Or should we include all fields?
    # Usually references are to other fields in the same model.
    known_fields = [name for name, _ in attr_list]

    for name, attr in attr_list:
        # Check if it has permissions
        perms = getattr(attr, "_geac_permissions", None)
        if perms is not None:
            builder.field(name)
            process_permission_dict(builder, perms, known_fields)

    return builder.build()
