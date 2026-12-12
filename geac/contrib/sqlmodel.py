"""
GEAC SQLModel Declarative Adapter

Allows defining permissions inline with SQLModel Fields.
"""

from typing import Any, Callable, ClassVar, Dict, Mapping, Optional, Sequence
from geac import ModelSchema, RoleContext
from geac.adapters.sqlmodel import SQLModelGraphNode
from geac.declarative import build_schema_from_declarative_model

try:
    from sqlmodel import SQLModel, Field
except ImportError:

    class SQLModel:
        pass

    def Field(*args, **kwargs):
        pass


def ProtectedField(
    *args,
    permissions: Optional[Dict[str, Any]] = None,
    grant_on_read: Mapping[str, str | Sequence[str]] | None = None,
    **kwargs,
) -> Any:
    """
    Attach permissions and optional relationship role mappings to a SQLModel field.
    """
    field_info = Field(*args, **kwargs)
    # Attach permissions to the FieldInfo object
    # We can't use the mixin here easily because FieldInfo is created by pydantic/sqlmodel
    # But we can just monkey-patch the instance.
    setattr(field_info, "_geac_permissions", permissions or {})
    setattr(field_info, "_geac_grant_on_read", dict(grant_on_read or {}))
    return field_info


def _bind_model_predicate(predicate):
    return lambda node, context: predicate(node.instance, context)


class DeclarativeGeacModel(SQLModel):
    """Base class for SQLModel models with declarative GEAC permissions."""

    __geac_roles__: ClassVar[
        Mapping[str, str | Callable[[Any, RoleContext], bool]]
    ] = {}

    @classmethod
    def get_geac_schema(cls) -> ModelSchema:
        """
        Build ModelSchema from ProtectedField definitions.
        """
        # SQLModel stores fields in model_fields (Pydantic v2) or __fields__ (v1)
        attributes = []

        fields_dict = {}
        if hasattr(cls, "model_fields"):
            fields_dict = cls.model_fields
        elif hasattr(cls, "__fields__"):
            fields_dict = cls.__fields__

        for name, field_info in fields_dict.items():
            # field_info is FieldInfo. Check for _geac_permissions
            if hasattr(field_info, "_geac_permissions"):
                attributes.append((name, field_info))

        roles = {
            name: _bind_model_predicate(rule) if callable(rule) else rule
            for name, rule in cls.__geac_roles__.items()
        }
        return build_schema_from_declarative_model(cls.__name__, attributes, roles=roles)

    def to_graph_node(self) -> SQLModelGraphNode:
        return SQLModelGraphNode(self, self.get_geac_schema())
