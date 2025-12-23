"""
GEAC SQLModel Declarative Adapter

Allows defining permissions inline with SQLModel Fields.
"""

from typing import Any, Dict, Optional
from geac import ModelSchema
from geac.adapters.sqlmodel import SQLModelGraphNode
from geac.declarative import build_schema_from_declarative_model

try:
    from sqlmodel import SQLModel, Field
    from sqlmodel.main import FieldInfo
except ImportError:

    class SQLModel:
        pass

    def Field(*args, **kwargs):
        pass

    class FieldInfo:
        pass


def ProtectedField(
    *args, permissions: Optional[Dict[str, Any]] = None, **kwargs
) -> Any:
    """
    Wrapper around SQLModel.Field that attaches GEAC permissions.
    """
    field_info = Field(*args, **kwargs)
    # Attach permissions to the FieldInfo object
    # We can't use the mixin here easily because FieldInfo is created by pydantic/sqlmodel
    # But we can just monkey-patch the instance.
    setattr(field_info, "_geac_permissions", permissions or {})
    return field_info


class DeclarativeGeacModel(SQLModel):
    """
    Base class for SQLModel models with declarative GEAC permissions.
    """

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

        return build_schema_from_declarative_model(cls.__name__, attributes)

    def to_graph_node(self) -> SQLModelGraphNode:
        return SQLModelGraphNode(self, self.get_geac_schema())
