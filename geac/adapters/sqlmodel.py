"""
GEAC: SQLModel Adapter

Adapter for SQLModel models (SQLAlchemy + Pydantic).
Requires: pip install geac[sqlmodel]
"""

from typing import Any, Dict, Optional

from ..core import ModelSchema
from ..serialize import GraphNode


class SQLModelGraphNode(GraphNode):
    """
    Adapter for SQLModel models.

    SQLModel combines SQLAlchemy and Pydantic, so this adapter leverages
    both the ORM mapper and Pydantic's model_fields.

    Usage:
        from sqlmodel import SQLModel, Field
        from geac import ModelSchema
        from geac.adapters.sqlmodel import SQLModelGraphNode

        class User(SQLModel, table=True):
            id: str = Field(primary_key=True)
            name: str
            email: str
            owner_id: str

            @classmethod
            def get_geac_schema(cls) -> ModelSchema:
                from geac.adapters import build_schema
                return (build_schema("User")
                    .field("email").readable_by("@owner_id")
                    .build()
                )

            def to_graph_node(self) -> "SQLModelGraphNode":
                return SQLModelGraphNode(self, self.get_geac_schema())
    """

    def __init__(self, instance: Any, schema: ModelSchema):
        self.instance = instance
        self.schema = schema

    def get_id(self) -> str:
        # SQLModel models typically have an 'id' field
        if hasattr(self.instance, "id") and self.instance.id is not None:
            return str(self.instance.id)
        # Fallback to SQLAlchemy inspection
        try:
            from sqlalchemy import inspect

            mapper = inspect(type(self.instance))
            if mapper and mapper.primary_key:
                pk_col = mapper.primary_key[0]
                val = getattr(self.instance, pk_col.name, None)
                if val is not None:
                    return str(val)
        except Exception:
            pass
        return str(id(self.instance))

    def get_schema(self) -> ModelSchema:
        return self.schema

    def get_field_value(self, name: str) -> Any:
        return getattr(self.instance, name, None)

    def set_field_value(self, name: str, value: Any) -> None:
        setattr(self.instance, name, value)

    def get_all_fields(self) -> Dict[str, Any]:
        # Use Pydantic's model_fields (SQLModel inherits from BaseModel)
        try:
            if hasattr(self.instance, "model_fields"):
                return {
                    field_name: getattr(self.instance, field_name, None)
                    for field_name in self.instance.model_fields.keys()
                }
        except Exception:
            pass
        # Fallback to __dict__
        return {
            k: v for k, v in self.instance.__dict__.items() if not k.startswith("_")
        }
