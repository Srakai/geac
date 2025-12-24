"""
GEAC: Pydantic Adapter

Adapter for Pydantic models.
Requires: pip install geac[pydantic]
"""

from typing import Any, Dict

from ..core import ModelSchema
from ..serialize import GraphNode


class PydanticGraphNode(GraphNode):
    """
    Adapter for Pydantic BaseModel instances.

    Usage:
        from pydantic import BaseModel
        from geac import ModelSchema
        from geac.adapters.pydantic import PydanticGraphNode

        class User(BaseModel):
            id: str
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

            def to_graph_node(self) -> "PydanticGraphNode":
                return PydanticGraphNode(self, self.get_geac_schema())
    """

    def __init__(self, instance: Any, schema: ModelSchema):
        self.instance = instance
        self.schema = schema

    def get_id(self) -> str:
        # Try common ID field names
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
        # Pydantic v2 models support attribute assignment
        # For frozen models, this will raise an error
        try:
            setattr(self.instance, name, value)
        except Exception:
            # If model is frozen, we can't mutate
            pass

    def get_all_fields(self) -> Dict[str, Any]:
        # Pydantic v2
        if hasattr(self.instance, "model_fields"):
            return {
                field_name: getattr(self.instance, field_name, None)
                for field_name in self.instance.model_fields.keys()
            }
        # Pydantic v1 fallback
        if hasattr(self.instance, "__fields__"):
            return {
                field_name: getattr(self.instance, field_name, None)
                for field_name in self.instance.__fields__.keys()
            }
        # Ultimate fallback
        return self.instance.__dict__.copy()
