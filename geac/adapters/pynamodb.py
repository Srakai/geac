"""
GEAC: PynamoDB Adapter

Adapter for PynamoDB models.
Requires: pip install geac[pynamodb]
"""

from typing import Any, Dict

from ..core import ModelSchema
from ..serialize import GraphNode


class PynamoDBGraphNode(GraphNode):
    """
    Adapter for PynamoDB models.

    Usage:
        from pynamodb.models import Model
        from pynamodb.attributes import UnicodeAttribute
        from geac import ModelSchema
        from geac.adapters.pynamodb import PynamoDBGraphNode

        class User(Model):
            class Meta:
                table_name = 'users'
            id = UnicodeAttribute(hash_key=True)
            name = UnicodeAttribute()
            email = UnicodeAttribute()
            owner_id = UnicodeAttribute()

            @classmethod
            def get_geac_schema(cls) -> ModelSchema:
                from geac.adapters import build_schema
                return (build_schema("User")
                    .field("email").readable_by("@owner_id")
                    .build()
                )

            def to_graph_node(self) -> "PynamoDBGraphNode":
                return PynamoDBGraphNode(self, self.get_geac_schema())
    """

    def __init__(self, instance: Any, schema: ModelSchema):
        self.instance = instance
        self.schema = schema

    def get_id(self) -> str:
        # PynamoDB models typically have 'id' or hash_key attribute
        if hasattr(self.instance, "id"):
            return str(self.instance.id)
        # Fallback to class-level hash_key inspection
        if hasattr(self.instance.__class__, "_get_attributes"):
            attrs = self.instance.__class__._get_attributes()
            for attr_name, attr_obj in attrs.items():
                if hasattr(attr_obj, "is_hash_key") and attr_obj.is_hash_key:
                    return str(getattr(self.instance, attr_name))
        return str(id(self.instance))

    def get_schema(self) -> ModelSchema:
        return self.schema

    def get_field_value(self, name: str) -> Any:
        return getattr(self.instance, name, None)

    def set_field_value(self, name: str, value: Any) -> None:
        setattr(self.instance, name, value)

    def get_all_fields(self) -> Dict[str, Any]:
        result = {}
        if hasattr(self.instance.__class__, "_get_attributes"):
            attrs = self.instance.__class__._get_attributes()
            for attr_name in attrs.keys():
                result[attr_name] = getattr(self.instance, attr_name, None)
        else:
            # Fallback
            result = {
                k: v for k, v in self.instance.__dict__.items() if not k.startswith("_")
            }
        return result
