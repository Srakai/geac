"""
GEAC: SQLAlchemy Adapter

Adapter for SQLAlchemy ORM models.
Requires: pip install geac[sqlalchemy]
"""

from typing import Any, Dict, Optional

from ..core import ModelSchema
from ..serialize import GraphNode


class SQLAlchemyGraphNode(GraphNode):
    """
    Adapter for SQLAlchemy ORM models.

    Usage:
        from sqlalchemy import Column, String
        from sqlalchemy.orm import declarative_base
        from geac import ModelSchema
        from geac.adapters.sqlalchemy import SQLAlchemyGraphNode

        Base = declarative_base()

        class User(Base):
            __tablename__ = 'users'
            id = Column(String, primary_key=True)
            name = Column(String)
            email = Column(String)
            owner_id = Column(String)

            @classmethod
            def get_geac_schema(cls) -> ModelSchema:
                from geac.adapters import build_schema
                return (build_schema("User")
                    .field("email").readable_by("@owner_id")
                    .build()
                )

            def to_graph_node(self) -> GraphNode:
                return SQLAlchemyGraphNode(self, self.get_geac_schema())
    """

    def __init__(self, instance: Any, schema: ModelSchema):
        self.instance = instance
        self.schema = schema
        self._mapper_cache: Optional[Any] = None

    def get_id(self) -> str:
        mapper = self._get_mapper()
        if mapper and mapper.primary_key:
            pk_col = mapper.primary_key[0]
            val = getattr(self.instance, pk_col.name, None)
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
        mapper = self._get_mapper()
        if mapper:
            return {c.name: getattr(self.instance, c.name) for c in mapper.columns}
        return self.instance.__dict__.copy()

    def _get_mapper(self) -> Optional[Any]:
        """Lazy-load SQLAlchemy mapper."""
        if self._mapper_cache is None:
            try:
                from sqlalchemy.orm import class_mapper

                self._mapper_cache = class_mapper(type(self.instance))
            except Exception:
                pass
        return self._mapper_cache
