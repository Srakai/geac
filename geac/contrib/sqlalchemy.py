"""
GEAC SQLAlchemy Declarative Adapter

Allows defining permissions inline with SQLAlchemy Columns.
"""

from typing import Any, Dict, List, Optional, Union, Type
from geac import ModelSchema
from geac.adapters.sqlalchemy import SQLAlchemyGraphNode
from geac.declarative import (
    GeacProtectedMixin,
    build_schema_from_declarative_model,
    create_protected_class,
)

try:
    from sqlalchemy import Column
    from sqlalchemy.orm import DeclarativeBase
except ImportError:
    # Dummy classes
    class Column:
        def __init__(self, *args, **kwargs):
            pass

    class DeclarativeBase:
        pass


ProtectedColumn = create_protected_class(Column)


class DeclarativeGeacModel(DeclarativeBase):
    """
    Base class for SQLAlchemy models with declarative GEAC permissions.
    Note: Users usually have their own Base. They can use this as a mixin or base.
    """

    __abstract__ = True

    @classmethod
    def get_geac_schema(cls) -> ModelSchema:
        """
        Build ModelSchema from ProtectedColumn definitions.
        """

        from sqlalchemy import inspect

        mapper = inspect(cls)

        attributes = []
        for col in mapper.columns:
            if isinstance(col, GeacProtectedMixin):
                attributes.append((col.name, col))

        return build_schema_from_declarative_model(cls.__name__, attributes)

    def to_graph_node(self) -> SQLAlchemyGraphNode:
        return SQLAlchemyGraphNode(self, self.get_geac_schema())
