"""
GEAC Adapters

Base adapter and schema builder. ORM-specific adapters are in separate modules
and require optional dependencies.
"""

from .base import DataclassModel, build_schema, SchemaBuilder

__all__ = [
    "DataclassModel",
    "build_schema",
    "SchemaBuilder",
]


# Lazy imports for optional adapters
def __getattr__(name: str):
    if name == "SQLAlchemyGraphNode":
        from .sqlalchemy import SQLAlchemyGraphNode

        return SQLAlchemyGraphNode
    elif name == "SQLModelGraphNode":
        from .sqlmodel import SQLModelGraphNode

        return SQLModelGraphNode
    elif name == "PydanticGraphNode":
        from .pydantic import PydanticGraphNode

        return PydanticGraphNode
    elif name == "PynamoDBGraphNode":
        from .pynamodb import PynamoDBGraphNode

        return PynamoDBGraphNode
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
