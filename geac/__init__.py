"""
GEAC: Graph-Embedded Access Control

Production-grade, field-level access control for recursive object graphs.
Permissions are embedded in models, not external policies.
"""

from .core import (
    AccessAction,
    AccessContext,
    RoleContext,
    PermissionRule,
    PermissionResolver,
    DirectPermissionResolver,
    FieldPolicy,
    ModelSchema,
    TraversalConfig,
    Traverser,
)

from .serialize import (
    GraphNode,
    DataclassGraphNode,
    SerializationState,
    Serializer,
    MutationContext,
    Mutator,
    DumpQuery,
)

from .scoped import Branch

from .introspect import (
    AccessLevel,
    FieldAccessAnalysis,
    SchemaAnalysis,
    SchemaIntrospector,
    AccessSimulator,
    SchemaValidator,
)

from .adapters import (
    DataclassModel,
    build_schema,
    SchemaBuilder,
)

__version__ = "0.1.0"

__all__ = [
    # Core
    "AccessAction",
    "AccessContext",
    "RoleContext",
    "PermissionRule",
    "PermissionResolver",
    "DirectPermissionResolver",
    "FieldPolicy",
    "ModelSchema",
    "TraversalConfig",
    "Traverser",
    "Branch",
    # Serialize
    "GraphNode",
    "DataclassGraphNode",
    "SerializationState",
    "Serializer",
    "MutationContext",
    "Mutator",
    "DumpQuery",
    # Introspect
    "AccessLevel",
    "FieldAccessAnalysis",
    "SchemaAnalysis",
    "SchemaIntrospector",
    "AccessSimulator",
    "SchemaValidator",
    # Adapters
    "DataclassModel",
    "build_schema",
    "SchemaBuilder",
]
