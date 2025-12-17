"""
GEAC PynamoDB Declarative Adapter

Allows defining permissions inline with PynamoDB attributes.
"""

from typing import Any, Dict, List, Optional, Union, Type
from geac import ModelSchema
from geac.adapters.pynamodb import PynamoDBGraphNode
from geac.declarative import GeacProtectedMixin, build_schema_from_declarative_model

try:
    from pynamodb.attributes import (
        Attribute,
        UnicodeAttribute,
        NumberAttribute,
        BooleanAttribute,
        UTCDateTimeAttribute,
        MapAttribute,
        ListAttribute,
        JSONAttribute,
    )
    from pynamodb.models import Model
except ImportError:
    # Dummy classes for environment without pynamodb
    class Attribute:
        def __init__(self, *args, **kwargs):
            pass

    class UnicodeAttribute(Attribute):
        pass

    class NumberAttribute(Attribute):
        pass

    class BooleanAttribute(Attribute):
        pass

    class UTCDateTimeAttribute(Attribute):
        pass

    class MapAttribute(Attribute):
        pass

    class ListAttribute(Attribute):
        pass

    class JSONAttribute(Attribute):
        pass

    class Model:
        def __init__(self, *args, **kwargs):
            pass


# Re-export mixin for clarity if needed, but we use it to compose classes below
ProtectedAttributeMixin = GeacProtectedMixin


class ProtectedUnicodeAttribute(GeacProtectedMixin, UnicodeAttribute):
    pass


class ProtectedNumberAttribute(GeacProtectedMixin, NumberAttribute):
    pass


class ProtectedBooleanAttribute(GeacProtectedMixin, BooleanAttribute):
    pass


class ProtectedUTCDateTimeAttribute(GeacProtectedMixin, UTCDateTimeAttribute):
    pass


class ProtectedMapAttribute(GeacProtectedMixin, MapAttribute):
    pass


class ProtectedListAttribute(GeacProtectedMixin, ListAttribute):
    pass


class ProtectedJSONAttribute(GeacProtectedMixin, JSONAttribute):
    pass


class ProtectedReferenceAttribute(ProtectedUnicodeAttribute):
    """
    Attribute that references another model by ID.
    Stored as a string (ID).
    """

    def __init__(self, *args, model: Any = None, **kwargs):
        self._target_model = model
        super().__init__(*args, **kwargs)


class ProtectedListReferenceAttribute(ProtectedListAttribute):
    """
    List of references to other models.
    """

    def __init__(self, *args, model: Any = None, dumpable: bool = False, **kwargs):
        self._target_model = model
        self._dumpable = dumpable
        super().__init__(*args, **kwargs)


class DeclarativeGeacModel(Model):
    """
    Base class for PynamoDB models with declarative GEAC permissions.
    """

    @classmethod
    def get_geac_schema(cls) -> ModelSchema:
        """
        Build ModelSchema from Protected*Attribute definitions.
        """
        attributes = []
        if hasattr(cls, "_attributes"):
            attributes = cls._attributes.items()
        else:
            # Fallback for inspection if _attributes is not available
            attributes = [
                (k, v)
                for k, v in cls.__dict__.items()
                if isinstance(v, GeacProtectedMixin)
            ]

        return build_schema_from_declarative_model(cls.__name__, attributes)

    def to_graph_node(self) -> PynamoDBGraphNode:
        return PynamoDBGraphNode(self, self.get_geac_schema())
