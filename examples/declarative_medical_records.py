"""
GEAC Example: Declarative PynamoDB Models

Demonstrates defining access control permissions inline with PynamoDB attributes.
This matches the "parameter based permission declaration" style.
"""

import json
from typing import Any, Dict, List, Optional
from dataclasses import dataclass

# Import from the contrib module
from geac.contrib.pynamodb import (
    DeclarativeGeacModel,
    ProtectedUnicodeAttribute,
    ProtectedReferenceAttribute,
    ProtectedListReferenceAttribute,
    ProtectedMapAttribute,
)
from geac import AccessContext, AccessAction, DumpQuery

# Mock environment variables
ENV = "dev"
MEDBUCKET = "med-bucket"


class SerializableModel(DeclarativeGeacModel):
    """Base model that supports serialization and GEAC schema generation."""

    pass


# =============================================================================
# Models
# =============================================================================


class UserModel(SerializableModel):
    class Meta:
        table_name = f"{ENV}-users"
        region = "us-east-1"

    id = ProtectedUnicodeAttribute(hash_key=True, permissions={"write": None})
    name = ProtectedUnicodeAttribute(default="", permissions={"write": ["id"]})
    surname = ProtectedUnicodeAttribute(default="", permissions={"write": ["id"]})
    PWZNumber = ProtectedUnicodeAttribute(default="", permissions={"write": ["id"]})
    specialization = ProtectedUnicodeAttribute(
        default="", permissions={"write": ["id"]}
    )
    phoneNumber = ProtectedUnicodeAttribute(default="", permissions={"write": ["id"]})

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        for k, v in kwargs.items():
            setattr(self, k, v)


class FileModel(SerializableModel):
    class Meta:
        table_name = f"{ENV}-med-files"
        region = "us-east-1"

    id = ProtectedUnicodeAttribute(hash_key=True, permissions={"write": None})
    owner = ProtectedReferenceAttribute(
        model=UserModel, default="", permissions={"write": None}
    )
    name = ProtectedUnicodeAttribute(default="")
    type = ProtectedUnicodeAttribute(default="", permissions={"write": None})
    extension = ProtectedUnicodeAttribute(permissions={"write": None})
    objectKey = ProtectedUnicodeAttribute(
        default="", permissions={"write": None, "read": None}
    )
    downloadLink = ProtectedUnicodeAttribute(default="", permissions={"write": None})

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        for k, v in kwargs.items():
            setattr(self, k, v)


class DiagnosisModel(SerializableModel):
    class Meta:
        table_name = f"{ENV}-diagnosis"
        region = "us-east-1"

    id = ProtectedUnicodeAttribute(hash_key=True, permissions={"write": None})
    owner = ProtectedReferenceAttribute(
        model=UserModel, default="", permissions={"write": None}
    )
    diagnosisDescription = ProtectedUnicodeAttribute(default="")
    diagnosisDate = ProtectedUnicodeAttribute(default="")

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        for k, v in kwargs.items():
            setattr(self, k, v)


class MaterialModel(SerializableModel):
    class Meta:
        table_name = f"{ENV}-materials"
        region = "us-east-1"

    id = ProtectedUnicodeAttribute(hash_key=True, permissions={"write": None})
    owner = ProtectedReferenceAttribute(
        model=UserModel, default="", permissions={"write": None}
    )
    name = ProtectedUnicodeAttribute(default="")
    materialData = ProtectedMapAttribute(default={})
    materialType = ProtectedUnicodeAttribute(default="")

    pathologyFiles = ProtectedListReferenceAttribute(
        model=FileModel, default=[], permissions={"write": None}, dumpable=True
    )
    descriptionFiles = ProtectedListReferenceAttribute(
        model=FileModel, default=[], permissions={"write": None}, dumpable=True
    )
    diagnosis = ProtectedReferenceAttribute(
        model=DiagnosisModel, default="", permissions={"write": None}, dumpable=True
    )

    dateAndTimeOfCollection = ProtectedUnicodeAttribute(
        default="", permissions={"write": None}
    )

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        for k, v in kwargs.items():
            setattr(self, k, v)


# =============================================================================
# Demo
# =============================================================================


def main():
    print("=== GEAC Declarative Schema Demo ===\n")

    # 1. Inspect Schema
    print("--- UserModel Schema ---")
    user_schema = UserModel.get_geac_schema()
    # We can't easily print the whole schema object, but we can check policies
    for field_name, policy in user_schema.policies.items():
        print(f"Field: {field_name}")
        for action, rule in policy.rules.items():
            print(f"  {action}: {rule.allow_principals}")

    print("\n--- FileModel Schema ---")
    file_schema = FileModel.get_geac_schema()
    for field_name, policy in file_schema.policies.items():
        print(f"Field: {field_name}")
        for action, rule in policy.rules.items():
            print(f"  {action}: {rule.allow_principals}")

    # 2. Simulate Access Check
    print("\n--- Access Check Simulation ---")

    # Create a user instance
    user = UserModel(
        id="user-123", name="Alice", surname="Smith", phoneNumber="555-0101"
    )

    # Convert to GraphNode
    # Note: In a real PynamoDB env, to_graph_node would work.
    # Here we are using dummy classes, so we might need to patch it if PynamoDB is missing.
    # But let's try.

    try:
        node = user.to_graph_node()

        # Check write access to 'name' by 'user-123' (should be allowed)
        # The schema says permissions={"write": ["id"]} -> writable by @id
        # user.id is "user-123".
        # So principal "user-123" should be allowed.

        print(f"Checking write access to 'name' for principal 'user-123'...")
        # We can use the schema directly to check
        ctx = AccessContext(principal="user-123", action=AccessAction.WRITE)
        resolver = node.get_permission_resolver()
        allowed = user_schema.check_field_access("name", ctx, resolver)
        print(f"Allowed: {allowed}")

        # Check write access by 'stranger'
        print(f"Checking write access to 'name' for principal 'stranger'...")
        ctx = AccessContext(principal="stranger", action=AccessAction.WRITE)
        allowed = user_schema.check_field_access("name", ctx, resolver)
        print(f"Allowed: {allowed}")

    except Exception as e:
        print(f"Simulation failed (likely due to missing PynamoDB): {e}")
        print("Install pynamodb to run full simulation.")


if __name__ == "__main__":
    main()
