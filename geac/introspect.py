"""
GEAC: Introspection and Validation

Tools for analyzing schemas and debugging access control.
"""

from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass
from enum import Enum

from .core import (
    ModelSchema,
    FieldPolicy,
    AccessAction,
    AccessContext,
    PermissionRule,
)
from .adapters import build_schema


class AccessLevel(str, Enum):
    """Summary of access for a field."""

    PUBLIC = "public"  # No restrictions
    RESTRICTED = "restricted"  # Specific principals/refs
    PRIVATE = "private"  # Explicit deny


@dataclass
class FieldAccessAnalysis:
    """Analysis of a single field's access control."""

    field_name: str
    read_access: AccessLevel
    write_access: AccessLevel
    read_rules: Optional[List[str]] = None  # Principal names or @refs
    write_rules: Optional[List[str]] = None

    def __str__(self) -> str:
        parts = [f"{self.field_name}:"]
        parts.append(f"  read={self.read_access.value}")
        if self.read_rules:
            parts.append(f"    {', '.join(self.read_rules)}")
        parts.append(f"  write={self.write_access.value}")
        if self.write_rules:
            parts.append(f"    {', '.join(self.write_rules)}")
        return "\n".join(parts)


@dataclass
class SchemaAnalysis:
    """Analysis of a complete schema."""

    schema_name: str
    fields: Dict[str, FieldAccessAnalysis]

    def public_fields(self) -> List[str]:
        """Fields accessible to everyone."""
        return [
            name
            for name, analysis in self.fields.items()
            if analysis.read_access == AccessLevel.PUBLIC
        ]

    def private_fields(self) -> List[str]:
        """Fields explicitly denied."""
        return [
            name
            for name, analysis in self.fields.items()
            if analysis.read_access == AccessLevel.PRIVATE
        ]

    def restricted_fields(self) -> List[str]:
        """Fields with selective access."""
        return [
            name
            for name, analysis in self.fields.items()
            if analysis.read_access == AccessLevel.RESTRICTED
        ]

    def __str__(self) -> str:
        lines = [f"\nSchema: {self.schema_name}"]

        if self.public_fields():
            lines.append("  Public fields:")
            for f in self.public_fields():
                lines.append(f"    - {f}")

        if self.restricted_fields():
            lines.append("  Restricted fields:")
            for f in self.restricted_fields():
                lines.append(f"    - {f} ({self.fields[f]})")

        if self.private_fields():
            lines.append("  Private fields:")
            for f in self.private_fields():
                lines.append(f"    - {f}")

        return "\n".join(lines)


class SchemaIntrospector:
    """Analyze and understand schemas."""

    @staticmethod
    def analyze(schema: ModelSchema) -> SchemaAnalysis:
        """Analyze a schema and return summary."""
        fields = {}

        for field_name, policy in schema.policies.items():
            read_rule = policy.rules.get(AccessAction.READ)
            write_rule = policy.rules.get(AccessAction.WRITE)

            read_level, read_principals = SchemaIntrospector._analyze_rule(read_rule)
            write_level, write_principals = SchemaIntrospector._analyze_rule(write_rule)

            fields[field_name] = FieldAccessAnalysis(
                field_name=field_name,
                read_access=read_level,
                write_access=write_level,
                read_rules=read_principals,
                write_rules=write_principals,
            )

        return SchemaAnalysis(schema.model_name, fields)

    @staticmethod
    def _analyze_rule(
        rule: Optional[PermissionRule],
    ) -> Tuple[AccessLevel, Optional[List[str]]]:
        """Determine access level and principals from a rule."""
        if rule is None:
            # No rule = public for that action
            return AccessLevel.PUBLIC, None

        if rule.allow_principals is None:
            # Explicit None = public
            return AccessLevel.PUBLIC, None

        if not rule.allow_principals:
            # Empty list = deny
            return AccessLevel.PRIVATE, None

        # Has principals = restricted
        return AccessLevel.RESTRICTED, rule.allow_principals


class AccessSimulator:
    """
    Simulate access control decisions.

    Useful for:
    - Testing policies before deployment
    - Debugging "why can't I see X?"
    - Auditing effective permissions
    """

    def __init__(self, schema: ModelSchema):
        self.schema = schema

    def can_read(
        self,
        principal: str,
        field_name: str,
        context_values: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Check if principal can read a field."""
        return self._check_access(
            principal, field_name, AccessAction.READ, context_values
        )

    def can_write(
        self,
        principal: str,
        field_name: str,
        context_values: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Check if principal can write a field."""
        return self._check_access(
            principal, field_name, AccessAction.WRITE, context_values
        )

    def _check_access(
        self,
        principal: str,
        field_name: str,
        action: AccessAction,
        context_values: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Core access check logic."""
        policy = self.schema.get_policy(field_name)
        if policy is None:
            return True  # No policy = allow

        rule = policy.rules.get(action)
        if rule is None:
            return True  # No rule for this action = allow

        if rule.allow_principals is None:
            return True  # Public

        if not rule.allow_principals:
            return False  # Deny

        # Check principals (static + dynamic)
        for allowed in rule.allow_principals:
            if allowed == principal:
                return True  # Direct match

            # Dynamic reference (e.g., "@owner_id")
            if allowed.startswith("@") and context_values:
                ref = allowed[1:]
                value = context_values.get(ref)
                if value == principal:
                    return True
                if isinstance(value, (list, set)) and principal in value:
                    return True

        return False

    def audit_trail(
        self, principal: str, context_values: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Dict[str, bool]]:
        """
        Generate full audit trail: what can this principal see/do?

        Returns dict like:
            {
                "email": {"read": True, "write": False},
                "ssn": {"read": False, "write": False},
                ...
            }
        """
        result = {}

        for field_name in self.schema.policies.keys():
            result[field_name] = {
                "read": self.can_read(principal, field_name, context_values),
                "write": self.can_write(principal, field_name, context_values),
            }

        return result


class SchemaValidator:
    """Validate schemas for common issues."""

    @staticmethod
    def validate(schema: ModelSchema) -> List[str]:
        """
        Validate a schema and return warnings/errors.

        Returns:
            List of validation messages (empty if valid)
        """
        issues = []

        # Check for orphaned dynamic refs
        for field_name, policy in schema.policies.items():
            for rule in policy.rules.values():
                if rule.allow_principals:
                    for principal in rule.allow_principals:
                        if principal.startswith("@"):
                            ref = principal[1:]
                            issues.append(
                                f"Field '{field_name}' references dynamic attribute '@{ref}'. "
                                f"Ensure {ref} exists on model instances."
                            )

        # Check for overly open public fields
        analysis = SchemaIntrospector.analyze(schema)
        public = analysis.public_fields()
        if len(public) > len(schema.policies) // 2:
            issues.append(
                f"Schema '{schema.model_name}' has {len(public)} public fields. "
                f"Consider restricting access if dealing with sensitive data."
            )

        return issues


# ============================================================================
# Usage Examples
# ============================================================================


def example_schema_analysis():
    """Show how to analyze a schema."""
    schema = (
        build_schema("User")
        .field("id")
        .public()
        .field("name")
        .public()
        .field("email")
        .readable_by("@owner_id")
        .field("ssn")
        .readable_by("@owner_id")
        .writable_by("@owner_id")
        .build()
    )

    analysis = SchemaIntrospector.analyze(schema)
    print(analysis)

    print("\nPublic fields:", analysis.public_fields())
    print("Restricted fields:", analysis.restricted_fields())
    print("Private fields:", analysis.private_fields())


def example_access_simulation():
    """Show how to simulate access decisions."""
    schema = (
        build_schema("User")
        .field("email")
        .readable_by("@owner_id")
        .field("ssn")
        .readable_by("@owner_id")
        .writable_by("@owner_id")
        .build()
    )

    simulator = AccessSimulator(schema)

    # Simulate: can alice read email if owner_id = "alice"?
    can_read = simulator.can_read("alice", "email", {"owner_id": "alice"})
    print(f"Alice can read email: {can_read}")

    # Audit: what can alice see in this record?
    audit = simulator.audit_trail("alice", {"owner_id": "alice"})
    print(f"Alice's access: {audit}")


def example_schema_validation():
    """Show how to validate schemas."""
    schema = (
        build_schema("User")
        .field("email")
        .readable_by("@owner_id")
        .field("manager_id")
        .readable_by("@nonexistent_field")  # Problem!
        .build()
    )

    issues = SchemaValidator.validate(schema)
    for issue in issues:
        print(f"⚠️  {issue}")
