"""
Comprehensive tests for all GEAC adapters (SQLAlchemy, SQLModel, Pydantic, PynamoDB).

These tests verify that each adapter correctly integrates with its respective ORM/framework
and properly supports GEAC's access control features.
"""

import pytest
from dataclasses import dataclass
from typing import Optional

from geac import (
    AccessContext,
    AccessAction,
    ModelSchema,
    DumpQuery,
    Mutator,
)
from geac.adapters import build_schema


# ============================================================================
# SQLAlchemy Adapter Tests
# ============================================================================


@pytest.mark.adapter
class TestSQLAlchemyAdapter:
    """Test SQLAlchemy adapter integration."""

    @pytest.fixture
    def sqlalchemy_model(self):
        """Create SQLAlchemy model for testing."""
        try:
            from sqlalchemy import Column, String, Integer, create_engine
            from sqlalchemy.orm import declarative_base, Session

            Base = declarative_base()

            class User(Base):
                __tablename__ = "users"
                id = Column(Integer, primary_key=True)
                name = Column(String)
                email = Column(String)
                ssn = Column(String)
                owner_id = Column(String)

                @classmethod
                def get_geac_schema(cls) -> ModelSchema:
                    return (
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

            # Create in-memory database
            engine = create_engine("sqlite:///:memory:")
            Base.metadata.create_all(engine)

            return User, Session(engine), engine

        except ImportError:
            pytest.skip("SQLAlchemy not installed")

    def test_sqlalchemy_graph_node_creation(self, sqlalchemy_model):
        """Test creating a graph node from SQLAlchemy model."""
        from geac.adapters.sqlalchemy import SQLAlchemyGraphNode

        User, session, engine = sqlalchemy_model

        user = User(
            id=1, name="Alice", email="alice@example.com", ssn="123-45-6789", owner_id="alice"
        )
        session.add(user)
        session.commit()

        schema = User.get_geac_schema()
        node = SQLAlchemyGraphNode(user, schema)

        assert node.get_id() == "1"
        assert node.get_schema() == schema
        assert node.get_field_value("name") == "Alice"

    def test_sqlalchemy_serialization_with_access_control(self, sqlalchemy_model):
        """Test serialization respects access control."""
        from geac.adapters.sqlalchemy import SQLAlchemyGraphNode
        from geac.serialize import Serializer

        User, session, engine = sqlalchemy_model

        user = User(
            id=1, name="Alice", email="alice@example.com", ssn="123-45-6789", owner_id="alice"
        )
        session.add(user)
        session.commit()

        schema = User.get_geac_schema()
        node = SQLAlchemyGraphNode(user, schema)

        # Owner can see all fields
        serializer1 = Serializer()
        result = serializer1.dump(node, AccessContext(principal="alice"))
        assert result["email"] == "alice@example.com"
        assert result["ssn"] == "123-45-6789"

        # Non-owner cannot see protected fields (use new serializer)
        serializer2 = Serializer()
        result = serializer2.dump(node, AccessContext(principal="bob"))
        assert "email" not in result
        assert "ssn" not in result
        assert result["name"] == "Alice"  # Public field visible

    def test_sqlalchemy_mutation_with_access_control(self, sqlalchemy_model):
        """Test mutations respect write permissions."""
        from geac.adapters.sqlalchemy import SQLAlchemyGraphNode

        User, session, engine = sqlalchemy_model

        user = User(
            id=1, name="Alice", email="alice@example.com", ssn="123-45-6789", owner_id="alice"
        )
        session.add(user)
        session.commit()

        schema = User.get_geac_schema()
        node = SQLAlchemyGraphNode(user, schema)
        mutator = Mutator()

        # Owner can update SSN
        context_owner = AccessContext(principal="alice", action=AccessAction.WRITE)
        mutator.update(node, {"ssn": "999-88-7777"}, context_owner)
        assert user.ssn == "999-88-7777"

        # Non-owner cannot update SSN
        context_other = AccessContext(principal="bob", action=AccessAction.WRITE)
        mutator.update(node, {"ssn": "HACKED"}, context_other)
        assert user.ssn == "999-88-7777"  # Unchanged

    def test_sqlalchemy_get_all_fields(self, sqlalchemy_model):
        """Test retrieving all fields from SQLAlchemy model."""
        from geac.adapters.sqlalchemy import SQLAlchemyGraphNode

        User, session, engine = sqlalchemy_model

        user = User(
            id=1, name="Alice", email="alice@example.com", ssn="123-45-6789", owner_id="alice"
        )
        session.add(user)
        session.commit()

        schema = User.get_geac_schema()
        node = SQLAlchemyGraphNode(user, schema)

        fields = node.get_all_fields()
        assert "id" in fields
        assert "name" in fields
        assert "email" in fields
        assert "ssn" in fields
        assert "owner_id" in fields


# ============================================================================
# Pydantic Adapter Tests
# ============================================================================


@pytest.mark.adapter
class TestPydanticAdapter:
    """Test Pydantic adapter integration."""

    @pytest.fixture
    def pydantic_model(self):
        """Create Pydantic model for testing."""
        try:
            from pydantic import BaseModel

            class User(BaseModel):
                id: str
                name: str
                email: str
                ssn: str
                owner_id: str

                @classmethod
                def get_geac_schema(cls) -> ModelSchema:
                    return (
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

            return User

        except ImportError:
            pytest.skip("Pydantic not installed")

    def test_pydantic_graph_node_creation(self, pydantic_model):
        """Test creating a graph node from Pydantic model."""
        from geac.adapters.pydantic import PydanticGraphNode

        User = pydantic_model

        user = User(
            id="u1", name="Alice", email="alice@example.com", ssn="123-45-6789", owner_id="u1"
        )

        schema = User.get_geac_schema()
        node = PydanticGraphNode(user, schema)

        assert node.get_id() == "u1"
        assert node.get_schema() == schema
        assert node.get_field_value("name") == "Alice"

    def test_pydantic_serialization_with_access_control(self, pydantic_model):
        """Test serialization respects access control."""
        from geac.adapters.pydantic import PydanticGraphNode
        from geac.serialize import Serializer

        User = pydantic_model

        user = User(
            id="u1", name="Alice", email="alice@example.com", ssn="123-45-6789", owner_id="u1"
        )

        schema = User.get_geac_schema()
        node = PydanticGraphNode(user, schema)

        # Owner can see all fields
        serializer1 = Serializer()
        result = serializer1.dump(node, AccessContext(principal="u1"))
        assert result["email"] == "alice@example.com"
        assert result["ssn"] == "123-45-6789"

        # Non-owner cannot see protected fields (use new serializer)
        serializer2 = Serializer()
        result = serializer2.dump(node, AccessContext(principal="bob"))
        assert "email" not in result
        assert "ssn" not in result
        assert result["name"] == "Alice"

    def test_pydantic_mutation_with_access_control(self, pydantic_model):
        """Test mutations respect write permissions."""
        from geac.adapters.pydantic import PydanticGraphNode

        User = pydantic_model

        user = User(
            id="u1", name="Alice", email="alice@example.com", ssn="123-45-6789", owner_id="u1"
        )

        schema = User.get_geac_schema()
        node = PydanticGraphNode(user, schema)
        mutator = Mutator()

        # Owner can update SSN
        context_owner = AccessContext(principal="u1", action=AccessAction.WRITE)
        mutator.update(node, {"ssn": "999-88-7777"}, context_owner)
        assert user.ssn == "999-88-7777"

        # Non-owner cannot update SSN
        context_other = AccessContext(principal="bob", action=AccessAction.WRITE)
        mutator.update(node, {"ssn": "HACKED"}, context_other)
        assert user.ssn == "999-88-7777"  # Unchanged

    def test_pydantic_get_all_fields(self, pydantic_model):
        """Test retrieving all fields from Pydantic model."""
        from geac.adapters.pydantic import PydanticGraphNode

        User = pydantic_model

        user = User(
            id="u1", name="Alice", email="alice@example.com", ssn="123-45-6789", owner_id="u1"
        )

        schema = User.get_geac_schema()
        node = PydanticGraphNode(user, schema)

        fields = node.get_all_fields()
        assert "id" in fields
        assert "name" in fields
        assert "email" in fields
        assert "ssn" in fields
        assert "owner_id" in fields


# ============================================================================
# SQLModel Adapter Tests
# ============================================================================


@pytest.mark.adapter
class TestSQLModelAdapter:
    """Test SQLModel adapter integration."""

    @pytest.fixture(scope="function")
    def sqlmodel_model(self):
        """Create SQLModel model for testing."""
        try:
            from sqlmodel import SQLModel, Field, create_engine, Session
            import uuid

            # Use unique table name per test to avoid conflicts
            table_name = f"test_users_{uuid.uuid4().hex[:8]}"

            class User(SQLModel, table=True):
                __tablename__ = table_name
                __table_args__ = {'extend_existing': True}
                
                id: Optional[int] = Field(default=None, primary_key=True)
                name: str
                email: str
                ssn: str
                owner_id: str

                @classmethod
                def get_geac_schema(cls) -> ModelSchema:
                    return (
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

            # Create in-memory database with fresh metadata
            engine = create_engine("sqlite:///:memory:")
            SQLModel.metadata.create_all(engine)

            return User, Session(engine), engine

        except ImportError:
            pytest.skip("SQLModel not installed")

    def test_sqlmodel_graph_node_creation(self, sqlmodel_model):
        """Test creating a graph node from SQLModel model."""
        from geac.adapters.sqlmodel import SQLModelGraphNode

        User, session, engine = sqlmodel_model

        user = User(
            id=1, name="Alice", email="alice@example.com", ssn="123-45-6789", owner_id="alice"
        )
        session.add(user)
        session.commit()

        schema = User.get_geac_schema()
        node = SQLModelGraphNode(user, schema)

        assert node.get_id() == "1"
        assert node.get_schema() == schema
        assert node.get_field_value("name") == "Alice"

    def test_sqlmodel_serialization_with_access_control(self, sqlmodel_model):
        """Test serialization respects access control."""
        from geac.adapters.sqlmodel import SQLModelGraphNode
        from geac.serialize import Serializer

        User, session, engine = sqlmodel_model

        user = User(
            id=1, name="Alice", email="alice@example.com", ssn="123-45-6789", owner_id="alice"
        )
        session.add(user)
        session.commit()

        schema = User.get_geac_schema()
        node = SQLModelGraphNode(user, schema)

        # Owner can see all fields
        serializer1 = Serializer()
        result = serializer1.dump(node, AccessContext(principal="alice"))
        assert result["email"] == "alice@example.com"
        assert result["ssn"] == "123-45-6789"

        # Non-owner cannot see protected fields (use new serializer)
        serializer2 = Serializer()
        result = serializer2.dump(node, AccessContext(principal="bob"))
        assert "email" not in result
        assert "ssn" not in result
        assert result["name"] == "Alice"

    def test_sqlmodel_mutation_with_access_control(self, sqlmodel_model):
        """Test mutations respect write permissions."""
        from geac.adapters.sqlmodel import SQLModelGraphNode

        User, session, engine = sqlmodel_model

        user = User(
            id=1, name="Alice", email="alice@example.com", ssn="123-45-6789", owner_id="alice"
        )
        session.add(user)
        session.commit()

        schema = User.get_geac_schema()
        node = SQLModelGraphNode(user, schema)
        mutator = Mutator()

        # Owner can update SSN
        context_owner = AccessContext(principal="alice", action=AccessAction.WRITE)
        mutator.update(node, {"ssn": "999-88-7777"}, context_owner)
        assert user.ssn == "999-88-7777"

        # Non-owner cannot update SSN
        context_other = AccessContext(principal="bob", action=AccessAction.WRITE)
        mutator.update(node, {"ssn": "HACKED"}, context_other)
        assert user.ssn == "999-88-7777"  # Unchanged


# ============================================================================
# PynamoDB Adapter Tests
# ============================================================================


@pytest.mark.adapter
class TestPynamoDBAdapter:
    """Test PynamoDB adapter integration."""

    @pytest.fixture
    def pynamodb_model(self):
        """Create PynamoDB model for testing."""
        try:
            from pynamodb.models import Model
            from pynamodb.attributes import UnicodeAttribute

            class User(Model):
                class Meta:
                    table_name = "test_users"
                    host = "http://localhost:8000"  # Mock DynamoDB

                id = UnicodeAttribute(hash_key=True)
                name = UnicodeAttribute()
                email = UnicodeAttribute()
                ssn = UnicodeAttribute()
                owner_id = UnicodeAttribute()

                @classmethod
                def get_geac_schema(cls) -> ModelSchema:
                    return (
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

            return User

        except ImportError:
            pytest.skip("PynamoDB not installed")

    def test_pynamodb_graph_node_creation(self, pynamodb_model):
        """Test creating a graph node from PynamoDB model."""
        from geac.adapters.pynamodb import PynamoDBGraphNode

        User = pynamodb_model

        # Create a mock user (not actually saving to DynamoDB)
        user = User()
        user.id = "u1"
        user.name = "Alice"
        user.email = "alice@example.com"
        user.ssn = "123-45-6789"
        user.owner_id = "u1"

        schema = User.get_geac_schema()
        node = PynamoDBGraphNode(user, schema)

        assert node.get_id() == "u1"
        assert node.get_schema() == schema
        assert node.get_field_value("name") == "Alice"

    def test_pynamodb_serialization_with_access_control(self, pynamodb_model):
        """Test serialization respects access control."""
        from geac.adapters.pynamodb import PynamoDBGraphNode
        from geac.serialize import Serializer

        User = pynamodb_model

        user = User()
        user.id = "u1"
        user.name = "Alice"
        user.email = "alice@example.com"
        user.ssn = "123-45-6789"
        user.owner_id = "u1"

        schema = User.get_geac_schema()
        node = PynamoDBGraphNode(user, schema)

        # Owner can see all fields
        serializer1 = Serializer()
        result = serializer1.dump(node, AccessContext(principal="u1"))
        assert result["email"] == "alice@example.com"
        assert result["ssn"] == "123-45-6789"

        # Non-owner cannot see protected fields (use new serializer)
        serializer2 = Serializer()
        result = serializer2.dump(node, AccessContext(principal="bob"))
        assert "email" not in result
        assert "ssn" not in result
        assert result["name"] == "Alice"

    def test_pynamodb_mutation_with_access_control(self, pynamodb_model):
        """Test mutations respect write permissions."""
        from geac.adapters.pynamodb import PynamoDBGraphNode

        User = pynamodb_model

        user = User()
        user.id = "u1"
        user.name = "Alice"
        user.email = "alice@example.com"
        user.ssn = "123-45-6789"
        user.owner_id = "u1"

        schema = User.get_geac_schema()
        node = PynamoDBGraphNode(user, schema)
        mutator = Mutator()

        # Owner can update SSN
        context_owner = AccessContext(principal="u1", action=AccessAction.WRITE)
        mutator.update(node, {"ssn": "999-88-7777"}, context_owner)
        assert user.ssn == "999-88-7777"

        # Non-owner cannot update SSN
        context_other = AccessContext(principal="bob", action=AccessAction.WRITE)
        mutator.update(node, {"ssn": "HACKED"}, context_other)
        assert user.ssn == "999-88-7777"  # Unchanged

    def test_pynamodb_get_all_fields(self, pynamodb_model):
        """Test retrieving all fields from PynamoDB model."""
        from geac.adapters.pynamodb import PynamoDBGraphNode

        User = pynamodb_model

        user = User()
        user.id = "u1"
        user.name = "Alice"
        user.email = "alice@example.com"
        user.ssn = "123-45-6789"
        user.owner_id = "u1"

        schema = User.get_geac_schema()
        node = PynamoDBGraphNode(user, schema)

        fields = node.get_all_fields()
        assert "id" in fields
        assert "name" in fields
        assert "email" in fields
        assert "ssn" in fields
        assert "owner_id" in fields
