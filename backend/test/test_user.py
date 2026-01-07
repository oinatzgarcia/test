# backend/test/test_user.py

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, SQLModel, create_engine
from sqlmodel.pool import StaticPool
from unittest.mock import Mock, patch
from datetime import datetime, timezone

from app.main import app
from app.core.database.database import get_session
from app.models.user import User
from app.core.auth.base import UserInfo
from app.middleware import get_current_user, require_admin


# ==================== FIXTURES ====================


@pytest.fixture(name="session")
def session_fixture():
    """Provides an in-memory SQLite database session for testing."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool
    )
    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


@pytest.fixture(name="disable_limiter", autouse=True)
def disable_limiter_fixture():
    """Disables rate limiting for all tests."""
    from app.middleware import limiter
    original = limiter.enabled
    limiter.enabled = False
    yield
    limiter.enabled = original


@pytest.fixture(name="mock_provider", autouse=True)
def mock_provider_fixture():
    """Mocks the identity provider to avoid external Keycloak calls."""
    with patch('app.routers.users.users.get_identity_provider') as mock:
        provider = Mock()
        
        def mock_get_user(keycloak_id):
            mock_user = Mock()
            mock_user.user_id = keycloak_id
            mock_user.roles = ["Visor"]
            mock_user.email_verified = True
            return mock_user
        
        provider.get_user_by_id.side_effect = mock_get_user
        provider.assign_role.return_value = None
        provider.remove_role.return_value = None
        provider.update_user.return_value = None
        provider.delete_user.return_value = None
        
        mock.return_value = provider
        yield provider


@pytest.fixture(name="client")
def client_fixture(session: Session):
    """Provides a FastAPI test client with database session override."""
    app.dependency_overrides[get_session] = lambda: session
    client = TestClient(app)
    yield client
    app.dependency_overrides.clear()


@pytest.fixture(name="mock_admin")
def mock_admin_fixture():
    """Returns a mock admin user for authentication testing."""
    return UserInfo(
        user_id="admin-123",
        username="admin_test",
        role="Administrador",
        email="admin@test.com",
        roles=["Administrador"]
    )


@pytest.fixture(name="mock_user")
def mock_user_fixture():
    """Returns a mock regular user for authentication testing."""
    return UserInfo(
        user_id="user-456",
        username="test_user",
        role="Visor",
        email="user@test.com",
        roles=["Visor"]
    )


@pytest.fixture(name="sample_users")
def sample_users_fixture(session: Session):
    """Creates sample users in the database for testing."""
    users = [
        User(
            keycloak_id="user-1",
            username="user1",
            email="user1@test.com",
            first_name="User",
            last_name="One",
            is_active=True,
            created_at=datetime.now(timezone.utc)
        ),
        User(
            keycloak_id="user-2",
            username="user2",
            email="user2@test.com",
            first_name="User",
            last_name="Two",
            is_active=True,
            created_at=datetime.now(timezone.utc)
        ),
        User(
            keycloak_id="user-456",
            username="test_user",
            email="user@test.com",
            first_name="Test",
            last_name="User",
            is_active=True,
            created_at=datetime.now(timezone.utc)
        ),
    ]
    
    for user in users:
        session.add(user)
    session.commit()
    
    for user in users:
        session.refresh(user)
    
    return users


def get_error_message(response_json):
    """Extracts error message from standardized error response format."""
    if "error" in response_json:
        return response_json["error"]["message"]
    elif "detail" in response_json:
        return response_json["detail"]
    return None


# ==================== TESTS GET /users ====================


def test_list_users_success(client, session, mock_admin, sample_users):
    """Verifies admin can list all users with correct pagination metadata."""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    response = client.get("/users")
    
    assert response.status_code == 200, f"Error: {response.json()}"
    data = response.json()
    
    assert data["total"] == 3
    assert data["page"] == 1
    assert data["page_size"] == 10
    assert len(data["users"]) == 3


def test_list_users_pagination(client, session, mock_admin, sample_users):
    """Verifies pagination parameters correctly limit returned users."""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    response = client.get("/users?page=1&page_size=2")
    
    assert response.status_code == 200
    data = response.json()
    
    assert data["total"] == 3
    assert len(data["users"]) == 2
    assert data["page"] == 1
    assert data["page_size"] == 2


def test_list_users_forbidden_non_admin(client, mock_user):
    """Verifies non-admin users cannot list all users."""
    def mock_forbidden():
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Sin permisos")
    
    app.dependency_overrides[require_admin] = mock_forbidden
    
    response = client.get("/users")
    assert response.status_code == 403


def test_list_users_empty(client, session, mock_admin):
    """Verifies correct response when no users exist in database."""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    response = client.get("/users")
    
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 0
    assert len(data["users"]) == 0


# ==================== TESTS GET /users/me ====================


def test_get_me_success(client, session, mock_user):
    """Verifies authenticated user can retrieve their own profile."""
    app.dependency_overrides[get_current_user] = lambda: mock_user
    
    session.add(User(
        keycloak_id="user-456",
        username="test_user",
        email="user@test.com",
        first_name="Test",
        last_name="User",
        is_active=True,
        created_at=datetime.now(timezone.utc)
    ))
    session.commit()
    
    response = client.get("/users/me")
    
    assert response.status_code == 200
    data = response.json()
    assert data["username"] == "test_user"
    assert data["email"] == "user@test.com"


def test_get_me_not_in_db(client, mock_user):
    """Verifies 404 when authenticated user not found in database."""
    app.dependency_overrides[get_current_user] = lambda: mock_user
    
    response = client.get("/users/me")
    
    assert response.status_code == 404
    error_msg = get_error_message(response.json())
    assert "no encontrado" in error_msg.lower()


def test_get_me_unauthorized(client):
    """Verifies unauthenticated requests receive 401 response."""
    def mock_unauthorized():
        from fastapi import HTTPException
        raise HTTPException(status_code=401, detail="No autenticado")
    
    app.dependency_overrides[get_current_user] = mock_unauthorized
    
    response = client.get("/users/me")
    assert response.status_code == 401


# ==================== TESTS GET /users/{user_id} ====================


def test_get_user_as_admin(client, session, mock_admin, sample_users):
    """Verifies admin can retrieve any user profile."""
    app.dependency_overrides[get_current_user] = lambda: mock_admin
    
    user_id = sample_users[0].id
    
    response = client.get(f"/users/{user_id}")
    
    assert response.status_code == 200
    data = response.json()
    assert data["username"] == "user1"


def test_get_user_as_owner(client, session, mock_user, sample_users):
    """Verifies user can retrieve their own profile by ID."""
    app.dependency_overrides[get_current_user] = lambda: mock_user
    
    user_id = sample_users[2].id
    
    response = client.get(f"/users/{user_id}")
    
    assert response.status_code == 200
    data = response.json()
    assert data["username"] == "test_user"


def test_get_user_forbidden(client, session, mock_user, sample_users):
    """Verifies non-admin users cannot access other user profiles."""
    app.dependency_overrides[get_current_user] = lambda: mock_user
    
    user_id = sample_users[0].id
    
    response = client.get(f"/users/{user_id}")
    
    assert response.status_code == 403
    error_msg = get_error_message(response.json())
    assert "permisos" in error_msg.lower()


def test_get_user_not_found(client, mock_admin):
    """Verifies 404 response for non-existent user ID."""
    app.dependency_overrides[get_current_user] = lambda: mock_admin
    
    response = client.get("/users/99999")
    
    assert response.status_code == 404
    error_msg = get_error_message(response.json())
    assert "no encontrado" in error_msg.lower()


# ==================== TESTS PUT /users/{user_id} ====================


def test_update_user_roles(client, session, mock_admin, sample_users, mock_provider):
    """Verifies admin can update user roles through Keycloak."""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    call_count = [0]
    
    def mock_get_user_updated(keycloak_id):
        mock_user = Mock()
        mock_user.user_id = keycloak_id
        mock_user.roles = ["Visor"]
        mock_user.email_verified = True
        call_count[0] += 1
        return mock_user
    
    mock_provider.get_user_by_id.side_effect = mock_get_user_updated
    
    user_id = sample_users[0].id
    
    response = client.put(f"/users/{user_id}", json={
        "roles": ["Visor"]
    })
    
    assert response.status_code == 200, f"Error: {response.json()}"
    data = response.json()
    assert "Visor" in data["roles"]


def test_update_user_status(client, session, mock_admin, sample_users):
    """Verifies admin can activate or deactivate user accounts."""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    user_id = sample_users[0].id
    
    response = client.put(f"/users/{user_id}", json={
        "is_active": False
    })
    
    assert response.status_code == 200
    
    user = session.get(User, user_id)
    assert user.is_active is False


def test_update_user_not_found(client, mock_admin):
    """Verifies 404 when attempting to update non-existent user."""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    response = client.put("/users/99999", json={
        "roles": ["Visor"]
    })
    
    assert response.status_code == 404


def test_update_user_forbidden_non_admin(client, mock_user, sample_users):
    """Verifies non-admin users cannot update user accounts."""
    def mock_forbidden():
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Sin permisos")
    
    app.dependency_overrides[require_admin] = mock_forbidden
    
    user_id = sample_users[0].id
    
    response = client.put(f"/users/{user_id}", json={
        "roles": ["Administrador"]
    })
    
    assert response.status_code == 403


# ==================== TESTS DELETE /users/{user_id} ====================


def test_delete_user_success(client, session, mock_admin, sample_users):
    """Verifies admin can delete user accounts."""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    user_id = sample_users[0].id
    
    response = client.delete(f"/users/{user_id}")
    
    assert response.status_code == 204
    
    deleted_user = session.get(User, user_id)
    assert deleted_user is None


def test_delete_user_self(client, session, mock_admin, sample_users):
    """Verifies admin cannot delete their own account."""
    admin_user = User(
        keycloak_id="admin-123",
        username="admin_test",
        email="admin@test.com",
        first_name="Admin",
        last_name="Test",
        is_active=True,
        created_at=datetime.now(timezone.utc)
    )
    session.add(admin_user)
    session.commit()
    session.refresh(admin_user)
    
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    response = client.delete(f"/users/{admin_user.id}")
    
    assert response.status_code == 422
    error_msg = get_error_message(response.json())
    assert "propio usuario" in error_msg.lower()


def test_delete_user_not_found(client, mock_admin):
    """Verifies 404 when attempting to delete non-existent user."""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    response = client.delete("/users/99999")
    
    assert response.status_code == 404


def test_delete_user_forbidden_non_admin(client, mock_user, sample_users):
    """Verifies non-admin users cannot delete user accounts."""
    def mock_forbidden():
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Sin permisos")
    
    app.dependency_overrides[require_admin] = mock_forbidden
    
    user_id = sample_users[0].id
    
    response = client.delete(f"/users/{user_id}")
    
    assert response.status_code == 403


# ==================== INTEGRATION TESTS ====================


def test_user_full_lifecycle(client, session, mock_admin, mock_provider):
    """Verifies complete user lifecycle from creation to deletion."""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    app.dependency_overrides[get_current_user] = lambda: mock_admin
    
    user = User(
        keycloak_id="lifecycle-user",
        username="lifecycle_user",
        email="lifecycle@test.com",
        first_name="Lifecycle",
        last_name="Test",
        is_active=True,
        created_at=datetime.now(timezone.utc)
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    
    list_response = client.get("/users")
    assert list_response.status_code == 200
    assert list_response.json()["total"] == 1
    
    get_response = client.get(f"/users/{user.id}")
    assert get_response.status_code == 200
    assert get_response.json()["username"] == "lifecycle_user"
    
    update_response = client.put(f"/users/{user.id}", json={
        "is_active": False
    })
    assert update_response.status_code == 200
    
    delete_response = client.delete(f"/users/{user.id}")
    assert delete_response.status_code == 204
    
    list_after = client.get("/users")
    assert list_after.json()["total"] == 0


def test_user_permissions_matrix(client, session, mock_admin, mock_user, sample_users):
    """Verifies role-based access control across all user endpoints."""
    user_id = sample_users[0].id
    
    app.dependency_overrides[get_current_user] = lambda: mock_admin
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    assert client.get("/users").status_code == 200
    assert client.get(f"/users/{user_id}").status_code == 200
    assert client.put(f"/users/{user_id}", json={"is_active": True}).status_code == 200
    
    app.dependency_overrides[get_current_user] = lambda: mock_user
    
    own_user_id = sample_users[2].id
    assert client.get(f"/users/{own_user_id}").status_code == 200
    assert client.get(f"/users/{user_id}").status_code == 403
