# backend/test/test_auth.py

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, SQLModel, create_engine, select
from sqlmodel.pool import StaticPool
from unittest.mock import Mock, patch

from app.main import app
from app.core.database.database import get_session
from app.models.user import User
from app.core.auth.base import UserInfo, TokenResponse
from app.middleware import get_current_user, require_admin


# ==================== FIXTURES ====================

@pytest.fixture(name="session")
def session_fixture():
    """Base de datos en memoria"""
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
    """Deshabilita rate limiter"""
    from app.middleware import limiter
    original = limiter.enabled
    limiter.enabled = False
    yield
    limiter.enabled = original


@pytest.fixture(name="mock_provider", autouse=True)
def mock_provider_fixture():
    """Mock GLOBAL del identity provider"""
    # ✅ Parchear donde se USA (routers), no donde se define (factory)
    with patch('app.routers.auth.auth.get_identity_provider') as mock:
        provider = Mock()
        
        provider.create_user.return_value = UserInfo(
            user_id="new-user-789",
            username="nuevo_usuario",
            email="nuevo@test.com",
            role="Visor"
        )
        
        provider.login.return_value = TokenResponse(
            access_token="mock_access_token",
            refresh_token="mock_refresh_token",
            token_type="bearer",
            expires_in=300
        )
        
        provider.refresh_access_token.return_value = TokenResponse(
            access_token="new_access_token",
            refresh_token="new_refresh_token",
            token_type="bearer",
            expires_in=300
        )
        
        provider.decode_token.return_value = UserInfo(
            user_id="user-456",
            username="test_user",
            email="user@test.com",
            role="Visor"
        )
        
        provider.assign_role.return_value = None
        
        mock.return_value = provider
        yield provider


@pytest.fixture(name="client")
def client_fixture(session: Session):
    """Cliente de prueba"""
    app.dependency_overrides[get_session] = lambda: session
    client = TestClient(app)
    yield client
    app.dependency_overrides.clear()


@pytest.fixture(name="mock_admin")
def mock_admin_fixture():
    return UserInfo(
        user_id="admin-123",
        username="admin_test",
        role="Administrador",
        email="admin@test.com"
    )


@pytest.fixture(name="mock_user")
def mock_user_fixture():
    return UserInfo(
        user_id="user-456",
        username="test_user",
        role="Visor",
        email="user@test.com"
    )


def get_error_message(response_json):
    """Extrae mensaje de error"""
    if "error" in response_json:
        return response_json["error"]["message"]
    elif "detail" in response_json:
        return response_json["detail"]
    return None


# ==================== TESTS ====================

def test_register_success(client, session, mock_admin, mock_provider):
    """Test: Registrar usuario"""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    response = client.post("/auth/register", json={
        "username": "nuevo_usuario",
        "email": "nuevo@test.com",
        "password": "SuperSecure123!@#Pass",
        "first_name": "Nuevo",
        "last_name": "Usuario"
    })
    
    assert response.status_code == 201, f"Error: {response.json()}"
    assert response.json()["username"] == "nuevo_usuario"


def test_register_weak_password(client, mock_admin):
    """Test: Contraseña débil"""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    weak_passwords = [
        "short",
        "alllowercase123!@#",
        "ALLUPPERCASE123!@#",
        "NoNumbers!@#$%^&*",
        "NoSpecialChar1234567890",
    ]
    
    for pwd in weak_passwords:
        response = client.post("/auth/register", json={
            "username": "test",
            "email": "test@test.com",
            "password": pwd,
            "first_name": "Test",
            "last_name": "User"
        })
        assert response.status_code in [400, 422], f"Password: {pwd}"


def test_register_duplicate_username(client, session, mock_admin):
    """Test: Username duplicado"""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    session.add(User(
        keycloak_id="existing-123",
        username="existente",
        email="existente@test.com"
    ))
    session.commit()
    
    response = client.post("/auth/register", json={
        "username": "existente",
        "email": "otro@test.com",
        "password": "SuperSecure123!@#Pass",
        "first_name": "Otro",
        "last_name": "Usuario"
    })
    
    assert response.status_code == 409
    assert "ya esta en uso" in get_error_message(response.json())


def test_register_duplicate_email(client, session, mock_admin):
    """Test: Email duplicado"""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    session.add(User(
        keycloak_id="existing-456",
        username="usuario1",
        email="email@test.com"
    ))
    session.commit()
    
    response = client.post("/auth/register", json={
        "username": "usuario2",
        "email": "email@test.com",
        "password": "SuperSecure123!@#Pass",
        "first_name": "Usuario",
        "last_name": "Dos"
    })
    
    assert response.status_code == 409
    assert "ya esta registrado" in get_error_message(response.json())


def test_register_forbidden_non_admin(client):
    """Test: Solo admin puede registrar"""
    def mock_forbidden():
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Sin permisos")
    
    app.dependency_overrides[require_admin] = mock_forbidden
    
    response = client.post("/auth/register", json={
        "username": "test",
        "email": "test@test.com",
        "password": "SuperSecure123!@#Pass",
        "first_name": "Test",
        "last_name": "User"
    })
    
    assert response.status_code == 403


def test_login_success(client, session, mock_provider):
    """Test: Login exitoso"""
    session.add(User(
        keycloak_id="user-456",
        username="test_user",
        email="user@test.com",
        is_active=True
    ))
    session.commit()
    
    response = client.post("/auth/login", json={
        "username": "test_user",
        "password": "SuperSecure123!@#Pass"
    })
    
    assert response.status_code == 200, f"Error: {response.json()}"
    assert response.json()["username"] == "test_user"


def test_login_invalid_credentials(client, mock_provider):
    """Test: Credenciales inválidas"""
    mock_provider.login.side_effect = Exception("Invalid")
    
    response = client.post("/auth/login", json={
        "username": "wrong",
        "password": "WrongPassword123!@#"
    })
    
    assert response.status_code == 401
    assert "Credenciales invalidas" in get_error_message(response.json())


def test_login_inactive_user(client, session, mock_provider):
    """Test: Usuario inactivo"""
    mock_provider.login.side_effect = None
    mock_provider.login.return_value = TokenResponse(
        access_token="token",
        refresh_token="refresh",
        token_type="bearer",
        expires_in=300
    )
    
    session.add(User(
        keycloak_id="inactive-789",
        username="inactive_user",
        email="inactive@test.com",
        is_active=False
    ))
    session.commit()
    
    response = client.post("/auth/login", json={
        "username": "inactive_user",
        "password": "SuperSecure123!@#Pass"
    })
    
    assert response.status_code == 403, f"Error: {response.json()}"
    assert "Cuenta inactiva" in get_error_message(response.json())


def test_login_auto_sync_user(client, session, mock_provider):
    """Test: Sincronización automática"""
    mock_provider.login.side_effect = None
    mock_provider.decode_token.return_value = UserInfo(
        user_id="keycloak-999",
        username="new_keycloak_user",
        email="keycloak@test.com",
        role="Visor"
    )
    
    response = client.post("/auth/login", json={
        "username": "new_keycloak_user",
        "password": "SuperSecure123!@#Pass"
    })
    
    assert response.status_code == 200
    
    synced = session.exec(
        select(User).where(User.username == "new_keycloak_user")
    ).first()
    assert synced is not None


def test_refresh_token_success(client, session, mock_provider):
    """Test: Renovar token"""
    session.add(User(
        keycloak_id="user-456",
        username="test_user",
        email="user@test.com",
        is_active=True
    ))
    session.commit()
    
    response = client.post("/auth/refresh", json={
        "refresh_token": "valid_refresh_token"
    })
    
    assert response.status_code == 200, f"Error: {response.json()}"
    assert response.json()["token"] == "new_access_token"


def test_refresh_token_invalid(client, mock_provider):
    """Test: Refresh inválido"""
    mock_provider.refresh_access_token.side_effect = Exception("Invalid")
    
    response = client.post("/auth/refresh", json={
        "refresh_token": "invalid_token"
    })
    
    assert response.status_code == 401
    assert "invalido o expirado" in get_error_message(response.json())


def test_refresh_token_inactive_user(client, session, mock_provider):
    """Test: Refresh usuario inactivo"""
    mock_provider.refresh_access_token.side_effect = None
    
    session.add(User(
        keycloak_id="user-456",
        username="test_user",
        email="user@test.com",
        is_active=False
    ))
    session.commit()
    
    response = client.post("/auth/refresh", json={
        "refresh_token": "valid_refresh_token"
    })
    
    assert response.status_code == 403
    assert "Cuenta inactiva" in get_error_message(response.json())


def test_login_form_success(client, session, mock_provider):
    """Test: Login OAuth2 form"""
    mock_provider.login.side_effect = None
    
    session.add(User(
        keycloak_id="user-456",
        username="test_user",
        email="user@test.com",
        is_active=True
    ))
    session.commit()
    
    response = client.post("/auth/login/form", data={
        "username": "test_user",
        "password": "SuperSecure123!@#Pass"
    })
    
    assert response.status_code == 200


def test_get_me_success(client, session, mock_user):
    """Test: Obtener perfil"""
    app.dependency_overrides[get_current_user] = lambda: mock_user
    
    session.add(User(
        keycloak_id="user-456",
        username="test_user",
        email="user@test.com"
    ))
    session.commit()
    
    response = client.get("/auth/me")
    
    assert response.status_code == 200
    assert response.json()["username"] == "test_user"


def test_get_me_unauthorized(client):
    """Test: Sin autenticación"""
    def mock_unauthorized():
        from fastapi import HTTPException
        raise HTTPException(status_code=401, detail="No autenticado")
    
    app.dependency_overrides[get_current_user] = mock_unauthorized
    
    response = client.get("/auth/me")
    assert response.status_code == 401


def test_get_me_user_not_in_db(client, mock_user):
    """Test: Usuario no en BD"""
    app.dependency_overrides[get_current_user] = lambda: mock_user
    
    response = client.get("/auth/me")
    assert response.status_code == 404


def test_logout_success(client, mock_user):
    """Test: Logout"""
    app.dependency_overrides[get_current_user] = lambda: mock_user
    
    response = client.post("/auth/logout")
    assert response.status_code == 204


def test_logout_unauthorized(client):
    """Test: Logout sin auth"""
    def mock_unauthorized():
        from fastapi import HTTPException
        raise HTTPException(status_code=401, detail="No autenticado")
    
    app.dependency_overrides[get_current_user] = mock_unauthorized
    
    response = client.post("/auth/logout")
    assert response.status_code == 401


def test_full_auth_flow(client, session, mock_admin, mock_provider):
    """Test: Flujo completo"""
    app.dependency_overrides[require_admin] = lambda: mock_admin
    
    # 1. Registrar
    reg_response = client.post("/auth/register", json={
        "username": "flow_user",
        "email": "flow@test.com",
        "password": "SuperSecure123!@#Pass",
        "first_name": "Flow",
        "last_name": "User"
    })
    assert reg_response.status_code == 201
    
    # 2. Perfil
    flow_user = UserInfo(
        user_id="new-user-789",
        username="flow_user",
        email="flow@test.com",
        role="Visor"
    )
    app.dependency_overrides[get_current_user] = lambda: flow_user
    
    me_response = client.get("/auth/me")
    assert me_response.status_code == 200
    
    # 3. Logout
    logout_response = client.post("/auth/logout")
    assert logout_response.status_code == 204
