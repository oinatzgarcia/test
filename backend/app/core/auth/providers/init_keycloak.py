# backend/app/core/auth/providers/init_keycloak.py

"""
Inicialización automática de Keycloak:
- Crea/verifica cliente de API
- Genera/obtiene client_secret
- Crea usuario administrador con contraseña aleatoria
"""

import requests
import secrets
import string
import logging
import time
import os
from sqlmodel import Session, select

from app.core.database.database import engine
from app.models.user import User

logger = logging.getLogger(__name__)


def generate_random_password(length: int = 16) -> str:
    """Genera contraseña aleatoria segura."""
    characters = string.ascii_letters + string.digits + "!@#$%^&*"
    password = "".join(secrets.choice(characters) for _ in range(length))

    # Asegurar que cumple requisitos de complejidad
    while not (
        any(c.isupper() for c in password)
        and any(c.islower() for c in password)
        and any(c.isdigit() for c in password)
        and any(c in "!@#$%^&*" for c in password)
    ):
        password = "".join(secrets.choice(characters) for _ in range(length))

    return password


def get_ssl_verify() -> bool:
    """
    Determina si verificar SSL según entorno.
    Retorna False solo si KEYCLOAK_VERIFY_SSL=false (desarrollo).
    """
    verify_ssl = os.getenv("KEYCLOAK_VERIFY_SSL", "true").lower()
    
    if verify_ssl == "false":
        logger.warning(
            "⚠️  Verificación SSL deshabilitada para Keycloak. "
            "Solo usar en desarrollo local."
        )
        return False
    
    # Verificar si existe certificado CA personalizado
    cert_path = "/app/certs/keycloak-ca.crt"
    if os.path.exists(cert_path):
        logger.info(f"✅ Usando certificado CA personalizado: {cert_path}")
        return cert_path  # type: ignore
    
    return True


def wait_for_keycloak(server_url: str, max_retries: int = 30, delay: int = 2) -> bool:
    """Espera a que Keycloak esté disponible."""
    logger.info("🔍 Esperando a que Keycloak esté disponible...")
    
    verify = get_ssl_verify()

    for attempt in range(1, max_retries + 1):
        try:
            response = requests.get(
                f"{server_url}/realms/master",
                timeout=5,
                verify=verify,  # nosec B501
            )
            if response.status_code == 200:
                logger.info(
                    f"✅ Keycloak está listo (intento {attempt}/{max_retries})"
                )
                return True
        except requests.RequestException:
            pass

        if attempt < max_retries:
            logger.info(
                f"⏳ Keycloak no disponible, reintentando... "
                f"({attempt}/{max_retries})"
            )
            time.sleep(delay)

    raise RuntimeError(
        "❌ Keycloak no se pudo conectar después de varios intentos"
    )


def get_admin_token(server_url: str, admin_user: str, admin_password: str) -> str:
    """Obtiene token de administrador de Keycloak."""
    verify = get_ssl_verify()
    
    try:
        response = requests.post(
            f"{server_url}/realms/master/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": admin_user,
                "password": admin_password,
            },
            timeout=10,
            verify=verify,  # nosec B501
        )
        response.raise_for_status()
        return response.json()["access_token"]
    except Exception as e:
        logger.error(f"❌ Error obteniendo token admin de Keycloak: {e}")
        raise


def ensure_keycloak_client(server_url: str, realm: str, client_id: str) -> str:
    """
    Asegura que el cliente existe en Keycloak y retorna su secret.
    Si no existe, lo crea. Si existe, obtiene el secret.
    """
    # Obtener credenciales de admin desde variables de entorno
    admin_user = os.getenv("KEYCLOAK_ADMIN", "admin")
    admin_password = os.getenv("KEYCLOAK_ADMIN_PASSWORD", "admin")

    # Esperar a que Keycloak esté listo
    wait_for_keycloak(server_url)

    # Obtener token admin
    admin_token = get_admin_token(server_url, admin_user, admin_password)
    headers = {
        "Authorization": f"Bearer {admin_token}",
        "Content-Type": "application/json",
    }
    
    verify = get_ssl_verify()

    try:
        # Buscar si el cliente ya existe
        response = requests.get(
            f"{server_url}/admin/realms/{realm}/clients",
            headers=headers,
            params={"clientId": client_id},
            timeout=10,
            verify=verify,  # nosec B501
        )
        response.raise_for_status()
        clients = response.json()

        if clients:
            # Cliente existe, obtener su secret
            client = clients[0]
            client_uuid = client["id"]

            logger.info(f"✅ Cliente '{client_id}' ya existe en Keycloak")

            # Obtener el secret
            secret_response = requests.get(
                f"{server_url}/admin/realms/{realm}/clients/{client_uuid}/client-secret",
                headers=headers,
                timeout=10,
                verify=verify,  # nosec B501
            )
            secret_response.raise_for_status()
            client_secret = secret_response.json()["value"]

            logger.info("🔑 Client Secret obtenido exitosamente")
            return client_secret

        # Cliente no existe, crearlo
        logger.info(f"🔨 Creando cliente '{client_id}' en Keycloak...")

        # Generar nuevo secret
        client_secret = secrets.token_urlsafe(32)

        client_data = {
            "clientId": client_id,
            "enabled": True,
            "clientAuthenticatorType": "client-secret",
            "secret": client_secret,
            "redirectUris": ["*"],
            "webOrigins": ["*"],
            "protocol": "openid-connect",
            "publicClient": False,
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": True,
            "serviceAccountsEnabled": True,
            "attributes": {
                "access.token.lifespan": "300",
            },
        }

        create_response = requests.post(
            f"{server_url}/admin/realms/{realm}/clients",
            headers=headers,
            json=client_data,
            timeout=10,
            verify=verify,  # nosec B501
        )
        create_response.raise_for_status()

        logger.info(f"✅ Cliente '{client_id}' creado exitosamente")
        logger.info(f"🔑 Client Secret generado: {client_secret}")

        return client_secret

    except Exception as e:
        logger.error(f"❌ Error configurando cliente en Keycloak: {e}")
        raise


def init_admin_user(server_url: str, realm: str, client_id: str, client_secret: str):
    """Crea usuario administrador si no existe."""
    try:
        from app.core.auth.factory import get_identity_provider

        provider = get_identity_provider()

        with Session(engine) as db:
            admin_user = db.exec(
                select(User).where(User.username == "admin")
            ).first()

            if admin_user:
                logger.info("✅ Usuario administrador ya existe")
                return

            # Generar contraseña aleatoria
            admin_password = generate_random_password(16)

            try:
                keycloak_user = provider.create_user(
                    username="admin",
                    email="admin@kalimotxo.local",
                    password=admin_password,
                    first_name="Admin",
                    last_name="System",
                )

                provider.assign_role(keycloak_user.user_id, "Administrador")

                db_user = User(
                    keycloak_id=keycloak_user.user_id,
                    username="admin",
                    email="admin@kalimotxo.local",
                    first_name="Admin",
                    last_name="System",
                )

                db.add(db_user)
                db.commit()

                # Guardar contraseña en archivo conocido para script externo
                # Ruta fija requerida por show_admin_password.sh
                secret_file = "/tmp/admin_initial_password.txt"  # nosec B108 B105
                with open(secret_file, "w") as f:  # nosec B108
                    f.write(admin_password)
                os.chmod(secret_file, 0o600)  # Solo lectura para owner

                logger.info("=" * 80)
                logger.info("🔐 USUARIO ADMINISTRADOR CREADO")
                logger.info("=" * 80)
                logger.info("   Username: admin")
                logger.info("   Email:    admin@kalimotxo.local")
                logger.info("=" * 80)
                logger.info("⚠️  Para ver la contraseña inicial, ejecuta en tu host:")
                logger.info("⚠️    ./show_admin_password.sh")
                logger.info("=" * 80)

                logger.info("✅ Usuario administrador creado exitosamente")

            except Exception as kc_error:
                error_msg = str(kc_error).lower()
                if "already exists" in error_msg or "exists" in error_msg:
                    logger.info("ℹ️  Usuario admin ya existe en Keycloak")
                else:
                    logger.error(
                        f"❌ Error creando admin en Keycloak: {kc_error}"
                    )

    except Exception as e:
        logger.error(f"❌ Error en inicialización de admin: {e}")


def initialize_keycloak():
    """
    Función principal de inicialización de Keycloak:
    1. Verifica/crea cliente
    2. Obtiene client_secret
    3. Actualiza variable de entorno
    4. Crea usuario admin
    """
    try:
        server_url = os.getenv("KEYCLOAK_SERVER_URL")
        realm = os.getenv("KEYCLOAK_REALM")
        client_id = os.getenv("KEYCLOAK_CLIENT_ID")

        if not all([server_url, realm, client_id]):
            logger.error("❌ Variables de Keycloak no configuradas correctamente")
            return

        logger.info("🚀 Iniciando configuración automática de Keycloak...")

        # 1. Asegurar que el cliente existe y obtener su secret
        client_secret = ensure_keycloak_client(server_url, realm, client_id)

        # 2. Actualizar variable de entorno para que el provider la use
        os.environ["KEYCLOAK_CLIENT_SECRET"] = client_secret
        logger.info("✅ KEYCLOAK_CLIENT_SECRET actualizado en runtime")

        # 3. Crear usuario admin
        init_admin_user(server_url, realm, client_id, client_secret)

        logger.info("✅ Inicialización de Keycloak completada exitosamente")

    except Exception as e:
        logger.error(f"❌ Error en inicialización de Keycloak: {e}")
        # No lanzar excepción para que la app pueda arrancar
        logger.warning(
            "⚠️  La aplicación continuará pero puede tener problemas de autenticación"
        )
