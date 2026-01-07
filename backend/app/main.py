# app/main.py

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from contextlib import asynccontextmanager
import logging
import traceback
import uuid
from datetime import datetime

# Importar routers
from app.routers.auth.auth import router as auth_router
from app.routers.users.users import router as users_router
from app.routers.vulnerabilities.vulnerabilities import router as vulnerabilities_router
from app.core.database.database import create_db_and_tables

# Importar sistema de seguridad
from app.core.exceptions import AppException
from app.core.responses import error_response, GENERIC_ERROR_MESSAGES
from app.core.security_headers import SecurityHeadersMiddleware
from app.core.config import ENVIRONMENT, ENABLE_HSTS, ALLOWED_ORIGINS

# Importar rate limiting
from slowapi.errors import RateLimitExceeded
from app.middleware.rate_limit import limiter, custom_rate_limit_handler

# ===== IMPORTAR INICIALIZACIÓN DE KEYCLOAK =====
from app.core.auth.providers.init_keycloak import initialize_keycloak

# ===== IMPORTAR MQTT (OPCIONAL) =====
try:
    from app.routers.mqtt.mqtt_metrics import router as mqtt_router
    from app.mqtt.client import mqtt_client
    MQTT_ENABLED = True
except ImportError:
    MQTT_ENABLED = False
    mqtt_router = None
    mqtt_client = None

# ===== LOGGING (solo una vez, sin duplicados) =====
for h in logging.root.handlers[:]:
    logging.root.removeHandler(h)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler()],  # Solo stdout, Docker lo captura
)

logger = logging.getLogger(__name__)


# ===== LIFESPAN EVENTS =====
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Eventos de inicio y cierre de la aplicación."""
    # Startup
    logger.info("🚀 Iniciando Kalimotxo API...")
    logger.info(f"   - Entorno: {ENVIRONMENT}")
    logger.info(f"   - HSTS habilitado: {ENABLE_HSTS}")
    logger.info(f"   - CORS orígenes: {ALLOWED_ORIGINS}")

    # Inicializar base de datos
    create_db_and_tables()
    logger.info("✅ Base de datos inicializada")

    # Inicializar Keycloak
    initialize_keycloak()

    # ===== INICIALIZAR MQTT (SI ESTÁ DISPONIBLE) =====
    if MQTT_ENABLED and mqtt_client:
        try:
            mqtt_client.connect()
            logger.info("✅ Cliente MQTT conectado")
        except Exception as e:
            logger.warning(f"⚠️ No se pudo conectar al broker MQTT: {e}")
            logger.warning("   La API funcionará sin datos MQTT en tiempo real")

    logger.info("✅ Rate limiting activado: 200 req/hora por IP (global)")
    logger.info("✅ Cabeceras de seguridad HTTP activadas (CSP, X-Frame-Options, HSTS, etc.)")

    yield

    # Shutdown
    logger.info("👋 Cerrando Kalimotxo API...")
    
    # ===== DESCONECTAR MQTT =====
    if MQTT_ENABLED and mqtt_client:
        try:
            mqtt_client.disconnect()
            logger.info("✅ Cliente MQTT desconectado")
        except Exception as e:
            logger.error(f"Error al desconectar MQTT: {e}")


# ===== CREAR INSTANCIA DE FASTAPI =====
app = FastAPI(
    title="Kalimotxo API",
    description="API segura con autenticación Keycloak, Rate Limiting y Cabeceras de Seguridad",
    version="2.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    servers=[{"url": "/api"}],
    lifespan=lifespan,
)


# ===== RATE LIMITING =====
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, custom_rate_limit_handler)


# ===== MIDDLEWARE DE SEGURIDAD =====
app.add_middleware(SecurityHeadersMiddleware, enable_hsts=ENABLE_HSTS)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
    max_age=600,
)


# ===== EXCEPTION HANDLERS GLOBALES =====
@app.exception_handler(AppException)
async def app_exception_handler(request: Request, exc: AppException):
    """Handler para excepciones personalizadas de la aplicación"""
    request_id = str(uuid.uuid4())

    logger.error(
        f"AppException | Request ID: {request_id} | "
        f"Path: {request.url.path} | "
        f"Status: {exc.status_code} | "
        f"Internal: {exc.internal_message}"
    )

    return JSONResponse(
        status_code=exc.status_code,
        content=error_response(
            code=f"ERR_{exc.status_code}",
            message=exc.detail,
            status_code=exc.status_code,
            request_id=request_id,
        ),
        headers=exc.headers,
    )


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    """Handler para HTTPException estándar"""
    request_id = str(uuid.uuid4())
    logger.warning(
        f"HTTPException | Request ID: {request_id} | "
        f"Path: {request.url.path} | "
        f"Status: {exc.status_code}"
    )

    generic_message = GENERIC_ERROR_MESSAGES.get(
        exc.status_code,
        "Ha ocurrido un error en la solicitud",
    )

    return JSONResponse(
        status_code=exc.status_code,
        content=error_response(
            code=f"HTTP_{exc.status_code}",
            message=generic_message,
            status_code=exc.status_code,
            request_id=request_id,
        ),
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """Handler para errores de validación de Pydantic"""
    request_id = str(uuid.uuid4())
    logger.warning(
        f"ValidationError | Request ID: {request_id} | "
        f"Path: {request.url.path} | "
        f"Errors: {len(exc.errors())}"
    )

    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content=error_response(
            code="VALIDATION_ERROR",
            message="Los datos proporcionados no son válidos",
            status_code=422,
            request_id=request_id,
        ),
    )


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    """Handler para excepciones no capturadas (500)"""
    request_id = str(uuid.uuid4())

    logger.critical(
        f"UnhandledException | Request ID: {request_id} | "
        f"Path: {request.url.path} | "
        f"Error: {type(exc).__name__} | "
        f"Traceback: {traceback.format_exc()}"
    )

    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=error_response(
            code="INTERNAL_ERROR",
            message="Ha ocurrido un error interno. Intente más tarde",
            status_code=500,
            request_id=request_id,
        ),
    )


# ===== ROUTERS =====
app.include_router(auth_router, prefix="/auth", tags=["Authentication"])
app.include_router(users_router, prefix="/users", tags=["Users"])
app.include_router(vulnerabilities_router, prefix="/vulnerabilities", tags=["Vulnerabilities"])

# MQTT Router (solo si está disponible)
if MQTT_ENABLED and mqtt_router:
    app.include_router(mqtt_router, prefix="/mqtt", tags=["MQTT Metrics"])
    logger.info("✅ Router MQTT activado")


# ===== HEALTH CHECK =====
@app.get("/health", include_in_schema=False)
def health_check():
    """Health check sin información sensible"""
    return {
        "status": "ok",
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }


# ===== ROOT =====
@app.get("/", include_in_schema=False)
def root():
    """Endpoint raíz sin información sensible"""
    return {
        "service": "Kalimotxo API",
        "status": "running",
        "environment": ENVIRONMENT,
    }
