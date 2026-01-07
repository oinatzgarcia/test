from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlmodel import Session, select, func
from typing import Optional
import logging
from fastapi import HTTPException

from app.core.database.database import get_session
from app.models.vulnerability import Vulnerability
from app.models.schemas import (
    VulnerabilityCreateRequest,
    VulnerabilityResponse,
    VulnerabilityListResponse,
    ErrorResponse
)
from app.middleware import get_current_user, require_admin, require_moderator, limiter
from app.core.auth.base import UserInfo
from app.core.exceptions import (
    ResourceNotFoundError,
    PermissionDeniedError,
    ConflictError,
    ValidationError,
    InternalServerError
)

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get(
    "",
    response_model=VulnerabilityListResponse,
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        403: {"model": ErrorResponse, "description": "Sin permisos"},
        429: {"model": ErrorResponse, "description": "Demasiadas solicitudes"}
    },
    summary="Listar vulnerabilidades",
    description="Obtiene todas las vulnerabilidades. Moderadores y Administradores."
)
@limiter.limit("30/minute")
async def list_vulnerabilities(
    request: Request,
    response: Response,
    severity: Optional[str] = Query(None, description="Filtrar por severidad"),
    vuln_type: Optional[str] = Query(None, description="Filtrar por tipo"),
    db: Session = Depends(get_session),
    current_user: UserInfo = Depends(require_moderator)
):
    """
    Lista todas las vulnerabilidades.
    **Requiere rol: Moderador o Administrador**
    """
    try:
        # Construir query base
        query = select(Vulnerability)
        
        # Aplicar filtros
        if severity:
            query = query.where(Vulnerability.severity == severity.capitalize())
        
        if vuln_type:
            query = query.where(Vulnerability.vuln_type.contains(vuln_type))
        
        # Ordenar por fecha de detección (más recientes primero)
        query = query.order_by(Vulnerability.detected_at.desc())
        
        # Ejecutar query
        vulnerabilities = db.exec(query).all()
        
        logger.info(f"Usuario {current_user.username} listó {len(vulnerabilities)} vulnerabilidades")
        
        return VulnerabilityListResponse(
            total=len(vulnerabilities),
            vulnerabilities=[VulnerabilityResponse.model_validate(v) for v in vulnerabilities]
        )
        
    except Exception as e:
        logger.error(f"Error listando vulnerabilidades: {type(e).__name__}")
        raise InternalServerError(
            detail="Error al obtener vulnerabilidades",
            internal_message=str(e)
        )


@router.get(
    "/{vuln_id}",
    response_model=VulnerabilityResponse,
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        404: {"model": ErrorResponse, "description": "Vulnerabilidad no encontrada"},
        429: {"model": ErrorResponse, "description": "Demasiadas solicitudes"}
    },
    summary="Obtener vulnerabilidad por ID",
    description="Obtiene detalles de una vulnerabilidad específica."
)
@limiter.limit("30/minute")
async def get_vulnerability(
    request: Request,
    response: Response,
    vuln_id: str,
    db: Session = Depends(get_session),
    current_user: UserInfo = Depends(get_current_user)
):
    """
    Obtiene una vulnerabilidad específica por su ID único.
    **Requiere autenticación**
    """
    try:
        vulnerability = db.exec(
            select(Vulnerability).where(Vulnerability.vuln_id == vuln_id)
        ).first()
        
        if not vulnerability:
            raise ResourceNotFoundError(
                detail=f"Vulnerabilidad '{vuln_id}' no encontrada",
                internal_message=f"Vuln ID {vuln_id} not found"
            )
        
        logger.info(f"Usuario {current_user.username} consultó vulnerabilidad {vuln_id}")
        
        return VulnerabilityResponse.model_validate(vulnerability)
        
    except ResourceNotFoundError:
        raise
    except Exception as e:
        logger.error(f"Error obteniendo vulnerabilidad {vuln_id}: {type(e).__name__}")
        raise InternalServerError(
            detail="Error al obtener vulnerabilidad",
            internal_message=str(e)
        )


@router.post(
    "",
    response_model=VulnerabilityResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        403: {"model": ErrorResponse, "description": "Sin permisos"},
        409: {"model": ErrorResponse, "description": "Vulnerabilidad ya existe"},
        422: {"model": ErrorResponse, "description": "Datos inválidos"},
        429: {"model": ErrorResponse, "description": "Demasiadas solicitudes"}
    },
    summary="Crear vulnerabilidad",
    description="Registra una nueva vulnerabilidad. Solo Moderadores y Administradores."
)
@limiter.limit("10/minute")
async def create_vulnerability(
    request: Request,
    response: Response,
    vuln_data: VulnerabilityCreateRequest,
    db: Session = Depends(get_session),
    current_user: UserInfo = Depends(require_moderator)
):
    """
    Crea una nueva vulnerabilidad en el sistema.
    **Requiere rol: Moderador o Administrador**
    """
    try:
        # Verificar si ya existe
        existing = db.exec(
            select(Vulnerability).where(Vulnerability.vuln_id == vuln_data.vuln_id)
        ).first()
        
        if existing:
            raise ConflictError(
                detail=f"La vulnerabilidad '{vuln_data.vuln_id}' ya existe",
                internal_message=f"Duplicate vuln_id: {vuln_data.vuln_id}"
            )
        
        # Crear vulnerabilidad
        vulnerability = Vulnerability(
            vuln_id=vuln_data.vuln_id,
            title=vuln_data.title,
            device_ip=vuln_data.device_ip,
            device_subnet=vuln_data.device_subnet,
            device_mac=vuln_data.device_mac,
            cvss_score=vuln_data.cvss_score,
            severity=vuln_data.severity,
            cve_id=vuln_data.cve_id,
            vuln_type=vuln_data.vuln_type,
            detected_at=vuln_data.detected_at,
            created_by=current_user.username
        )
        
        db.add(vulnerability)
        db.commit()
        db.refresh(vulnerability)
        
        logger.info(f"Usuario {current_user.username} creó vulnerabilidad {vuln_data.vuln_id}")
        
        return VulnerabilityResponse.model_validate(vulnerability)
        
    except ConflictError:
        raise
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Error creando vulnerabilidad: {type(e).__name__}")
        raise InternalServerError(
            detail="Error al crear vulnerabilidad",
            internal_message=str(e)
        )


@router.delete(
    "/{vuln_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        401: {"model": ErrorResponse, "description": "No autenticado"},
        403: {"model": ErrorResponse, "description": "Sin permisos"},
        404: {"model": ErrorResponse, "description": "Vulnerabilidad no encontrada"},
        429: {"model": ErrorResponse, "description": "Demasiadas solicitudes"}
    },
    summary="Eliminar vulnerabilidad",
    description="Elimina una vulnerabilidad. Solo Administradores."
)
@limiter.limit("5/minute")
async def delete_vulnerability(
    request: Request,
    response: Response,
    vuln_id: str,
    db: Session = Depends(get_session),
    current_user: UserInfo = Depends(require_admin)
):
    """
    Elimina una vulnerabilidad del sistema.
    **Requiere rol: Administrador**
    """
    try:
        vulnerability = db.exec(
            select(Vulnerability).where(Vulnerability.vuln_id == vuln_id)
        ).first()
        
        if not vulnerability:
            raise ResourceNotFoundError(
                detail=f"Vulnerabilidad '{vuln_id}' no encontrada",
                internal_message=f"Vuln ID {vuln_id} not found"
            )
        
        db.delete(vulnerability)
        db.commit()
        
        logger.info(f"Admin {current_user.username} eliminó vulnerabilidad {vuln_id}")
        
        return None
        
    except ResourceNotFoundError:
        raise
    except Exception as e:
        logger.error(f"Error eliminando vulnerabilidad {vuln_id}: {type(e).__name__}")
        raise InternalServerError(
            detail="Error al eliminar vulnerabilidad",
            internal_message=str(e)
        )

#COMIENZO PARTE DELETE MIKEL

"""
-----------------------------------------------------------------------------
IMPLEMENTACIÓN DEL DELETE 
-----------------------------------------------------------------------------
Referencia: He mirado la documentación de FastAPI sobre "Response Status Code"
y cómo usar el "Dependency Injection" para proteger rutas.
URL: https://fastapi.tiangolo.com/tutorial/response-status-code/

Lógica del algoritmo:
1. Recibo el ID (string) desde la URL.
2. Uso 'require_admin' para que solo el admin pueda borrar. 
   Si entra un 'Moderador' o 'Visor', el sistema le da una patada (403).
3. Busco en la base de datos. Si no está -> 404 (No encontrado).
4. Si está -> sesion.delete() y sesion.commit() para guardar cambios.
5. Devuelvo un 204 (No Content) porque así es el estándar REST cuando borras algo
   y no tienes nada que devolver.
-----------------------------------------------------------------------------
"""

@router.delete(
    "/{id_vuln}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Eliminar vulnerabilidad (Solo Admins)",
    description="Borra una vulnerabilidad. Solo para admins."
)
@limiter.limit("5/minute") # Pongo límite bajito por si acaso
async def borrar_vulnerabilidad(
    request: Request,
    response: Response,
    id_vuln: str,
    sesion: Session = Depends(get_session),
    #Solo pasa el admin
    usuario_actual: UserInfo = Depends(require_admin)
):
    """
    Elimina una vulnerabilidad del sistema.
    **Requiere rol: Administrador**
    """
    # Chivato para la consola
    print(f"El usuario {usuario_actual.username} quiere borrar: {id_vuln}")

    try:
        # Paso 1: Buscar en la tabla
        vuln_encontrada = sesion.exec(
            select(Vulnerability).where(Vulnerability.vuln_id == id_vuln)
        ).first()

        # Paso 2: Si está vacía, es que no existe
        if not vuln_encontrada:
            print(f"No encuentro el ID: {id_vuln}")
            # Lanzo error 404
            raise ResourceNotFoundError(
                detail=f"No encuentro la vulnerabilidad '{id_vuln}'. Revisa si lo has escrito bien.",
                internal_message=f"Fallo al borrar: {id_vuln} no existe en la base de datos"
            )

        # Paso 3: Borrarla
        sesion.delete(vuln_encontrada)
        # Guardo los cambios
        sesion.commit()
        
        print(f"La vulnerabilidad {id_vuln} ha pasado a mejor vida.")
        
        # Devuelvo nada (None) porque es un 204
        return None

    except ResourceNotFoundError:
        raise # Esta la dejo pasar
    except Exception as error_raro:
        # Si pasa algo raro con la base de datos
        print(f"Ha petado algo interno al borrar: {error_raro}")
        raise InternalServerError(
            detail="Algo ha ido mal en el servidor al intentar borrar. Mira los logs a ver qué pasa.",
            internal_message=str(error_raro)
        )

#FIN PARTE DELETE MIKEL

#COMIENZO PARTE POST MIKEL

"""
SOBRE LA DOBLE VALIDACIÓN:
He visto que en 'schemas.py' ya hay alguna validación, pero he decidido
mantener esta validación manual adicional por tres razones de seguridad:

1. DEFENSA EN PROFUNDIDAD: Si alguien modifica el Schema por error o la 
    librería Pydantic tiene un fallo, mi código sigue protegiendo la base de datos.
    
2. ANTI-ReDoS: Las validaciones automáticas suelen usar Regex. Mi validación
    con 'split' y 'isdigit' es inmune a ataques de denegación de servicio por
    expresiones regulares complejas.
    
3. FEEDBACK: Quiero controlar exactamente el mensaje de error 
    para ayudar al usuario, en vez de devolver el error genérico
    de validación de librerías externas.
"""

@router.post(
    "/crear",
    status_code=status.HTTP_201_CREATED,
    summary="Registrar nueva vulnerabilidad",
    description="Crea una vulnerabilidad nueva validando el formato manualmente."
)
@limiter.limit("5/minute")
async def registrar_nueva_vulnerabilidad(
    request: Request,
    response: Response,
    datos_recibidos: VulnerabilityCreateRequest,
    sesion: Session = Depends(get_session),
    usuario_actual: UserInfo = Depends(require_admin) 
):
    """
    Aquí recibo los datos nuevos.
    Uso 'require_admin' porque crear vulnerabilidades es algo sensible.
    Si validamos bien aquí, nos ahorramos problemas en el frontend luego.
    """

    # Debug
    print(f"El admin {usuario_actual.username} intenta crear: {datos_recibidos.vuln_id}")

    """
    No uso Expresiones Regulares porque Chispas comentó
    que pueden ser peligrosas (tema DoS o algo así) y son difíciles de leer.
    Prefiero validar "a mano" partiendo el texto. Es más código pero más seguro
    y lo comprendo mejor.
    Formato esperado: VULN-AAAA-NNN
    """
    
    el_id = datos_recibidos.vuln_id
    es_valido = True
    mensaje_fallo = ""

    # Validación del prefijo
    if not el_id.startswith("VULN-"):
        es_valido = False
        mensaje_fallo = "No empieza por VULN-"
    
    # Validación de estructura
    trozos = el_id.split("-")
    
    if len(trozos) != 3:
        es_valido = False
        mensaje_fallo = "Faltan guiones o sobran cosas. Formato: VULN-AAAA-NUM"
    else:
        # Validación numérica
        anio = trozos[1]
        numero = trozos[2]
        if not anio.isdigit() or not numero.isdigit():
            es_valido = False
            mensaje_fallo = "El año o el número tienen letras y solo quiero números."

    if not es_valido:
        print(f"El ID {el_id} está mal hecho: {mensaje_fallo}")
        raise HTTPException(
            status_code=422,
            detail=f"El formato del ID no me vale. Quiero algo tipo VULN-2024-001. Fallo: {mensaje_fallo}"
        )

    try:
        """
        Antes de guardar, hay que mirar si ya existe.
        Si intento hacer un insert de una clave primaria repetida SQL explota,
        así que mejor lo compruebo yo antes y devuelvo un error 409.
        """
        existe_ya = sesion.exec(
            select(Vulnerability).where(Vulnerability.vuln_id == el_id)
        ).first()

        if existe_ya:
            print(f"Duplicado. El ID {el_id} ya estaba.")
            raise HTTPException(
                status_code=409,
                detail=f"Ese ID ({el_id}) ya existe. Por favor usa otro."
            )

        # Guardar
        nueva_vuln = Vulnerability.model_validate(datos_recibidos)
        
        sesion.add(nueva_vuln)
        sesion.commit()
        sesion.refresh(nueva_vuln)
        
        print(f"Vulnerabilidad creada y guardada: {el_id}")
        
        return nueva_vuln

    except HTTPException:
        raise 
    except Exception as error:
        print(f"Error guardando datos: {error}")
        raise InternalServerError(
            detail="Error interno al guardar. Mira los logs.",
            internal_message=str(error)
        )

# FIN PARTE POST MIKEL