"""
Endpoint para obtener métricas MQTT en tiempo real
"""
from fastapi import APIRouter, Request, Response, Depends
from typing import Dict, Any
import logging

from app.mqtt.client import mqtt_client
from app.middleware import get_current_user, limiter
from app.core.auth.base import UserInfo

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get(
    "/metrics",
    response_model=Dict[str, Any],
    summary="Obtener métricas en tiempo real del simulador MQTT",
    description="Devuelve las últimas métricas de temperatura y RPM recibidas del simulador MQTT"
)
@limiter.limit("60/minute")
async def get_mqtt_metrics(
    request: Request,
    response: Response,
    current_user: UserInfo = Depends(get_current_user)
):
    """
    Obtiene las últimas métricas del simulador MQTT (temperatura y RPM).
    
    **Requiere autenticación**
    **Rate limit: 60 peticiones por minuto**
    
    Retorna:
    - temperature: Temperatura actual en °C
    - rpm: Revoluciones por minuto
    - timestamp: Marca de tiempo de la lectura
    - status: Estado de la conexión MQTT
    """
    try:
        metrics = mqtt_client.get_latest_metrics()
        
        return {
            "success": True,
            "data": {
                "temperature": metrics.get("temperature", 0.0),
                "rpm": metrics.get("rpm", 0.0),
                "timestamp": metrics.get("timestamp"),
                "counter": metrics.get("counter", 0),
                "event": metrics.get("event"),
                "status": metrics.get("status", "disconnected"),
                "received_at": metrics.get("received_at")
            }
        }
        
    except Exception as e:
        logger.error(f"Error obteniendo métricas MQTT: {e}")
        return {
            "success": False,
            "data": {
                "temperature": 0.0,
                "rpm": 0.0,
                "timestamp": None,
                "status": "error",
                "error": str(e)
            }
        }


@router.get(
    "/status",
    summary="Estado de la conexión MQTT",
    description="Verifica el estado de la conexión con el broker MQTT"
)
@limiter.limit("30/minute")
async def get_mqtt_status(
    request: Request,
    response: Response,
    current_user: UserInfo = Depends(get_current_user)
):
    """
    Obtiene el estado de la conexión MQTT.
    
    **Requiere autenticación**
    **Rate limit: 30 peticiones por minuto**
    """
    metrics = mqtt_client.get_latest_metrics()
    
    return {
        "success": True,
        "mqtt_status": metrics.get("status", "unknown"),
        "last_update": metrics.get("received_at"),
        "broker": f"{mqtt_client.mqtt_host}:{mqtt_client.mqtt_port}"
    }