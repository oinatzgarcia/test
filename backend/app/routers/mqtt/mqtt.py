"""
Endpoints para acceder a datos del simulador MQTT
"""
from fastapi import APIRouter, HTTPException, Query
from typing import Dict, List, Optional
from app.core.mqtt_service import mqtt_service

router = APIRouter(prefix="/mqtt", tags=["MQTT Metrics"])

@router.get("/metrics/latest", response_model=Dict)
async def get_latest_metrics():
    """
    Obtener las últimas métricas completas del motor
    
    Returns:
        Dict con temperatura, RPM, timestamp, etc.
    """
    data = mqtt_service.get_latest_metrics()
    
    if not data:
        raise HTTPException(
            status_code=404,
            detail="No hay datos disponibles. Verifica que el simulador MQTT esté ejecutándose."
        )
    
    return {
        "success": True,
        "data": data,
        "last_update": mqtt_service.latest_data.get("last_update")
    }

@router.get("/metrics/temperature", response_model=Dict)
async def get_temperature():
    """
    Obtener solo la temperatura actual del motor
    """
    data = mqtt_service.get_temperature()
    
    if not data:
        raise HTTPException(status_code=404, detail="Datos de temperatura no disponibles")
    
    return {
        "success": True,
        "data": data,
        "last_update": mqtt_service.latest_data.get("last_update")
    }

@router.get("/metrics/rpm", response_model=Dict)
async def get_rpm():
    """
    Obtener solo las RPM actuales del motor
    """
    data = mqtt_service.get_rpm()
    
    if not data:
        raise HTTPException(status_code=404, detail="Datos de RPM no disponibles")
    
    return {
        "success": True,
        "data": data,
        "last_update": mqtt_service.latest_data.get("last_update")
    }

@router.get("/metrics/status", response_model=Dict)
async def get_status():
    """
    Obtener el estado actual del motor
    """
    data = mqtt_service.get_status()
    
    if not data:
        raise HTTPException(status_code=404, detail="Estado del motor no disponible")
    
    return {
        "success": True,
        "data": data,
        "last_update": mqtt_service.latest_data.get("last_update")
    }

@router.get("/metrics/history", response_model=Dict)
async def get_history(
    limit: int = Query(default=50, ge=1, le=100, description="Número de registros históricos")
):
    """
    Obtener historial de métricas
    
    Args:
        limit: Número máximo de registros a devolver (1-100)
    """
    history = mqtt_service.get_history(limit=limit)
    
    return {
        "success": True,
        "count": len(history),
        "data": history
    }

@router.get("/metrics/all", response_model=Dict)
async def get_all_data():
    """
    Obtener todos los datos disponibles (latest + historial)
    """
    data = mqtt_service.get_all_data()
    
    return {
        "success": True,
        "data": data
    }

@router.get("/health", response_model=Dict)
async def mqtt_health():
    """
    Verificar salud de la conexión MQTT
    """
    is_connected = mqtt_service.client and mqtt_service.client.is_connected()
    has_data = mqtt_service.latest_data.get("all") is not None
    
    return {
        "mqtt_connected": is_connected,
        "data_available": has_data,
        "last_update": mqtt_service.latest_data.get("last_update"),
        "history_size": len(mqtt_service.history)
    }
