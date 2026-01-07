"""
Servicio MQTT para recibir y almacenar métricas del motor
"""
import paho.mqtt.client as mqtt
import json
import logging
from typing import Dict, Optional
from datetime import datetime

logger = logging.getLogger(__name__)

class MQTTService:
    def __init__(self, host: str = "kalimotxo_container_mqtt", port: int = 1883):
        self.host = host
        self.port = port
        self.client: Optional[mqtt.Client] = None
        
        # Almacenar últimos datos recibidos
        self.latest_data: Dict = {
            "all": None,
            "temperature": None,
            "rpm": None,
            "status": None,
            "last_update": None
        }
        
        # Historial limitado (últimos 100 registros)
        self.history: list = []
        self.max_history = 100
    
    def on_connect(self, client, userdata, flags, rc):
        """Callback cuando se conecta al broker"""
        if rc == 0:
            logger.info(f"✓ Conectado a MQTT broker {self.host}:{self.port}")
            # Suscribirse a todos los topics del motor
            topics = [
                ("motor/metrics/all", 1),
                ("motor/metrics/temperature", 1),
                ("motor/metrics/rpm", 1),
                ("motor/metrics/status", 0)
            ]
            client.subscribe(topics)
            logger.info(f"✓ Suscrito a topics: {[t[0] for t in topics]}")
        else:
            logger.error(f"✗ Error de conexión MQTT: código {rc}")
    
    def on_disconnect(self, client, userdata, rc):
        """Callback cuando se desconecta"""
        if rc != 0:
            logger.warning(f"⚠ Desconexión inesperada de MQTT: código {rc}")
    
    def on_message(self, client, userdata, msg):
        """Callback cuando llega un mensaje"""
        try:
            payload = json.loads(msg.payload.decode())
            topic = msg.topic
            
            # Actualizar timestamp
            self.latest_data["last_update"] = datetime.now().isoformat()
            
            # Almacenar según el topic
            if topic == "motor/metrics/all":
                self.latest_data["all"] = payload
                # Agregar al historial
                self.history.append({
                    "timestamp": payload.get("timestamp"),
                    "data": payload
                })
                # Mantener solo últimos registros
                if len(self.history) > self.max_history:
                    self.history.pop(0)
                    
            elif topic == "motor/metrics/temperature":
                self.latest_data["temperature"] = payload
                
            elif topic == "motor/metrics/rpm":
                self.latest_data["rpm"] = payload
                
            elif topic == "motor/metrics/status":
                self.latest_data["status"] = payload
            
            logger.debug(f"📨 Mensaje recibido de {topic}: {payload}")
            
        except json.JSONDecodeError as e:
            logger.error(f"Error decodificando JSON de {msg.topic}: {e}")
        except Exception as e:
            logger.error(f"Error procesando mensaje MQTT: {e}")
    
    def start(self):
        """Iniciar cliente MQTT en background"""
        try:
            client_id = f"fastapi_backend_{datetime.now().timestamp()}"
            self.client = mqtt.Client(client_id=client_id)
            self.client.on_connect = self.on_connect
            self.client.on_disconnect = self.on_disconnect
            self.client.on_message = self.on_message
            
            logger.info(f"Conectando a broker MQTT {self.host}:{self.port}...")
            self.client.connect(self.host, self.port, 60)
            self.client.loop_start()  # Ejecutar en background thread
            logger.info("✓ Cliente MQTT iniciado en background")
            
        except Exception as e:
            logger.error(f"✗ Error iniciando cliente MQTT: {e}")
            raise
    
    def stop(self):
        """Detener cliente MQTT"""
        if self.client:
            self.client.loop_stop()
            self.client.disconnect()
            logger.info("✓ Cliente MQTT detenido")
    
    def get_latest_metrics(self) -> Dict:
        """Obtener últimas métricas completas"""
        return self.latest_data.get("all") or {}
    
    def get_temperature(self) -> Dict:
        """Obtener última temperatura"""
        return self.latest_data.get("temperature") or {}
    
    def get_rpm(self) -> Dict:
        """Obtener últimas RPM"""
        return self.latest_data.get("rpm") or {}
    
    def get_status(self) -> Dict:
        """Obtener último estado"""
        return self.latest_data.get("status") or {}
    
    def get_history(self, limit: int = 50) -> list:
        """Obtener historial de métricas"""
        return self.history[-limit:]
    
    def get_all_data(self) -> Dict:
        """Obtener todos los datos disponibles"""
        return {
            "latest": self.latest_data,
            "history_count": len(self.history)
        }

# Instancia global del servicio
mqtt_service = MQTTService()
