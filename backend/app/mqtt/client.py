"""
Cliente MQTT para recibir métricas del simulador de Raspberry Pi
"""
import paho.mqtt.client as mqtt
import json
import logging
from typing import Optional, Dict, Any
from datetime import datetime
import threading

logger = logging.getLogger(__name__)


class MQTTClient:
    """Cliente MQTT singleton para recibir datos del simulador"""
    
    _instance = None
    _lock = threading.Lock()
    
    def __new__(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if not hasattr(self, 'initialized'):
            self.mqtt_host = "kalimotxo_container_mqtt"
            self.mqtt_port = 1883
            self.client = None
            self.latest_metrics: Dict[str, Any] = {
                "temperature": 0.0,
                "rpm": 0.0,
                "timestamp": None,
                "counter": 0,
                "event": None,
                "status": "disconnected"
            }
            self.initialized = False
    
    def on_connect(self, client, userdata, flags, rc):
        """Callback cuando se conecta al broker"""
        if rc == 0:
            logger.info(f"✅ Conectado al broker MQTT en {self.mqtt_host}:{self.mqtt_port}")
            # Suscribirse a todos los topics del motor
            client.subscribe("motor/metrics/#")
            self.latest_metrics["status"] = "connected"
        else:
            logger.error(f"❌ Error de conexión MQTT: código {rc}")
            self.latest_metrics["status"] = "error"
    
    def on_disconnect(self, client, userdata, rc):
        """Callback cuando se desconecta del broker"""
        if rc != 0:
            logger.warning(f"⚠️ Desconectado del broker MQTT (código {rc})")
        self.latest_metrics["status"] = "disconnected"
    
    def on_message(self, client, userdata, msg):
        """Callback cuando llega un mensaje MQTT"""
        try:
            topic = msg.topic
            payload = json.loads(msg.payload.decode())
            
            # Actualizar métricas según el topic
            if topic == "motor/metrics/all":
                self.latest_metrics.update({
                    "temperature": payload.get("temperature", 0.0),
                    "rpm": payload.get("rpm", 0.0),
                    "timestamp": payload.get("timestamp"),
                    "counter": payload.get("counter", 0),
                    "event": payload.get("event"),
                    "received_at": datetime.utcnow().isoformat()
                })
                logger.debug(f"📊 Métricas actualizadas: Temp={payload.get('temperature')}°C, RPM={payload.get('rpm')}")
            
            elif topic == "motor/metrics/temperature":
                self.latest_metrics["temperature"] = payload.get("temp", 0.0)
            
            elif topic == "motor/metrics/rpm":
                self.latest_metrics["rpm"] = payload.get("rpm", 0.0)
            
            elif topic == "motor/metrics/status":
                self.latest_metrics["motor_status"] = payload.get("status", "unknown")
                
        except Exception as e:
            logger.error(f"❌ Error procesando mensaje MQTT: {e}")
    
    def connect(self):
        """Conectar al broker MQTT"""
        if self.initialized:
            logger.info("Cliente MQTT ya está inicializado")
            return
        
        try:
            # Crear cliente MQTT
            self.client = mqtt.Client(client_id="kalimotxo_api_subscriber")
            self.client.on_connect = self.on_connect
            self.client.on_disconnect = self.on_disconnect
            self.client.on_message = self.on_message
            
            # Conectar al broker
            logger.info(f"🔌 Conectando a broker MQTT: {self.mqtt_host}:{self.mqtt_port}")
            self.client.connect(self.mqtt_host, self.mqtt_port, 60)
            
            # Iniciar loop en segundo plano
            self.client.loop_start()
            self.initialized = True
            
            logger.info("✅ Cliente MQTT iniciado correctamente")
            
        except Exception as e:
            logger.error(f"❌ Error al conectar con MQTT: {e}")
            self.latest_metrics["status"] = "error"
    
    def disconnect(self):
        """Desconectar del broker MQTT"""
        if self.client:
            self.client.loop_stop()
            self.client.disconnect()
            self.initialized = False
            logger.info("🔌 Cliente MQTT desconectado")
    
    def get_latest_metrics(self) -> Dict[str, Any]:
        """Obtener las últimas métricas recibidas"""
        return self.latest_metrics.copy()


# Instancia global
mqtt_client = MQTTClient()