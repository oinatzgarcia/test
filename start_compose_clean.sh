#!/bin/bash

set -e

SECRET_FILE="/tmp/admin_initial_password.txt"
CONTAINER_NAME="kalimotxo_api"

echo "🔻 Parando y eliminando contenedores + volúmenes..."
docker compose down -v

clear

echo "🏗  Construyendo imágenes..."
docker compose build

echo "🚀 Levantando servicios en segundo plano..."
docker compose up -d

echo "⏳ Esperando a que la API arranque (logs)..."
# Muestra logs de arranque hasta que veamos que está todo listo
docker compose logs -f ${CONTAINER_NAME} &
LOGS_PID=$!

# Espera unos segundos para que init_keycloak cree el archivo
sleep 15

echo
echo "🔍 Intentando leer contraseña inicial del admin dentro del contenedor..."

if docker exec "${CONTAINER_NAME}" test -f "${SECRET_FILE}"; then
    echo "================================================================================"
    echo "🔐 CONTRASEÑA INICIAL DEL ADMINISTRADOR"
    echo "================================================================================"
    docker exec "${CONTAINER_NAME}" bash -c "echo '   Username: admin';
        echo '   Email:    admin@kalimotxo.local';
        echo -n '   Password: '; cat '${SECRET_FILE}';"
    echo
    echo "================================================================================"
    echo "⚠️  GUARDA ESTA CONTRASEÑA - No se volverá a mostrar"
    echo "================================================================================"
    echo

    # Borrar el archivo dentro del contenedor
    docker exec "${CONTAINER_NAME}" rm -f "${SECRET_FILE}"
    echo "✅ El archivo con la contraseña ha sido eliminado del sistema"
else
    echo "❌ No se encontró ${SECRET_FILE} en el contenedor ${CONTAINER_NAME}"
    echo "   - Puede que el usuario admin ya existiera"
    echo "   - O que Keycloak no haya terminado aún de inicializarse"
fi

# Parar el tail de logs si sigue vivo
if ps -p "${LOGS_PID}" > /dev/null 2>&1; then
    kill "${LOGS_PID}" >/dev/null 2>&1 || true
fi
