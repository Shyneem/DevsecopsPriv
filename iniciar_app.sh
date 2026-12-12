#!/bin/bash

# ==========================================
# Variables para la gestión segura del Cronjob
# ==========================================
PROJECT_DIR=$(pwd)
CRON_MARKER="# VULN_APP_CERTBOT_RENEWAL"
DB_CERT_DEST="./nginx/db-certs"
export DB_CERT_DIR="$DB_CERT_DEST"
CRON_CMD="0 3 * * * cd \"$PROJECT_DIR\" && bash ./prod_config/renew_certificates.sh"

run_privileged() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    else
        sudo "$@"
    fi
}

echo "================================================="
echo "   Selector de Entorno: Autofirmado vs Let's Encrypt"
echo "================================================="
echo "1) Sin Dominio (Certificados Autofirmados / Local)"
echo "2) Con Dominio (Certificados Let's Encrypt / Prod)"
echo "================================================="
read -p "Selecciona una opción (1 o 2): " OPCION

if [ "$OPCION" == "1" ]; then
    echo -e "\n[+] Deteniendo contenedores y limpiando certificados anteriores..."
    docker compose down 2>/dev/null
    rm -rf ./certbot ./nginx/ssl

    echo "[+] Configurando entorno SIN dominio..."
    cp prod_config/docker-compose.nodomain.yml docker-compose.yml
    cp prod_config/nginx.nodomain.conf frontend/nginx.conf

    echo "[+] Generando certificados autofirmados locales..."
    mkdir -p ./nginx/ssl
    openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
        -keyout ./nginx/ssl/nginx-selfsigned.key \
        -out ./nginx/ssl/nginx-selfsigned.crt \
        -subj "/C=CL/ST=RM/L=Santiago/O=Desarrollo/CN=localhost" 2>/dev/null

    run_privileged chgrp 101 ./nginx/ssl/nginx-selfsigned.key || exit 1
    chmod 640 ./nginx/ssl/nginx-selfsigned.key
    chmod 644 ./nginx/ssl/nginx-selfsigned.crt

    # --- NUEVA LÓGICA: PERMISOS SEGUROS PARA DB (INICIO) ---
    echo "[+] Configurando permisos seguros para Base de Datos..."
    mkdir -p "$DB_CERT_DEST"
    cp ./nginx/ssl/nginx-selfsigned.crt "$DB_CERT_DEST/"
    cp ./nginx/ssl/nginx-selfsigned.key "$DB_CERT_DEST/"
    
    run_privileged chown 70:70 "$DB_CERT_DEST/nginx-selfsigned.key" "$DB_CERT_DEST/nginx-selfsigned.crt" || exit 1
    run_privileged chmod 600 "$DB_CERT_DEST/nginx-selfsigned.key" || exit 1
    run_privileged chmod 644 "$DB_CERT_DEST/nginx-selfsigned.crt" || exit 1
    echo "[+] Certificados de base de datos configurados con permisos restrictivos."
    # --- NUEVA LÓGICA: PERMISOS SEGUROS PARA DB (FIN) ---

    # --- LÓGICA DE CRON: ELIMINACIÓN SEGURA ---
    if crontab -l 2>/dev/null | grep -q "$CRON_MARKER"; then
        echo "[+] Eliminando tarea de renovación automática (Cronjob)..."
        crontab -l 2>/dev/null | grep -v "$CRON_MARKER" | crontab -
    fi

    echo "[+] Levantando contenedores..."
    docker compose up -d --build

elif [ "$OPCION" == "2" ]; then
    echo -e "\n[+] Configurando entorno CON dominio..."
    read -p "Ingresa tu dominio (ej: midominio.cl): " DOMINIO
    read -p "Ingresa tu correo (para avisos de expiración de Let's Encrypt): " EMAIL

    echo "[+] Deteniendo contenedores y limpiando certificados anteriores..."
    docker compose down 2>/dev/null
    rm -rf ./certbot ./nginx/ssl

    echo "[+] Aplicando configuraciones de red..."
    cp prod_config/docker-compose.domain.yml docker-compose.yml
    cp prod_config/nginx.domain.conf frontend/nginx.conf

    sed -i "s/{{DOMAIN}}/$DOMINIO/g" frontend/nginx.conf

    mkdir -p ./certbot/conf ./certbot/www ./certbot/lib ./certbot/log
    run_privileged chown -R 101:101 ./certbot || exit 1

    echo "[+] Solicitando certificado oficial a Let's Encrypt para $DOMINIO..."
    
    if docker run --rm \
        --user 101:101 \
        --read-only \
        --tmpfs /tmp:rw,noexec,nosuid,size=64m,uid=101,gid=101,mode=1770 \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        -e HOME=/tmp \
        -p 80:8080 \
        -v "$(pwd)/certbot/conf:/etc/letsencrypt" \
        -v "$(pwd)/certbot/lib:/var/lib/letsencrypt" \
        -v "$(pwd)/certbot/log:/var/log/letsencrypt" \
        certbot/certbot:v5.11.0 certonly --standalone --http-01-port 8080 \
        -d "$DOMINIO" \
        --non-interactive \
        --agree-tos \
        -m "$EMAIL"; then
        
        echo -e "\n[+] Certificados obtenidos correctamente. Levantando la aplicación..."
        docker compose up -d --build

        # --- LÓGICA DE CRON: INSERCIÓN SEGURA ---
        echo "[+] Configurando tarea de renovación automática (Cronjob)..."
        # 1. Borramos si ya existía para no duplicar
        if crontab -l 2>/dev/null | grep -q "$CRON_MARKER"; then
            crontab -l 2>/dev/null | grep -v "$CRON_MARKER" | crontab -
        fi
        # 2. Agregamos el nuevo cronjob con el marcador
        (crontab -l 2>/dev/null; echo "$CRON_CMD $CRON_MARKER") | crontab -
        echo "[+] Cronjob instalado. Tu certificado se renovará automáticamente."
    else
        echo -e "\n[ERROR] Certbot falló en la obtención del certificado."
        echo "Verifica que los puertos 80 y 443 estén libres y que el dominio apunte a tu IP."
        exit 1
    fi

else
    echo "Opción inválida. Abortando."
    exit 1
fi

echo -e "\n================================================="
echo "¡Cambio de entorno completado con éxito!"
echo "================================================="
