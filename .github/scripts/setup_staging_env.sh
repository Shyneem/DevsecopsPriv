#!/usr/bin/env bash
set -euo pipefail

echo "[+] Preparing ephemeral Staging TLS certificates..."
DB_CERT_DEST="./nginx/db-certs"
export DB_CERT_DIR="$DB_CERT_DEST"
mkdir -p ./nginx/ssl "$DB_CERT_DEST"

run_privileged() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo "$@"
  fi
}

openssl req -x509 -nodes -days 30 -newkey rsa:2048 \
  -keyout ./nginx/ssl/nginx-selfsigned.key \
  -out ./nginx/ssl/nginx-selfsigned.crt \
  -subj "/C=CL/ST=RM/L=Santiago/O=VulnApp-Staging/CN=localhost" 2>/dev/null

cp ./nginx/ssl/nginx-selfsigned.crt "$DB_CERT_DEST/"
cp ./nginx/ssl/nginx-selfsigned.key "$DB_CERT_DEST/"

run_privileged chgrp 101 ./nginx/ssl/nginx-selfsigned.key
chmod 640 ./nginx/ssl/nginx-selfsigned.key
chmod 644 ./nginx/ssl/nginx-selfsigned.crt
run_privileged chown 70:70 "$DB_CERT_DEST/nginx-selfsigned.key" "$DB_CERT_DEST/nginx-selfsigned.crt"
run_privileged chmod 600 "$DB_CERT_DEST/nginx-selfsigned.key"
run_privileged chmod 644 "$DB_CERT_DEST/nginx-selfsigned.crt"

echo "[+] Generating ephemeral Staging .env from runtime secrets (no hardcoded credentials)..."
EPHEMERAL_DB_PASS="$(openssl rand -hex 16)"
EPHEMERAL_JWT_SECRET="$(openssl rand -hex 32)"
EPHEMERAL_FERNET_KEY="$(openssl rand -base64 32 | tr '+/' '-_')"

cat > .env <<EOF
VITE_API_URL=/api
VITE_BASE=/
POSTGRES_DB=vulnerabilidades_staging
POSTGRES_USER=staging_user
POSTGRES_PASSWORD=${EPHEMERAL_DB_PASS}
ENCRYPTION_KEY=${EPHEMERAL_FERNET_KEY}
JWT_SECRET=${EPHEMERAL_JWT_SECRET}
VERIFY_SSL=True
ALLOW_INSECURE_HTTP=False
DOMAINS_ALLOWLIST=localhost,127.0.0.1
EOF

echo "[+] Launching Staging containers via Docker Compose..."
docker compose up -d --build

echo "[+] Waiting for Staging services (db-api, api, frontend) to become ready..."
STAGING_HTTPS_PORT="${FRONTEND_HTTPS_PORT:-8104}"
for attempt in $(seq 1 36); do
  API_HEALTH="$(docker inspect --format='{{if .State.Health}}{{.State.Health.Status}}{{else}}starting{{end}}' api 2>/dev/null || echo 'starting')"
  HTTP_CODE="$(curl -k -s -o /dev/null -w '%{http_code}' "https://localhost:${STAGING_HTTPS_PORT}/" || echo '000')"
  if [ "$API_HEALTH" = "healthy" ] && [ "$HTTP_CODE" = "200" ]; then
    echo "[+] Staging stack is UP and HEALTHY (HTTPS 200 OK on port ${STAGING_HTTPS_PORT}, API healthy) on attempt ${attempt}."
    exit 0
  fi
  sleep 5
done

echo "[ERROR] Staging stack did not become healthy within 180s."
docker compose ps
docker compose logs --tail=80
exit 1
