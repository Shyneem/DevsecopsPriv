#!/usr/bin/env bash
set -euo pipefail

echo "[+] Preparing ephemeral Staging TLS certificates..."
mkdir -p ./nginx/ssl "$HOME/certs_db"

openssl req -x509 -nodes -days 30 -newkey rsa:2048 \
  -keyout ./nginx/ssl/nginx-selfsigned.key \
  -out ./nginx/ssl/nginx-selfsigned.crt \
  -subj "/C=CL/ST=RM/L=Santiago/O=VulnApp-Staging/CN=localhost" 2>/dev/null

cp ./nginx/ssl/nginx-selfsigned.crt "$HOME/certs_db/nginx-selfsigned.crt"
cp ./nginx/ssl/nginx-selfsigned.key "$HOME/certs_db/nginx-selfsigned.key"

sudo chown 70:70 "$HOME/certs_db/nginx-selfsigned.key" "$HOME/certs_db/nginx-selfsigned.crt" 2>/dev/null || \
  docker run --rm -v "$HOME/certs_db:/certs" alpine chown -R 70:70 /certs
sudo chmod 600 "$HOME/certs_db/nginx-selfsigned.key" 2>/dev/null || \
  docker run --rm -v "$HOME/certs_db:/certs" alpine chmod 600 /certs/nginx-selfsigned.key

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
for attempt in $(seq 1 36); do
  API_HEALTH="$(docker inspect --format='{{if .State.Health}}{{.State.Health.Status}}{{else}}starting{{end}}' api 2>/dev/null || echo 'starting')"
  HTTP_CODE="$(curl -k -s -o /dev/null -w '%{http_code}' https://localhost/ || echo '000')"
  if [ "$API_HEALTH" = "healthy" ] && [ "$HTTP_CODE" = "200" ]; then
    echo "[+] Staging stack is UP and HEALTHY (HTTPS 200 OK, API healthy) on attempt ${attempt}."
    exit 0
  fi
  sleep 5
done

echo "[ERROR] Staging stack did not become healthy within 180s."
docker compose ps
docker compose logs --tail=80
exit 1
