#!/usr/bin/env bash
set -uo pipefail

docker compose stop frontend
if [ "$?" -ne 0 ]; then
  echo "[ERROR] Could not stop the frontend before standalone certificate renewal." >&2
  exit 1
fi

status=0
docker run --rm \
  --user 101:101 \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m,uid=101,gid=101,mode=1770 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -e HOME=/tmp \
  -p 80:8080 \
  -v "$PWD/certbot/conf:/etc/letsencrypt" \
  -v "$PWD/certbot/lib:/var/lib/letsencrypt" \
  -v "$PWD/certbot/log:/var/log/letsencrypt" \
  certbot/certbot:v5.11.0 renew --http-01-port 8080 --quiet || status=$?

if ! docker compose start frontend; then
  echo "[ERROR] Failed to restart the frontend after certificate renewal." >&2
  exit 1
fi

if [ "$status" -ne 0 ]; then
  echo "[ERROR] Certificate renewal failed with status $status." >&2
  exit "$status"
fi
