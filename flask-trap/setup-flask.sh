#!/usr/bin/env bash
#
# setup-flask.sh — install & run the Flask C2 decoy on Ubuntu 22.04/24.04.
# Run as root:  sudo bash setup-flask.sh
set -euo pipefail

APP_USER=flaskhp
APP_DIR=/opt/flask-honeypot
LOG_DIR=/var/log/flask-honeypot
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[*] Installing dependencies..."
apt-get update -y
apt-get install -y python3-venv python3-pip

echo "[*] Creating '${APP_USER}' service account..."
id "${APP_USER}" &>/dev/null || adduser --system --group --no-create-home "${APP_USER}"

echo "[*] Deploying app to ${APP_DIR}..."
mkdir -p "${APP_DIR}/templates"
install -m 0644 "${SCRIPT_DIR}/app.py"               "${APP_DIR}/app.py"
install -m 0644 "${SCRIPT_DIR}/requirements.txt"     "${APP_DIR}/requirements.txt"
install -m 0644 "${SCRIPT_DIR}/templates/login.html"   "${APP_DIR}/templates/login.html"
install -m 0644 "${SCRIPT_DIR}/templates/devices.html" "${APP_DIR}/templates/devices.html"

echo "[*] Building virtualenv..."
python3 -m venv "${APP_DIR}/venv"
"${APP_DIR}/venv/bin/pip" install --upgrade pip
"${APP_DIR}/venv/bin/pip" install -r "${APP_DIR}/requirements.txt"

echo "[*] Preparing log directory (agent reads ${LOG_DIR}/honeypot.log)..."
mkdir -p "${LOG_DIR}"
touch "${LOG_DIR}/honeypot.log"
chown -R "${APP_USER}:${APP_USER}" "${LOG_DIR}" "${APP_DIR}"
# Wazuh agent runs as root/wazuh and will still be able to read it; keep it group-readable.
chmod 0644 "${LOG_DIR}/honeypot.log"

echo "[*] Installing systemd service..."
install -m 0644 "${SCRIPT_DIR}/flask-honeypot.service" /etc/systemd/system/flask-honeypot.service
systemctl daemon-reload
systemctl enable --now flask-honeypot.service

sleep 2
echo "[*] Status:"
systemctl --no-pager --full status flask-honeypot.service | head -n 12 || true

cat <<DONE

[✓] Flask C2 decoy is up on :8080.
    - Panel:   http://<honeypot-ip>:8080/         (login page)
    - Decoy creds (web):  admin / c2-admin-2024   -> rule 100204 fires
    - Log (Wazuh reads this):  ${LOG_DIR}/honeypot.log

    Smoke tests from another host:
        curl -s http://<ip>:8080/                               # -> flask.scan
        curl -s http://<ip>:8080/.env                           # -> flask.scan
        curl -s -X POST http://<ip>:8080/push \\
             -H 'Content-Type: application/json' \\
             -d '{"target":"all","cmd":"id;uname -a"}'          # -> flask.push  (MONEY SHOT)

    Then watch it land:
        sudo tail -f ${LOG_DIR}/honeypot.log

    !! Open the firewall:  sudo ufw allow 8080/tcp   (and 22/tcp for Cowrie)
DONE
