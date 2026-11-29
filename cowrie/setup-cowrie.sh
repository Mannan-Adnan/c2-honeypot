#!/usr/bin/env bash
#
# setup-cowrie.sh — install & configure the Cowrie SSH honeypot on Ubuntu 22.04/24.04.
# Run as root:  sudo bash setup-cowrie.sh
#
# ─────────────────────────────────────────────────────────────────────────────
#  !!! BEFORE YOU RUN THIS — MOVE YOUR REAL SSH OFF PORT 22 OR YOU WILL LOCK
#      YOURSELF OUT. Cowrie will take over :22.
#
#      1. edit /etc/ssh/sshd_config      ->  Port 64222
#      2. sudo systemctl restart ssh
#      3. reconnect on the new port:     ssh -p 64222 user@host
#      4. THEN run this script.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

COWRIE_USER=cowrie
COWRIE_HOME=/home/${COWRIE_USER}
COWRIE_DIR=${COWRIE_HOME}/cowrie
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[*] Sanity check: real SSH must NOT be on port 22."
if ss -tlnp 2>/dev/null | grep -qE ':22\s' && ! id "${COWRIE_USER}" &>/dev/null; then
  read -r -p "    Something is already listening on :22. Continue anyway? [y/N] " a
  [[ "${a,,}" == "y" ]] || { echo "Aborting. Move sshd off :22 first."; exit 1; }
fi

echo "[*] Installing dependencies..."
apt-get update -y
apt-get install -y git python3-venv python3-pip python3-dev libssl-dev libffi-dev \
                   build-essential authbind iptables-persistent netcat-openbsd

echo "[*] Creating '${COWRIE_USER}' service account..."
if ! id "${COWRIE_USER}" &>/dev/null; then
  adduser --disabled-password --gecos "" "${COWRIE_USER}"
fi

echo "[*] Cloning Cowrie..."
sudo -u "${COWRIE_USER}" bash <<EOF
set -euo pipefail
cd "${COWRIE_HOME}"
[ -d cowrie ] || git clone https://github.com/cowrie/cowrie
cd cowrie
python3 -m venv cowrie-env
source cowrie-env/bin/activate
pip install --upgrade pip
pip install --upgrade -r requirements.txt
EOF

echo "[*] Installing config + fake credentials..."
install -o "${COWRIE_USER}" -g "${COWRIE_USER}" -m 0644 \
        "${SCRIPT_DIR}/cowrie.cfg"  "${COWRIE_DIR}/etc/cowrie.cfg"
install -o "${COWRIE_USER}" -g "${COWRIE_USER}" -m 0644 \
        "${SCRIPT_DIR}/userdb.txt"  "${COWRIE_DIR}/etc/userdb.txt"

echo "[*] Redirecting inbound :22 -> :2222 (Cowrie listens on 2222 as non-root)..."
iptables -t nat -C PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222 2>/dev/null \
  || iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
# persist the NAT rule across reboots
netfilter-persistent save

echo "[*] Installing systemd service..."
install -m 0644 "${SCRIPT_DIR}/cowrie.service" /etc/systemd/system/cowrie.service
systemctl daemon-reload
systemctl enable --now cowrie.service

sleep 3
echo "[*] Status:"
systemctl --no-pager --full status cowrie.service | head -n 12 || true

cat <<DONE

[✓] Cowrie is up.
    - Attackers hitting  tcp/22  land in the fake shell (Cowrie on :2222).
    - JSON log (Wazuh reads this):  ${COWRIE_DIR}/var/log/cowrie/cowrie.json
    - Text log:                     ${COWRIE_DIR}/var/log/cowrie/cowrie.log

    Smoke test from another host:
        ssh root@<honeypot-ip>            # try password: toor  -> fake shell
        ssh root@<honeypot-ip>            # try password: nope  -> "Permission denied"

    Then confirm the log is growing:
        sudo tail -f ${COWRIE_DIR}/var/log/cowrie/cowrie.json
DONE
