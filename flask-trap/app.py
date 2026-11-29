#!/usr/bin/env python3
"""
C2 decoy — a fake "Device Management Console" that looks like the real C2's admin
panel. It serves a login page and a /devices view, and exposes the juicy /push
command endpoint. Every interaction is written as one JSON object per line to a log
that Wazuh ingests (log_format json).

Design goals:
  * Look convincing enough that a scanner/attacker keeps poking.
  * Never actually do anything — all "devices" and "push" results are fake.
  * Log EVERYTHING: source IP, User-Agent, method, path, headers, body, creds tried.

Event ids emitted (matched by Wazuh rules 100200-100205):
    flask.scan            GET/other probe of the panel or an unknown path
    flask.login.failed    wrong admin creds
    flask.login.success   DECOY admin creds used  -> "they think they're in"
    flask.push            POST /push from a NON-whitelisted IP  -> THE MONEY SHOT
    flask.push.authorized POST /push from a whitelisted admin IP (benign, low noise)

Config via environment variables (see flask-honeypot.service):
    HP_LOG_FILE     default /var/log/flask-honeypot/honeypot.log
    HP_WHITELIST    comma-separated admin IPs allowed to use /push (default empty)
    HP_DECOY_USER   decoy admin username (default "admin")
    HP_DECOY_PASS   decoy admin password (default "c2-admin-2024")
    HP_SECRET       Flask session secret (default random per boot)
    HP_TRUST_XFF    "1" to trust X-Forwarded-For (only if behind a known proxy/LB)
"""
import json
import os
import secrets
import threading
from datetime import datetime, timezone

from flask import (
    Flask, request, render_template, redirect, url_for, session, jsonify
)

# ─── config ──────────────────────────────────────────────────────────────────
LOG_FILE   = os.environ.get("HP_LOG_FILE", "/var/log/flask-honeypot/honeypot.log")
WHITELIST  = {ip.strip() for ip in os.environ.get("HP_WHITELIST", "").split(",") if ip.strip()}
DECOY_USER = os.environ.get("HP_DECOY_USER", "admin")
DECOY_PASS = os.environ.get("HP_DECOY_PASS", "c2-admin-2024")
TRUST_XFF  = os.environ.get("HP_TRUST_XFF", "0") == "1"
MAX_BODY   = 8192  # cap logged body/headers so a huge POST can't blow up the log

app = Flask(__name__)
app.secret_key = os.environ.get("HP_SECRET", secrets.token_hex(32))

_log_lock = threading.Lock()


# ─── logging ─────────────────────────────────────────────────────────────────
def client_ip() -> str:
    """Best-effort source IP. X-Forwarded-For is attacker-controllable, so only
    trust it when we know a proxy sits in front (HP_TRUST_XFF=1)."""
    if TRUST_XFF:
        xff = request.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[0].strip()
    return request.remote_addr or "-"


def log_event(eventid: str, **extra) -> None:
    """Append one JSON line. Keys are flat so Wazuh's JSON decoder exposes them
    as dynamic fields (eventid, src_ip, user_agent, ...)."""
    entry = {
        "timestamp":   datetime.now(timezone.utc).isoformat(),
        "eventid":     eventid,
        "src_ip":      client_ip(),
        "http_method": request.method,
        "path":        request.full_path.rstrip("?") if request.query_string else request.path,
        "user_agent":  request.headers.get("User-Agent", "-"),
        "referer":     request.headers.get("Referer", "-"),
        "headers":     {k: v[:1024] for k, v in request.headers.items()},
    }
    entry.update(extra)
    line = json.dumps(entry, ensure_ascii=False, default=str)
    with _log_lock:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def grab_body() -> str:
    try:
        return request.get_data(as_text=True)[:MAX_BODY]
    except Exception:
        return "<unreadable>"


# ─── fake data (looks like the real C2's fleet) ──────────────────────────────
FAKE_DEVICES = [
    {"id": "dev-0001", "name": "edge-gw-ams-1",  "ip": "10.14.2.11",  "status": "online",  "last_seen": "12s ago"},
    {"id": "dev-0002", "name": "edge-gw-fra-2",  "ip": "10.14.2.12",  "status": "online",  "last_seen": "4s ago"},
    {"id": "dev-0003", "name": "relay-nyc-1",    "ip": "10.22.9.4",   "status": "online",  "last_seen": "1s ago"},
    {"id": "dev-0004", "name": "relay-sgp-1",    "ip": "10.31.7.8",   "status": "offline", "last_seen": "6h ago"},
    {"id": "dev-0005", "name": "beacon-lab-07",  "ip": "10.88.0.47",  "status": "online",  "last_seen": "31s ago"},
]


# ─── routes ──────────────────────────────────────────────────────────────────
@app.route("/", methods=["GET"])
def index():
    # Every visit to the panel root is recon on a box that should have no visitors.
    log_event("flask.scan", note="panel root")
    return render_template("login.html", error=None)


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    if username == DECOY_USER and password == DECOY_PASS:
        session["auth"] = True
        log_event("flask.login.success", username=username, password=password)
        return redirect(url_for("devices"))
    log_event("flask.login.failed", username=username, password=password)
    return render_template("login.html", error="Invalid credentials"), 401


@app.route("/devices", methods=["GET"])
def devices():
    if not session.get("auth"):
        # unauthenticated hit on the inner page = someone forcing their way in
        log_event("flask.scan", note="unauthenticated /devices")
        return redirect(url_for("index"))
    log_event("flask.devices.view")
    return render_template("devices.html", devices=FAKE_DEVICES, push_token="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.FAKE.decoy")


@app.route("/push", methods=["POST"])
def push():
    """The trap. A real C2 would accept a command/payload here and relay it to a
    device. We accept it, log it in full, and return a convincing fake success so
    the attacker keeps interacting (and keeps revealing tooling)."""
    ip = client_ip()
    body = grab_body()
    try:
        parsed = request.get_json(force=True, silent=True)
    except Exception:
        parsed = None

    if ip in WHITELIST:
        # benign: your own tooling checking the decoy is alive
        log_event("flask.push.authorized", body=body)
    else:
        # >>> MONEY SHOT <<< someone who is NOT us just tried to drive the C2.
        log_event(
            "flask.push",
            body=body,
            json_body=parsed,
            content_type=request.headers.get("Content-Type", "-"),
            auth_header=request.headers.get("Authorization", "-"),
        )

    # Fake "accepted" response — mimics a C2 queueing a command.
    return jsonify({
        "status": "queued",
        "job_id": secrets.token_hex(8),
        "targets": len([d for d in FAKE_DEVICES if d["status"] == "online"]),
        "message": "command dispatched to online devices",
    }), 202


@app.route("/push", methods=["GET"])
def push_probe():
    log_event("flask.scan", note="GET /push probe")
    return jsonify({"error": "method not allowed", "hint": "POST a command payload"}), 405


# Catch-all: any other path a scanner tries (/admin, /.env, /api, /wp-login...).
@app.route("/<path:unknown>", methods=["GET", "POST", "PUT", "HEAD", "OPTIONS"])
def catch_all(unknown):
    log_event("flask.scan", note="unknown path", body=grab_body() if request.method in ("POST", "PUT") else "-")
    return jsonify({"error": "not found"}), 404


@app.after_request
def c2_headers(resp):
    # Make the server fingerprint look like a bespoke C2 app, not stock Flask.
    resp.headers["Server"] = "nginx/1.24.0"
    resp.headers["X-Powered-By"] = "DeviceControl/2.3"
    return resp


if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    # Dev only. In production this runs behind gunicorn (see flask-honeypot.service).
    app.run(host="0.0.0.0", port=8080)
