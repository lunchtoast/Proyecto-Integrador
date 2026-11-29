import os
import re
import time
import json
import socket
import sqlite3
import threading
from collections import defaultdict, deque
from datetime import datetime, timezone
from flask import Flask, jsonify, render_template_string

UDP_HOST = "0.0.0.0"
UDP_PORT = 5514
DB_PATH = "/app/logs/siem_events.db"
# Patrones Regex para sanitización en ingesta de datos o sea prevención de fugas de info en logs
PII_PATTERNS = [
    (re.compile(r"\b[A-Z]{4}\d{6}[HM][A-Z]{5}[0-9A-Z]\d\b"), "[CURP_REDACTED]"),
    (re.compile(r"\b[A-Z&Ñ]{3,4}\d{6}[A-Z0-9]{3}\b"), "[RFC_REDACTED]"),
    (re.compile(r"\b(?:\d[ -]*?){13,18}\b"), "[ACCOUNT_CARD_REDACTED]"),
    (re.compile(r"(?i)(password|passwd|secret|token_secreto|pepper)\s*[:=]\s*[^\s,;\"']+"), r"\1=[SECRET_REDACTED]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL_REDACTED]"),
]

# Parser estándar Syslog RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG
RFC5424_REGEX = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<version>\d+)\s+"
    r"(?P<timestamp>\S+)\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<app_name>\S+)\s+"
    r"(?P<procid>\S+)\s+"
    r"(?P<msgid>\S+)\s+"
    r"(?P<sd>-|\[.*?\])\s*"
    r"(?P<msg>.*)$"
)


# Estructuras en memoria para correlación temporal (ventanas deslizantes)
lock = threading.Lock()
failed_logins = defaultdict(deque)      # actor/ip -> timestamps
record_queries = defaultdict(deque)     # usuario -> timestamps

BRUTE_FORCE_THRESHOLD = 5               # 5 intentos fallidos
BRUTE_FORCE_WINDOW_SEC = 60             # en 60 segundos
MASS_QUERY_THRESHOLD = 10               # 10 consultas de expedientes
MASS_QUERY_WINDOW_SEC = 30              # en 30 segundos


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS syslog_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            received_at TEXT NOT NULL,
            severity INTEGER,
            facility INTEGER,
            timestamp_rfc5424 TEXT,
            hostname TEXT,
            app_name TEXT,
            msgid TEXT,
            structured_data TEXT,
            sanitized_message TEXT NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            severity TEXT NOT NULL,
            actor TEXT NOT NULL,
            description TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def sanitize_text(raw_text: str) -> str:
    cleaned = raw_text
    for pattern, replacement in PII_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned

def parse_rfc5424(raw_message: str) -> dict:
    match = RFC5424_REGEX.match(raw_message.strip())
    if not match:
        return {
            "facility": 1,
            "severity": 6,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "hostname": "unknown",
            "app_name": "unstructured",
            "msgid": "RAW",
            "sd": "-",
            "msg": raw_message.strip(),
        }
    data = match.groupdict()
    pri = int(data["pri"])
    data["facility"] = pri // 8
    data["severity"] = pri % 8
    return data

def extract_actor(sd: str, msg: str) -> str:
    actor_match = re.search(r'(?:user|actor|ip)="?([^"\s\]]+)"?', f"{sd} {msg}")
    return actor_match.group(1) if actor_match else "desconocido"

def save_alert(rule_id: str, severity: str, actor: str, description: str):
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "INSERT INTO security_alerts (created_at, rule_id, severity, actor, description) VALUES (?, ?, ?, ?, ?)",
        (now_iso, rule_id, severity, actor, description),
    )
    conn.commit()
    conn.close()
    print(f"[ALERTA SIEM][{severity}] {rule_id} | Actor: {actor} | {description}")



# Modulo c3 de reglas de correlación
def evaluate_correlation(msgid: str, sd: str, msg: str):
    now = time.time()
    actor = extract_actor(sd, msg)

    with lock:
        # Regla 1 detección de fuerza bruta en autenticación
        if msgid == "AUTH_FAIL":
            dq = failed_logins[actor]
            dq.append(now)
            while dq and (now - dq[0]) > BRUTE_FORCE_WINDOW_SEC:
                dq.popleft()
            if len(dq) >= BRUTE_FORCE_THRESHOLD:
                save_alert(
                    "RULE-001-BRUTE-FORCE",
                    "CRITICAL",
                    actor,
                    f"Detectados {len(dq)} intentos fallidos de inicio de sesion en menos de {BRUTE_FORCE_WINDOW_SEC}s.",
                )
                dq.clear()

        # Regla 2 deteccion de consultas masivas
        elif msgid == "RECORD_ACCESS":
            dq = record_queries[actor]
            dq.append(now)
            while dq and (now - dq[0]) > MASS_QUERY_WINDOW_SEC:
                dq.popleft()
            if len(dq) >= MASS_QUERY_THRESHOLD:
                save_alert(
                    "RULE-002-MASS-QUERY",
                    "HIGH",
                    actor,
                    f"Exfiltracion potencial: {len(dq)} consultas de expedientes financieros en {MASS_QUERY_WINDOW_SEC}s.",
                )
                dq.clear()


def udp_syslog_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((UDP_HOST, UDP_PORT))
    print(f"[SIEM] Escuchando Syslog RFC 5424 en UDP {UDP_HOST}:{UDP_PORT}...")

    while True:
        data, _ = sock.recvfrom(8192)
        raw_msg = data.decode("utf-8", errors="replace")
        # sanitización Regex antes de cualquier almacenamiento
        safe_raw = sanitize_text(raw_msg)
        parsed = parse_rfc5424(safe_raw)

        now_iso = datetime.now(timezone.utc).isoformat()
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute(
            """
            INSERT INTO syslog_events
            (received_at, severity, facility, timestamp_rfc5424, hostname, app_name, msgid, structured_data, sanitized_message)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_iso,
                parsed["severity"],
                parsed["facility"],
                parsed["timestamp"],
                parsed["hostname"],
                parsed["app_name"],
                parsed["msgid"],
                parsed["sd"],
                parsed["msg"],
            ),
        )
        conn.commit()
        conn.close()

        # evaluación de reglas de correlación temporal
        evaluate_correlation(parsed["msgid"], parsed["sd"], parsed["msg"])



DASHBOARD_HTML = """
<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>SIEM Central - Portal Financiero</title>
  <meta http-equiv="refresh" content="5">
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 24px; }
    h1, h2 { color: #38bdf8; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 28px; font-size: 0.9rem; }
    th, td { border: 1px solid #334155; padding: 8px 10px; text-align: left; }
    th { background: #1e293b; }
    .CRITICAL { color: #f87171; font-weight: bold; }
    .HIGH { color: #fb923c; font-weight: bold; }
    code { background: #1e293b; padding: 2px 6px; border-radius: 4px; }
  </style>
</head>
<body>
  <h1>SIEM &amp; Auditoría Syslog RFC 5424</h1>
  <p>Actualización automática cada 5s | Sanitización Regex activa en ingesta</p>

  <h2>Alertas de Correlación Activas ({{ alerts|length }})</h2>
  <table>
    <thead><tr><th>Fecha (UTC)</th><th>Regla</th><th>Severidad</th><th>Actor</th><th>Descripción</th></tr></thead>
    <tbody>
      {% for a in alerts %}
      <tr>
        <td>{{ a[1] }}</td><td><code>{{ a[2] }}</code></td>
        <td class="{{ a[3] }}">{{ a[3] }}</td><td>{{ a[4] }}</td><td>{{ a[5] }}</td>
      </tr>
      {% else %}
      <tr><td colspan="5">Sin alertas disparadas hasta el momento.</td></tr>
      {% endfor %}
    </tbody>
  </table>

  <h2>Últimos Eventos Syslog Sanitizados ({{ events|length }})</h2>
  <table>
    <thead><tr><th>Recibido (UTC)</th><th>App</th><th>MSGID</th><th>Sev</th><th>Structured Data</th><th>Mensaje Sanitizado</th></tr></thead>
    <tbody>
      {% for e in events %}
      <tr>
        <td>{{ e[1] }}</td><td>{{ e[6] }}</td><td><code>{{ e[7] }}</code></td>
        <td>{{ e[2] }}</td><td><code>{{ e[8] }}</code></td><td>{{ e[9] }}</td>
      </tr>
      {% else %}
      <tr><td colspan="6">Esperando tramas Syslog RFC 5424...</td></tr>
      {% endfor %}
    </tbody>
  </table>
</body>
</html>
"""



@app.route("/")
def dashboard():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    alerts = c.execute("SELECT * FROM security_alerts ORDER BY id DESC LIMIT 20").fetchall()
    events = c.execute("SELECT * FROM syslog_events ORDER BY id DESC LIMIT 30").fetchall()
    conn.close()
    return render_template_string(DASHBOARD_HTML, alerts=alerts, events=events)


@app.route("/api/telemetry")
def api_telemetry():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    alerts = c.execute("SELECT id, created_at, rule_id, severity, actor, description FROM security_alerts ORDER BY id DESC LIMIT 20").fetchall()
    events = c.execute("SELECT id, received_at, app_name, msgid, structured_data, sanitized_message FROM syslog_events ORDER BY id DESC LIMIT 30").fetchall()
    conn.close()
    return jsonify({"alerts": alerts, "events": events})


if __name__ == "__main__":
    init_db()
    t = threading.Thread(target=udp_syslog_server, daemon=True)
    t.start()
    app.run(host="0.0.0.0", port=5001)
