import os
import re
import socket
import sqlite3
import threading
from collections import defaultdict, deque
from datetime import datetime, timezone
from flask import Flask, jsonify, render_template_string

app = Flask(__name__)

RUTA_BD = "/app/data/siem_auditoria.db"
PUERTO_UDP = int(os.getenv("SIEM_PORT", "5514"))
PUERTO_WEB = int(os.getenv("SIEM_WEB_PORT", "5001"))

# Parametros de correlacion temporal, o sea las reglas de correlacion
VENTANA_FUERZA_BRUTA_SEG = 60
UMBRAL_FUERZA_BRUTA = 5

VENTANA_EXFILTRACION_SEG = 30
UMBRAL_CONSULTA_EXPEDIENTES = 4

intentos_fallidos = defaultdict(deque)
consultas_expedientes = defaultdict(deque)
bloqueo_memoria = threading.Lock()

PATRONES_PII = [
    (re.compile(r"\b[A-Z]{4}\d{6}[HM][A-Z]{5}[0-9A-Z]\d\b", re.IGNORECASE), "[CURP-REDACTED]"),
    (re.compile(r"\b[A-Z&Ñ]{3,4}\d{6}[0-9A-Z]{3}\b", re.IGNORECASE), "[RFC-REDACTED]"),
    (re.compile(r"\b(?:\d[ -]*?){13,18}\b"), "[CARD-REDACTED]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL-REDACTED]"),
]


# funcion que elimina o enmascara identificadores personales antes de almacenarlos en los logs
def sanitizar_pii(texto: str) -> str:
    resultado = texto
    for patron, reemplazo in PATRONES_PII:
        resultado = patron.sub(reemplazo, resultado)
    return resultado


# para abrir una conexion en la base de datos sqlite del SIEM
def obtener_conexion_bd():
    os.makedirs(os.path.dirname(RUTA_BD), exist_ok=True)
    return sqlite3.connect(RUTA_BD)


# para inicializar las tablas de eventos Syslog y alertas de seguridad
def inicializar_bd():
    conexion = obtener_conexion_bd()
    conexion.execute("""
        CREATE TABLE IF NOT EXISTS eventos_syslog (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recibido_en TEXT NOT NULL,
            origen_ip TEXT NOT NULL,
            severidad INTEGER NOT NULL,
            id_mensaje TEXT NOT NULL,
            mensaje_sanitizado TEXT NOT NULL
        )
    """)
    conexion.execute("""
        CREATE TABLE IF NOT EXISTS alertas_seguridad (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            generada_en TEXT NOT NULL,
            tipo_alerta TEXT NOT NULL,
            severidad TEXT NOT NULL,
            origen TEXT NOT NULL,
            descripcion TEXT NOT NULL
        )
    """)
    conexion.commit()
    conexion.close()


# Registrar una alerta de seguridad en sqlite e imprimirla en consola
def registrar_alerta(tipo_alerta: str, severidad: str, origen: str, descripcion: str):
    ahora = datetime.now(timezone.utc).isoformat()
    conexion = obtener_conexion_bd()
    conexion.execute(
        "INSERT INTO alertas_seguridad (generada_en, tipo_alerta, severidad, origen, descripcion) VALUES (?, ?, ?, ?, ?)",
        (ahora, tipo_alerta, severidad, origen, descripcion),
    )
    conexion.commit()
    conexion.close()
    print(f"[SIEM-ALERTA][{severidad}] {tipo_alerta} desde {origen}: {descripcion}", flush=True)


# funcion que analiza cada evento recibido en busca de fuerza bruta, exfiltracion o manipulacion
def evaluar_reglas_deteccion(origen_ip: str, id_mensaje: str, mensaje: str):
    ahora_ts = datetime.now(timezone.utc).timestamp()

    # Regla 1: correlacion de fuerza bruta (>= 5 fallos de login en <= 60s)
    if "LOGIN_FAIL" in id_mensaje or "AUTH_FAIL" in id_mensaje:
        with bloqueo_memoria:
            cola = intentos_fallidos[origen_ip]
            cola.append(ahora_ts)
            while cola and (ahora_ts - cola[0]) > VENTANA_FUERZA_BRUTA_SEG:
                cola.popleft()
            if len(cola) >= UMBRAL_FUERZA_BRUTA:
                registrar_alerta(
                    "FUERZA_BRUTA_DETECTADA",
                    "ALTA",
                    origen_ip,
                    f"Correlacion temporal: {len(cola)} intentos fallidos de autenticacion en menos de {VENTANA_FUERZA_BRUTA_SEG}s.",
                )
                cola.clear()

    # Regla 2: correlacion de exfiltracion masiva (>= 4 consultas de expedientes PII en <= 30s)
    if "PII_DETOKENIZED" in id_mensaje or "EXPEDIENTE_CONSULTADO" in id_mensaje:
        with bloqueo_memoria:
            cola_pii = consultas_expedientes[origen_ip]
            cola_pii.append(ahora_ts)
            while cola_pii and (ahora_ts - cola_pii[0]) > VENTANA_EXFILTRACION_SEG:
                cola_pii.popleft()
            if len(cola_pii) >= UMBRAL_CONSULTA_EXPEDIENTES:
                registrar_alerta(
                    "EXFILTRACION_MASIVA_EXPEDIENTES",
                    "CRITICA",
                    origen_ip,
                    f"Correlacion temporal: {len(cola_pii)} expedientes PII destokenizados en menos de {VENTANA_EXFILTRACION_SEG}s.",
                )
                cola_pii.clear()

    # Regla 3 acceso no autorizado directo a boveda o alteracion de auditoria
    if "VAULT_AUTH_FAIL" in id_mensaje or "AUDIT_TAMPER" in id_mensaje:
        registrar_alerta(
            "INTENTO_ACCESO_BOVEDA_O_MANIPULACION",
            "CRITICA",
            origen_ip,
            f"Evento critico ({id_mensaje}): {mensaje}",
        )


# funcion que extrae la severidad, el id de mensaje y el cuerpo de una trama Syslog RFC 5424
def analizar_trama_syslog(trama_bruta: str):
    partes = trama_bruta.split(" ", 7)
    severidad = 6
    id_mensaje = "GENERAL"
    cuerpo = trama_bruta

    if len(partes) >= 7 and partes[0].startswith("<") and ">" in partes[0]:
        try:
            pri = int(partes[0][1:partes[0].index(">")])
            severidad = pri % 8
        except ValueError:
            severidad = 6
        id_mensaje = partes[5]
        cuerpo = partes[7] if len(partes) == 8 else ""

    return severidad, id_mensaje, cuerpo


# es un hilo servidor UDP que escucha tramas Syslog en el puerto 5514
def iniciar_receptor_udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", PUERTO_UDP))
    print(f"[SIEM] Colector Syslog UDP escuchando en 0.0.0.0:{PUERTO_UDP}", flush=True)

    while True:
        datos, direccion = sock.recvfrom(4096)
        origen_ip = direccion[0]
        trama_texto = datos.decode("utf-8", errors="replace").strip()
        severidad, id_mensaje, cuerpo = analizar_trama_syslog(trama_texto)
        mensaje_limpio = sanitizar_pii(cuerpo)
        ahora = datetime.now(timezone.utc).isoformat()

        conexion = obtener_conexion_bd()
        conexion.execute(
            "INSERT INTO eventos_syslog (recibido_en, origen_ip, severidad, id_mensaje, mensaje_sanitizado) VALUES (?, ?, ?, ?, ?)",
            (ahora, origen_ip, severidad, id_mensaje, mensaje_limpio),
        )
        conexion.commit()
        conexion.close()

        print(f"[SIEM-LOG][sev={severidad}][{id_mensaje}] {mensaje_limpio}", flush=True)
        evaluar_reglas_deteccion(origen_ip, id_mensaje, mensaje_limpio)


@app.route("/health", methods=["GET"])
def verificar_salud():
    return jsonify({"status": "ok", "service": "siem_service"})


@app.route("/api/siem/alerts", methods=["GET"])
def listar_alertas():
    conexion = obtener_conexion_bd()
    filas = conexion.execute(
        "SELECT id, generada_en, tipo_alerta, severidad, origen, descripcion FROM alertas_seguridad ORDER BY id DESC LIMIT 50"
    ).fetchall()
    conexion.close()
    alertas = [
        {
            "id": f[0],
            "generada_en": f[1],
            "tipo_alerta": f[2],
            "severidad": f[3],
            "origen": f[4],
            "descripcion": f[5],
        }
        for f in filas
    ]
    return jsonify({"alerts": alertas})


@app.route("/")
def panel_siem():
    conexion = obtener_conexion_bd()
    eventos = conexion.execute(
        "SELECT recibido_en, origen_ip, severidad, id_mensaje, mensaje_sanitizado FROM eventos_syslog ORDER BY id DESC LIMIT 25"
    ).fetchall()
    alertas = conexion.execute(
        "SELECT generada_en, tipo_alerta, severidad, origen, descripcion FROM alertas_seguridad ORDER BY id DESC LIMIT 15"
    ).fetchall()
    conexion.close()

    plantilla = """
    <!doctype html>
    <html lang="es">
    <head>
        <meta charset="utf-8">
        <title>Mini-SIEM | Auditoria de Seguridad</title>
        <style>
            body { font-family: system-ui, sans-serif; background: #faf9f6; color: #222; margin: 2rem; }
            h1, h2 { color: #7a5c1e; border-bottom: 1px solid #e5d8b0; padding-bottom: 0.3rem; }
            table { width: 100%; border-collapse: collapse; margin-bottom: 2rem; background: #fff; }
            th, td { border: 1px solid #e5d8b0; padding: 0.6rem; text-align: left; font-size: 0.9rem; }
            th { background: #f5eedc; }
            .critica { color: #a61b1b; font-weight: bold; }
        </style>
    </head>
    <body>
        <h1>Mini-SIEM — Registro Inmutable y Deteccion de Amenazas</h1>
        <h2>Alertas Activas</h2>
        <table>
            <tr><th>Fecha UTC</th><th>Tipo</th><th>Severidad</th><th>Origen</th><th>Descripcion</th></tr>
            {% for a in alertas %}
            <tr><td>{{ a[0] }}</td><td>{{ a[1] }}</td><td class="critica">{{ a[2] }}</td><td>{{ a[3] }}</td><td>{{ a[4] }}</td></tr>
            {% endfor %}
        </table>
        <h2>Ultimos Eventos Syslog (PII Sanitizado)</h2>
        <table>
            <tr><th>Fecha UTC</th><th>IP Origen</th><th>Sev</th><th>ID Mensaje</th><th>Detalle</th></tr>
            {% for e in eventos %}
            <tr><td>{{ e[0] }}</td><td>{{ e[1] }}</td><td>{{ e[2] }}</td><td>{{ e[3] }}</td><td>{{ e[4] }}</td></tr>
            {% endfor %}
        </table>
    </body>
    </html>
    """
    return render_template_string(plantilla, eventos=eventos, alertas=alertas)


if __name__ == "__main__":
    inicializar_bd()
    hilo_udp = threading.Thread(target=iniciar_receptor_udp, daemon=True)
    hilo_udp.start()
    app.run(host="0.0.0.0", port=PUERTO_WEB)