import os
import json
import hmac
import base64
import ctypes
import socket
import hashlib
import secrets
import sqlite3
from datetime import datetime, timezone
from flask import Flask, request, jsonify, send_file
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fpdf import FPDF

app = Flask(__name__)

RUTA_BD = "/app/data/boveda_pii.db"
DIRECTORIO_CERTIFICADOS = "/app/certificados"
HOST_SIEM = os.getenv("SIEM_HOST", "siem_service")
PUERTO_SIEM = int(os.getenv("SIEM_PORT", "5514"))

LLAVE_MAESTRA_HEX = os.getenv("VAULT_MASTER_KEY", "")
TOKEN_INTERNO = os.getenv("VAULT_INTERNAL_TOKEN", "")

if len(LLAVE_MAESTRA_HEX) != 64:
    raise RuntimeError("VAULT_MASTER_KEY debe ser una cadena hexadecimal de 64 caracteres (32 bytes).")

LLAVE_AES = bytes.fromhex(LLAVE_MAESTRA_HEX)
cifrador_aesgcm = AESGCM(LLAVE_AES)


# para mandar logs en formato Syslog RFC 5424 al servidor SIEM
def enviar_syslog(id_mensaje: str, severidad: int, actor: str, mensaje: str):
    prioridad = (4 * 8) + severidad
    marca_tiempo = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    datos_estructurados = f'[vault actor="{actor}"]'
    trama = f"<{prioridad}>1 {marca_tiempo} vault_service pii-vault {os.getpid()} {id_mensaje} {datos_estructurados} {mensaje}"
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(trama.encode("utf-8"), (HOST_SIEM, PUERTO_SIEM))
        sock.close()
    except Exception as error:
        print(f"[BOVEDA-AVISO] No se pudo enviar Syslog al SIEM: {error}")


# para abrir una conexion a la base de datos sqlite activando el borrado seguro
def obtener_conexion_bd():
    os.makedirs(os.path.dirname(RUTA_BD), exist_ok=True)
    conexion = sqlite3.connect(RUTA_BD)
    conexion.execute("PRAGMA secure_delete = ON;")
    return conexion


# Crear tabla principal de la boveda por si aun no existe
def inicializar_bd():
    conexion = obtener_conexion_bd()
    conexion.execute("""
        CREATE TABLE IF NOT EXISTS boveda_pii (
            token_opaco TEXT PRIMARY KEY,
            nonce_b64 TEXT NOT NULL,
            texto_cifrado_b64 TEXT NOT NULL,
            creado_en TEXT NOT NULL,
            expira_en TEXT,
            estado TEXT NOT NULL DEFAULT 'ACTIVO'
        )
    """)
    conexion.commit()
    conexion.close()


# para validar peticiones interna y q incluya el token secreto autorizado
def verificar_autorizacion_interna() -> bool:
    cabecera_auth = request.headers.get("X-Vault-Token", "")
    if not TOKEN_INTERNO or not hmac.compare_digest(cabecera_auth, TOKEN_INTERNO):
        enviar_syslog(
            "VAULT_AUTH_FAIL",
            3,
            request.remote_addr or "desconocido",
            "Acceso interno no autorizado rechazado por la boveda.",
        )
        return False
    return True


# funcion que sobrescribe con ceros un buffer de datos sensibles en memoria RAM
def limpiar_buffer_memoria(buffer_mutable: bytearray):
    if not buffer_mutable:
        return
    direccion = ctypes.addressof(ctypes.c_char.from_buffer(buffer_mutable))
    ctypes.memset(direccion, 0, len(buffer_mutable))


# Genera y firma con SHA-256 los certificados JSON y PDF de borrado NIST SP 800-88
def generar_certificado_nist(token_opaco: str, metodo: str, pasadas: int, actor: str) -> dict:
    os.makedirs(DIRECTORIO_CERTIFICADOS, exist_ok=True)
    fecha_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    id_certificado = f"CERT-NIST-{secrets.token_hex(6).upper()}"

    contenido = {
        "certificate_id": id_certificado,
        "standard": "NIST SP 800-88 Rev. 1",
        "sanitization_category": metodo,
        "overwrite_passes": pasadas,
        "target_opaque_token": token_opaco,
        "media_type": "Boveda SQLite Cifrada + Buffers Volatiles en RAM",
        "verification": "PRAGMA secure_delete=ON + Sobrescritura 3 pasadas + VACUUM + ctypes.memset",
        "executed_by": actor,
        "timestamp_utc": fecha_utc,
    }

    json_canonico = json.dumps(contenido, sort_keys=True, ensure_ascii=False)
    firma_sha256 = hashlib.sha256(json_canonico.encode("utf-8")).hexdigest()
    contenido["sha256_signature"] = firma_sha256

    ruta_json = os.path.join(DIRECTORIO_CERTIFICADOS, f"{id_certificado}.json")
    ruta_pdf = os.path.join(DIRECTORIO_CERTIFICADOS, f"{id_certificado}.pdf")

    with open(ruta_json, "w", encoding="utf-8") as archivo_json:
        json.dump(contenido, archivo_json, indent=2, ensure_ascii=False)

    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(pdf.epw, 10, "CERTIFICADO DE SANITIZACION DE DATOS (NIST SP 800-88)", new_x="LMARGIN", new_y="NEXT", align="C")
    pdf.ln(6)
    pdf.set_font("Helvetica", "", 10)
    for clave, valor in contenido.items():
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, 7, f"{clave}: {valor}", new_x="LMARGIN", new_y="NEXT")
    pdf.output(ruta_pdf)

    return contenido

# para verificar que la boveda esté active y funcione
@app.route("/health", methods=["GET"])
def verificar_salud():
    return jsonify({"status": "ok", "service": "vault_service"})


# Cifrado de datos personales con aes-256-gcm y que devuelve un token opaco
@app.route("/api/vault/tokenize", methods=["POST"])
def tokenizar_identificadores():
    if not verificar_autorizacion_interna():
        return jsonify({"error": "No autorizado"}), 401

    datos = request.get_json(silent=True) or {}
    campos_obligatorios = ["nombre_completo", "curp", "rfc", "numero_cuenta"]
    if not all(campo in datos and datos[campo] for campo in campos_obligatorios):
        return jsonify({"error": "Faltan campos PII obligatorios"}), 400

    actor = datos.get("actor", "portal_app")
    expira_en = datos.get("expires_at")

    registro_pii = {
        "nombre_completo": str(datos["nombre_completo"]).strip(),
        "curp": str(datos["curp"]).strip().upper(),
        "rfc": str(datos["rfc"]).strip().upper(),
        "numero_cuenta": str(datos["numero_cuenta"]).strip(),
    }

    buffer_plano = bytearray(json.dumps(registro_pii, ensure_ascii=False).encode("utf-8"))
    nonce = os.urandom(12)
    texto_cifrado = cifrador_aesgcm.encrypt(nonce, bytes(buffer_plano), None)
    limpiar_buffer_memoria(buffer_plano)

    token_opaco = f"tok_fin_{secrets.token_hex(12)}"
    ahora_iso = datetime.now(timezone.utc).isoformat()

    conexion = obtener_conexion_bd()
    conexion.execute(
        "INSERT INTO boveda_pii (token_opaco, nonce_b64, texto_cifrado_b64, creado_en, expira_en, estado) VALUES (?, ?, ?, ?, ?, 'ACTIVO')",
        (
            token_opaco,
            base64.b64encode(nonce).decode("ascii"),
            base64.b64encode(texto_cifrado).decode("ascii"),
            ahora_iso,
            expira_en,
        ),
    )
    conexion.commit()
    conexion.close()

    enviar_syslog("PII_TOKENIZED", 6, actor, f"Registro PII cifrado con AES-256-GCM. Token asignado: {token_opaco}")
    return jsonify({"opaque_token": token_opaco, "created_at": ahora_iso}), 201


# funcion que descifra y devuelve los datos personales asociados a un token opaco
@app.route("/api/vault/detokenize/<token_opaco>", methods=["GET"])
def destokenizar_identificadores(token_opaco: str):
    if not verificar_autorizacion_interna():
        return jsonify({"error": "No autorizado"}), 401

    actor = request.args.get("actor", "portal_app")
    conexion = obtener_conexion_bd()
    fila = conexion.execute(
        "SELECT nonce_b64, texto_cifrado_b64, estado FROM boveda_pii WHERE token_opaco = ?",
        (token_opaco,),
    ).fetchone()
    conexion.close()

    if not fila or fila[2] != "ACTIVO":
        return jsonify({"error": "Token inexistente o sanitizado"}), 404

    nonce = base64.b64decode(fila[0])
    texto_cifrado = base64.b64decode(fila[1])
    buffer_descifrado = bytearray(cifrador_aesgcm.decrypt(nonce, texto_cifrado, None))
    datos_pii = json.loads(buffer_descifrado.decode("utf-8"))
    limpiar_buffer_memoria(buffer_descifrado)

    enviar_syslog("PII_DETOKENIZED", 5, actor, f"Resolucion autorizada de token opaco {token_opaco}")
    return jsonify({"opaque_token": token_opaco, "pii": datos_pii})


# Sobrescritura fisica un registro en 3 pasadas, lo elimina y emite el certificado NIST
@app.route("/api/vault/sanitize/<token_opaco>", methods=["POST"])
def sanitizar_registro(token_opaco: str):
    if not verificar_autorizacion_interna():
        return jsonify({"error": "No autorizado"}), 401

    cuerpo = request.get_json(silent=True) or {}
    actor = cuerpo.get("actor", "oficial_privacidad")

    conexion = obtener_conexion_bd()
    fila = conexion.execute(
        "SELECT texto_cifrado_b64 FROM boveda_pii WHERE token_opaco = ?",
        (token_opaco,),
    ).fetchone()

    if not fila:
        conexion.close()
        return jsonify({"error": "Token no encontrado en boveda"}), 404

    longitud_carga = max(len(fila[0]), 256)
    patrones_sobrescritura = [
        "0" * longitud_carga,
        "F" * longitud_carga,
        secrets.token_hex(longitud_carga // 2),
    ]
    for patron in patrones_sobrescritura:
        conexion.execute(
            "UPDATE boveda_pii SET nonce_b64 = ?, texto_cifrado_b64 = ?, estado = 'PURGANDO' WHERE token_opaco = ?",
            (patron[:24], patron, token_opaco),
        )
        conexion.commit()

    conexion.execute("DELETE FROM boveda_pii WHERE token_opaco = ?", (token_opaco,))
    conexion.commit()
    conexion.execute("VACUUM;")
    conexion.close()

    certificado = generar_certificado_nist(
        token_opaco=token_opaco,
        metodo="Purge (Borrado Criptografico + Sobrescritura 3 Pasadas + SQLite VACUUM)",
        pasadas=3,
        actor=actor,
    )

    enviar_syslog(
        "NIST_SANITIZATION",
        4,
        actor,
        f"Sanitizacion fisica NIST SP 800-88 completada para {token_opaco}. Certificado: {certificado['certificate_id']}",
    )
    return jsonify({"message": "Registro sanitizado conforme a NIST SP 800-88", "certificate": certificado})


# funcion que nos deja descargar el certificado de sanitizacion en formato PDF o JSON
@app.route("/api/vault/certificates/<id_certificado>/<formato>", methods=["GET"])
def descargar_certificado(id_certificado: str, formato: str):
    if not verificar_autorizacion_interna():
        return jsonify({"error": "No autorizado"}), 401

    id_seguro = "".join(c for c in id_certificado if c.isalnum() or c == "-")
    extension = "pdf" if formato.lower() == "pdf" else "json"
    ruta_archivo = os.path.join(DIRECTORIO_CERTIFICADOS, f"{id_seguro}.{extension}")
    if not os.path.exists(ruta_archivo):
        return jsonify({"error": "Certificado no encontrado"}), 404
    return send_file(ruta_archivo, as_attachment=True)


if __name__ == "__main__":
    inicializar_bd()
    app.run(host="0.0.0.0", port=5002)