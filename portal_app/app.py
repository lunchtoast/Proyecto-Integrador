import os
import json
import socket
import sqlite3
import secrets
from datetime import datetime, timezone
import requests
from flask import Flask, request, session, redirect, url_for, render_template_string, Response

app = Flask(__name__)
app.secret_key = os.getenv("PORTAL_SECRET_KEY", secrets.token_hex(32))

RUTA_BD = "/app/data/portal_operaciones.db"
OPA_URL = os.getenv("OPA_URL", "http://opa:8181/v1/data/portal/abac")
VAULT_URL = os.getenv("VAULT_URL", "http://vault_service:5002")
VAULT_INTERNAL_TOKEN = os.getenv("VAULT_INTERNAL_TOKEN", "token_interno_boveda")
SIEM_HOST = os.getenv("SIEM_HOST", "siem_service")
SIEM_PORT = int(os.getenv("SIEM_PORT", "5514"))

# usuarios de ejemplo con contraseñas y rol ABAC asignado
USUARIOS_SISTEMA = {
    "ejecutivo1": {"password": "donEjecutivo1", "role": "ejecutivo_sucursal", "nombre": "Alexis Rojas (Ejecutivo)"},
    "fraude1": {"password": "FraudeBanco67", "role": "analista_fraude", "nombre": "Marlene Ortiz (Analista fraude)"},
    "privacidad1": {"password": "Arco04", "role": "oficial_privacidad", "nombre": "Jennifer Viveros (Oficial privacidad)"},
    "soporte1": {"password": "elSoporte2026", "role": "soporte_tecnico", "nombre": "Vladimir Coyotl (Soporte tecnico)"},
}


# funcion que manda eventos de auditoria en formato syslog RFC 5424 hacia el Mini-SIEM por udp
def enviar_syslog(severidad: int, id_mensaje: str, detalle: str):
    pri = 4 * 8 + severidad
    marca_tiempo = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    trama = f"<{pri}>1 {marca_tiempo} portal_app web 100 {id_mensaje} - {detalle}"
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(trama.encode("utf-8"), (SIEM_HOST, SIEM_PORT))
        sock.close()
    except Exception as exc:
        print(f"[PORTAL-WARN] No se pudo enviar Syslog al SIEM: {exc}", flush=True)


# funcion que nos deja obtener una conexión a la base de datos operativa Zero-PII del sistema
def obtener_conexion_bd():
    os.makedirs(os.path.dirname(RUTA_BD), exist_ok=True)
    return sqlite3.connect(RUTA_BD)


# funcion que inicializa la tabla de expedientes en la base de datos. Almacena solo tokens opacos o sea nada de PII en claro
def inicializar_bd():
    conexion = obtener_conexion_bd()
    conexion.execute("""
        CREATE TABLE IF NOT EXISTS expedientes_financieros (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            folio_expediente TEXT UNIQUE NOT NULL,
            token_opaco TEXT UNIQUE NOT NULL,
            tipo_producto TEXT NOT NULL,
            estado TEXT NOT NULL,
            creado_por TEXT NOT NULL,
            creado_en TEXT NOT NULL,
            certificado_nist TEXT
        )
    """)
    conexion.commit()
    conexion.close()


# Aqui se consulta al motor opa (Open Policy Agent) antes de ejecutar operaciones sensibles
def evaluar_politica_abac(rol: str, accion: str, proposito: str, hora: int, campos_solicitados: list) -> tuple[bool, list]:
    payload = {
        "input": {
            "subject": {"role": rol, "active": True},
            "action": accion,
            "context": {"purpose": proposito, "hour": hora},
            "resource": {"requested_fields": campos_solicitados},
        }
    }
    try:
        resp = requests.post(OPA_URL, json=payload, timeout=3)
        resp.raise_for_status()
        resultado = resp.json().get("result", {})
        permitido = bool(resultado.get("allow", False))
        razones = resultado.get("deny_reasons", [])
        return permitido, razones
    except Exception as exc:
        return False, [f"Error de comunicación con el motor de políticas OPA (Fail-Closed): {exc}"]


PLANTILLA_BASE = """
<!doctype html>
<html lang="es">
<head>
    <meta charset="utf-8">
    <title>Portal Financiero Seguro | Zero-Trust & Privacy by Design</title>
    <style>
        :root {
            --bg: #fdfcf9;
            --card: #ffffff;
            --gold: #8c6b23;
            --gold-light: #f6efe0;
            --border: #e5d8b8;
            --text: #24211b;
            --danger: #a61b1b;
            --success: #1b6b3a;
        }
        body { font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 0; }
        header { background: var(--card); border-bottom: 2px solid var(--border); padding: 1rem 2rem; display: flex; justify-content: space-between; align-items: center; }
        header h1 { margin: 0; font-size: 1.25rem; color: var(--gold); letter-spacing: 0.3px; }
        .container { max-width: 1120px; margin: 1.8rem auto; padding: 0 1.2rem; }
        .card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1.3rem; margin-bottom: 1.5rem; box-shadow: 0 2px 6px rgba(140, 107, 35, 0.05); }
        h2 { margin-top: 0; font-size: 1.05rem; color: var(--gold); border-bottom: 1px solid var(--border); padding-bottom: 0.4rem; }
        .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 1.2rem; }
        label { display: block; font-size: 0.85rem; font-weight: 600; margin-bottom: 0.25rem; }
        input, select { width: 100%; padding: 0.5rem; border: 1px solid var(--border); border-radius: 5px; margin-bottom: 0.75rem; box-sizing: border-box; font-size: 0.9rem; }
        button, .btn { background: var(--gold); color: #fff; border: none; padding: 0.55rem 1rem; border-radius: 5px; cursor: pointer; font-weight: 600; font-size: 0.88rem; text-decoration: none; display: inline-block; }
        button:hover, .btn:hover { opacity: 0.92; }
        .btn-danger { background: var(--danger); }
        .btn-outline { background: transparent; color: var(--gold); border: 1px solid var(--gold); }
        table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
        th, td { border: 1px solid var(--border); padding: 0.6rem; text-align: left; }
        th { background: var(--gold-light); color: var(--gold); }
        .badge { padding: 0.2rem 0.55rem; border-radius: 4px; font-size: 0.78rem; font-weight: 700; }
        .badge-ok { background: #e6f4ea; color: var(--success); }
        .badge-purged { background: #fdecea; color: var(--danger); }
        .alert { padding: 0.85rem 1rem; border-radius: 6px; margin-bottom: 1.2rem; font-size: 0.9rem; border-left: 4px solid; }
        .alert-error { background: #fdecea; border-color: var(--danger); color: var(--danger); }
        .alert-ok { background: #e6f4ea; border-color: var(--success); color: var(--success); }
        .checks { display: flex; gap: 1rem; flex-wrap: wrap; margin-bottom: 0.8rem; }
        .checks label { font-weight: normal; display: flex; align-items: center; gap: 0.3rem; }
        .checks input { width: auto; margin: 0; }
        code { background: var(--gold-light); padding: 0.15rem 0.35rem; border-radius: 3px; font-size: 0.84rem; }
    </style>
</head>
<body>
    <header>
        <h1>Portal Financiero Seguro — Arquitectura Zero-PII & ABAC</h1>
        {% if usuario %}
        <div style="font-size:0.88rem;">
            <strong>{{ usuario.nombre }}</strong> | Rol: <code>{{ usuario.role }}</code> | Hora simulada: <code>{{ hora_simulada }}:00</code>
            <a href="{{ url_for('cerrar_sesion') }}" class="btn btn-outline" style="margin-left:0.8rem; padding:0.3rem 0.7rem;">Salir</a>
        </div>
        {% endif %}
    </header>
    <div class="container">
        {% if mensaje_error %}
        <div class="alert alert-error"><strong>Acceso Denegado / Alerta:</strong> {{ mensaje_error }}</div>
        {% endif %}
        {% if mensaje_ok %}
        <div class="alert alert-ok">{{ mensaje_ok }}</div>
        {% endif %}
        {{ contenido | safe }}
    </div>
</body>
</html>
"""


@app.route("/health", methods=["GET"])
def verificar_salud():
    return {"status": "ok", "service": "portal_app"}


@app.route("/login", methods=["GET", "POST"])
def iniciar_sesion():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        hora_simulada = int(request.form.get("hora_simulada", 12))

        cuenta = USUARIOS_SISTEMA.get(username)
        if cuenta and cuenta["password"] == password:
            session["username"] = username
            session["role"] = cuenta["role"]
            session["nombre"] = cuenta["nombre"]
            session["hora_simulada"] = hora_simulada
            enviar_syslog(6, "LOGIN_SUCCESS", f"Inicio de sesion exitoso para el usuario={username} rol={cuenta['role']}")
            return redirect(url_for("panel_principal"))
        else:
            enviar_syslog(3, "LOGIN_FAIL", f"Intento fallido de autenticacion para el usuario={username} ip={request.remote_addr}")
            error = "Credenciales invalidas. Ya te cachamos y este intento sera reportado al SIEM."

    formulario_login = """
    <div class="card" style="max-width:440px; margin:2rem auto;">
        <h2>Autenticacion  (Control ABAC)</h2>
        <form method="post">
            <label>Usuario Operativo</label>
            <select name="username">
                <option value="ejecutivo1">ejecutivo1 — Ejecutivo de banco</option>
                <option value="fraude1">fraude1 — Analista de fraude</option>
                <option value="privacidad1">privacidad1 — Oficial de privacidad (ARCO)</option>
                <option value="soporte1">soporte1 — Soporte tecnico</option>
            </select>
            <label>Contraseña</label>
            <input type="password" name="password" placeholder="Ingresa la clave del rol" required>
            <label>Hora Simulada del Turno (0 - 23 hrs, para prueba ABAC)</label>
            <input type="number" name="hora_simulada" min="0" max="23" value="14" required>
            <button type="submit" style="width:100%;">Ingresar al Portal</button>
        </form>
        <p style="font-size:0.8rem; color:#666; margin-top:1rem;">
            Claves demo: <code>donEjecutivo1</code> | <code>FraudeBanco67</code> | <code>Arco04</code> | <code>elSoporte2026</code>
        </p>
    </div>
    """
    return render_template_string(PLANTILLA_BASE, usuario=None, mensaje_error=error, contenido=formulario_login)


@app.route("/logout")
def cerrar_sesion():
    session.clear()
    return redirect(url_for("iniciar_sesion"))


@app.route("/", methods=["GET"])
def panel_principal():
    if "username" not in session:
        return redirect(url_for("iniciar_sesion"))

    conexion = obtener_conexion_bd()
    expedientes = conexion.execute(
        "SELECT folio_expediente, token_opaco, tipo_producto, estado, creado_por, creado_en, certificado_nist FROM expedientes_financieros ORDER BY id DESC"
    ).fetchall()
    conexion.close()

    filas_html = ""
    for exp in expedientes:
        folio, token, producto, estado, creador, fecha, cert_id = exp
        badge = '<span class="badge badge-ok">ACTIVO (CIFRADO)</span>' if estado == "ACTIVO" else f'<span class="badge badge-purged">SANITIZADO ({cert_id})</span>'
        acciones_html = ""
        if estado == "ACTIVO":
            acciones_html = f"""
            <form method="post" action="{url_for('consultar_expediente')}" style="display:inline-block; margin-right:0.4rem;">
                <input type="hidden" name="token_opaco" value="{token}">
                <input type="hidden" name="proposito" id="prop_{token}" value="validacion_identidad">
                <input type="hidden" name="campos" id="camp_{token}" value="nombre_completo,curp">
                <button type="submit" onclick="sincronizarContexto('{token}')">Destokenizar PII</button>
            </form>
            <form method="post" action="{url_for('purgar_expediente')}" style="display:inline-block;">
                <input type="hidden" name="token_opaco" value="{token}">
                <button type="submit" class="btn-danger">Purga NIST 800-88</button>
            </form>
            """
        elif cert_id:
            acciones_html = f"""
            <a class="btn btn-outline" href="{url_for('descargar_certificado', cert_id=cert_id, formato='json')}">JSON</a>
            <a class="btn btn-outline" href="{url_for('descargar_certificado', cert_id=cert_id, formato='pdf')}">PDF</a>
            """

        filas_html += f"""
        <tr>
            <td><strong>{folio}</strong></td>
            <td><code>{token}</code></td>
            <td>{producto}</td>
            <td>{badge}</td>
            <td>{creador}</td>
            <td>{acciones_html}</td>
        </tr>
        """

    if not filas_html:
        filas_html = '<tr><td colspan="6" style="text-align:center; color:#777;">No hay expedientes registrados aún. Crea uno desde el formulario izquierdo.</td></tr>'

    cuerpo = f"""
    <div class="grid-2">
        <div class="card">
            <h2>1. Alta de Cliente con tokenizacion AES-256-GCM)</h2>
            <form method="post" action="{url_for('registrar_expediente')}">
                <label>Producto Financiero</label>
                <select name="tipo_producto">
                    <option value="Cuenta Patrimonial">Cuenta Patrimonial</option>
                    <option value="Crédito Hipotecario">Crédito Hipotecario</option>
                    <option value="Fondo de Inversión">Fondo de Inversión</option>
                </select>
                <label>Nombre Completo (PII)</label>
                <input type="text" name="nombre_completo" placeholder="Ej. Alexis Rojas Zacapantzi" required>
                <label>CURP (PII)</label>
                <input type="text" name="curp" placeholder="Ej. ROZA041211HTL" required>
                <label>RFC (PII)</label>
                <input type="text" name="rfc" placeholder="Ej. ROZA041211ABC" required>
                <label>Número de Cuenta o tarjeta (PII)</label>
                <input type="text" name="numero_cuenta" placeholder="Ej. 4152313800001234" required>
                <button type="submit">Tokenizar en boveda</button>
            </form>
        </div>

        <div class="card">
            <h2>2. Contexto ABAC para Consulta, prevencion Function Creep)</h2>
            <p style="font-size:0.84rem; color:#555; margin-top:0;">
                Configura el propósito y los atributos mínimos requeridos antes de pucharle <strong>Destokenizar PII</strong> en la tabla inferior:
            </p>
            <label>Propósito Declarado de la Consulta</label>
            <select id="global_proposito">
                <option value="validacion_identidad">validacion_identidad (Ejecutivo)</option>
                <option value="apertura_cuenta">apertura_cuenta (Ejecutivo)</option>
                <option value="investigacion_fraude">investigacion_fraude (Analista Fraude)</option>
                <option value="auditoria_transaccional">auditoria_transaccional (Analista Fraude)</option>
                <option value="verificacion_estado_cuenta">verificacion_estado_cuenta (Soporte Técnico)</option>
            </select>
            <label>Campos PII Solicitados (Minimización)</label>
            <div class="checks">
                <label><input type="checkbox" class="campo_chk" value="nombre_completo" checked> nombre_completo</label>
                <label><input type="checkbox" class="campo_chk" value="curp" checked> curp</label>
                <label><input type="checkbox" class="campo_chk" value="rfc"> rfc</label>
                <label><input type="checkbox" class="campo_chk" value="numero_cuenta"> numero_cuenta</label>
            </div>
            <form method="post" action="{url_for('actualizar_hora')}" style="margin-top:0.8rem; border-top:1px solid var(--border); padding-top:0.8rem;">
                <label>Cambiar Hora Simulada del Turno (0-23 hrs)</label>
                <div style="display:flex; gap:0.5rem;">
                    <input type="number" name="hora_simulada" min="0" max="23" value="{session['hora_simulada']}" style="margin:0;">
                    <button type="submit" class="btn-outline">Actualizar Hora</button>
                </div>
            </form>
        </div>
    </div>

    <div class="card">
        <h2>3. Registro Operativo Zero-PII, solo tokens opacos en base principal)</h2>
        <table>
            <tr>
                <th>Folio</th>
                <th>Token Opaco (Bóveda)</th>
                <th>Producto</th>
                <th>Estado</th>
                <th>Registrado por</th>
                <th>Operaciones ABAC / ARCO</th>
            </tr>
            {filas_html}
        </table>
    </div>

    <script>
    function sincronizarContexto(token) {{
        const prop = document.getElementById('global_proposito').value;
        const seleccionados = Array.from(document.querySelectorAll('.campo_chk:checked')).map(c => c.value);
        document.getElementById('prop_' + token).value = prop;
        document.getElementById('camp_' + token).value = seleccionados.join(',');
    }}
    </script>
    """
    return render_template_string(
        PLANTILLA_BASE,
        usuario=session,
        hora_simulada=session["hora_simulada"],
        mensaje_error=request.args.get("error"),
        mensaje_ok=request.args.get("ok"),
        contenido=cuerpo,
    )


@app.route("/actualizar-hora", methods=["POST"])
def actualizar_hora():
    if "username" not in session:
        return redirect(url_for("iniciar_sesion"))
    session["hora_simulada"] = int(request.form.get("hora_simulada", 12))
    return redirect(url_for("panel_principal", ok=f"Hora operativa simulada actualizada a las {session['hora_simulada']}:00 hrs."))


@app.route("/registrar", methods=["POST"])
def registrar_expediente():
    if "username" not in session:
        return redirect(url_for("iniciar_sesion"))

    rol = session["role"]
    hora = session["hora_simulada"]
    permitido, razones = evaluar_politica_abac(rol, "tokenize", "apertura_cuenta", hora, ["nombre_completo", "curp", "rfc", "numero_cuenta"])
    if not permitido:
        motivo = " | ".join(razones)
        enviar_syslog(4, "ABAC_DENY", f"Bloqueo ABAC en alta usuario={session['username']} rol={rol}: {motivo}")
        return redirect(url_for("panel_principal", error=motivo))

    pii_payload = {
        "nombre_completo": request.form.get("nombre_completo", "").strip(),
        "curp": request.form.get("curp", "").strip().upper(),
        "rfc": request.form.get("rfc", "").strip().upper(),
        "numero_cuenta": request.form.get("numero_cuenta", "").strip(),
    }

    try:
        resp = requests.post(
            f"{VAULT_URL}/api/vault/tokenize",
            json=pii_payload,
            headers={"X-Vault-Token": VAULT_INTERNAL_TOKEN},
            timeout=5,
        )
        resp.raise_for_status()
        token_opaco = resp.json()["opaque_token"]
    except Exception as exc:
        return redirect(url_for("panel_principal", error=f"Error al tokenizar en la bóveda: {exc}"))

    folio = f"EXP-{secrets.token_hex(3).upper()}"
    conexion = obtener_conexion_bd()
    conexion.execute(
        "INSERT INTO expedientes_financieros (folio_expediente, token_opaco, tipo_producto, estado, creado_por, creado_en) VALUES (?, ?, ?, 'ACTIVO', ?, ?)",
        (folio, token_opaco, request.form.get("tipo_producto"), session["username"], datetime.now(timezone.utc).isoformat()),
    )
    conexion.commit()
    conexion.close()

    enviar_syslog(6, "EXPEDIENTE_CREADO", f"Folio={folio} token={token_opaco} creado por {session['username']} sin PII en BD local.")
    return redirect(url_for("panel_principal", ok=f"Expediente {folio} cifrado en bóveda bajo token {token_opaco}."))


@app.route("/consultar", methods=["POST"])
def consultar_expediente():
    if "username" not in session:
        return redirect(url_for("iniciar_sesion"))

    rol = session["role"]
    hora = session["hora_simulada"]
    token_opaco = request.form.get("token_opaco", "").strip()
    proposito = request.form.get("proposito", "").strip()
    campos_crudos = request.form.get("campos", "").strip()
    campos_solicitados = [c for c in campos_crudos.split(",") if c]

    permitido, razones = evaluar_politica_abac(rol, "detokenize", proposito, hora, campos_solicitados)
    if not permitido:
        motivo = " | ".join(razones)
        enviar_syslog(4, "ABAC_FUNCTION_CREEP_BLOCKED", f"Usuario={session['username']} rol={rol} token={token_opaco}: {motivo}")
        return redirect(url_for("panel_principal", error=motivo))

    try:
        resp = requests.get(
            f"{VAULT_URL}/api/vault/detokenize/{token_opaco}",
            headers={"X-Vault-Token": VAULT_INTERNAL_TOKEN},
            timeout=5,
        )
        resp.raise_for_status()
        pii_completo = resp.json().get("pii", {})
    except Exception as exc:
        return redirect(url_for("panel_principal", error=f"No se pudo recuperar el expediente de la bóveda: {exc}"))

    # aqui hay una minimización estricta en salida, ya que solo entrega los atributos aprobados por el opa
    pii_filtrado = {k: v for k, v in pii_completo.items() if k in campos_solicitados}
    enviar_syslog(5, "PII_DETOKENIZED", f"Consulta autorizada usuario={session['username']} proposito={proposito} token={token_opaco}")
    return redirect(url_for("panel_principal", ok=f"Datos PII autorizados ({proposito}): {json.dumps(pii_filtrado, ensure_ascii=False)}"))


@app.route("/purgar", methods=["POST"])
def purgar_expediente():
    if "username" not in session:
        return redirect(url_for("iniciar_sesion"))

    rol = session["role"]
    hora = session["hora_simulada"]
    token_opaco = request.form.get("token_opaco", "").strip()

    permitido, razones = evaluar_politica_abac(rol, "sanitize", "sanitizacion_arco", hora, ["token_opaco"])
    if not permitido:
        motivo = " | ".join(razones)
        enviar_syslog(4, "ABAC_DENY_SANITIZE", f"Intento no autorizado de purga usuario={session['username']} rol={rol}: {motivo}")
        return redirect(url_for("panel_principal", error=motivo))

    try:
        resp = requests.post(
            f"{VAULT_URL}/api/vault/sanitize/{token_opaco}",
            json={"actor": session["username"]},
            headers={"X-Vault-Token": VAULT_INTERNAL_TOKEN},
            timeout=5,
        )
        resp.raise_for_status()
        certificado = resp.json()["certificate"]
        cert_id = certificado["certificate_id"]
    except Exception as exc:
        return redirect(url_for("panel_principal", error=f"Fallo durante sanitización NIST SP 800-88: {exc}"))

    conexion = obtener_conexion_bd()
    conexion.execute(
        "UPDATE expedientes_financieros SET estado = 'SANITIZADO', certificado_nist = ? WHERE token_opaco = ?",
        (cert_id, token_opaco),
    )
    conexion.commit()
    conexion.close()

    return redirect(url_for("panel_principal", ok=f"Sanitización física completada (NIST SP 800-88). Certificado emitido: {cert_id}"))


@app.route("/certificado/<cert_id>/<formato>", methods=["GET"])
def descargar_certificado(cert_id: str, formato: str):
    if "username" not in session:
        return redirect(url_for("iniciar_sesion"))

    rol = session["role"]
    hora = session["hora_simulada"]
    permitido, razones = evaluar_politica_abac(rol, "download_certificate", "auditoria_cumplimiento", hora, ["token_opaco"])
    if not permitido:
        return redirect(url_for("panel_principal", error=" | ".join(razones)))

    try:
        resp = requests.get(
            f"{VAULT_URL}/api/vault/certificate/{cert_id}?format={formato}",
            headers={"X-Vault-Token": VAULT_INTERNAL_TOKEN},
            timeout=5,
        )
        resp.raise_for_status()
        tipo_contenido = "application/pdf" if formato == "pdf" else "application/json"
        return Response(
            resp.content,
            mimetype=tipo_contenido,
            headers={"Content-Disposition": f"attachment; filename={cert_id}.{formato}"},
        )
    except Exception as exc:
        return redirect(url_for("panel_principal", error=f"Error al descargar certificado: {exc}"))


if __name__ == "__main__":
    inicializar_bd()
    app.run(host="0.0.0.0", port=5000)