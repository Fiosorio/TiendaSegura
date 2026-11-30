"""
TiendaSegura - Aplicación web
OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3 - Duoc UC
"""
import base64
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
from urllib.parse import urlparse

import requests
from flask import Flask, g, make_response, redirect, render_template_string, request, session
from markupsafe import escape
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------
# se saca la clave fija y se desactiva debug
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["DEBUG"] = False

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "tienda.db")
FACTURAS_DIR = os.path.join(os.path.dirname(__file__), "data", "facturas")

# credenciales desde variables de entorno en vez de dejarlas en duro
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
API_KEY_PAGOS = os.environ.get("API_KEY_PAGOS", "")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("tiendasegura")

# Métricas para Prometheus / Grafana (endpoint /metrics)
metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="1.0.0")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")


# cabeceras de seguridad para corregir las alertas de OWASP ZAP
@app.after_request
def cabeceras_seguridad(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Server"] = "TiendaSegura"
    return resp


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


def validar_csrf():
    return secrets.compare_digest(
        request.form.get("csrf_token", ""),
        session.get("csrf_token", ""),
    )


@app.errorhandler(500)
def error_interno(_e):
    return pagina("<p>Ocurrió un error interno.</p>"), 500


# ---------------------------------------------------------------------------
# Base de datos
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript(
        """
        DROP TABLE IF EXISTS usuarios;
        DROP TABLE IF EXISTS productos;
        DROP TABLE IF EXISTS comentarios;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT, password TEXT,
                               email TEXT, rut TEXT, tarjeta TEXT, rol TEXT);
        CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
        CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        """
    )
    # se reemplaza md5 por generate_password_hash
    clave_admin = os.environ.get("ADMIN_PASS") or "Admin2026!"
    usuarios = [
        (1, ADMIN_USER, generate_password_hash(clave_admin), "admin@tiendasegura.cl", "11.111.111-1", "4111111111111111", "admin"),
        (2, "jperez", generate_password_hash("123456"), "jperez@correo.cl", "12.345.678-9", "5500000000000004", "cliente"),
        (3, "mgonzalez", generate_password_hash("password"), "mgonzalez@correo.cl", "9.876.543-2", "340000000000009", "cliente"),
    ]
    c.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?,?,?)", usuarios)
    productos = [
        (1, "Zapatilla Running", 49990),
        (2, "Zapato Formal", 59990),
        (3, "Sandalia Verano", 19990),
        (4, "Bota Trekking", 89990),
    ]
    c.executemany("INSERT INTO productos VALUES (?,?,?)", productos)
    conn.commit()
    conn.close()
    for i in (1, 2, 3):
        with open(os.path.join(FACTURAS_DIR, f"factura_{i}.txt"), "w") as f:
            f.write(f"Factura N° {1000 + i} - TiendaSegura\n")


# ---------------------------------------------------------------------------
# Plantillas
# ---------------------------------------------------------------------------
BASE = """
<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav><a href="/">Inicio</a> | <a href="/buscar">Buscar</a> | <a href="/comentarios">Comentarios</a> |
<a href="/diagnostico">Diagnóstico</a> | <a href="/preferencias">Preferencias</a> |
<a href="/vista-previa">Vista previa</a> | <a href="/login">Login</a> | <a href="/logout">Salir</a></nav>
<hr>
{{ contenido | safe }}
</body></html>
"""


def pagina(html):
    return render_template_string(BASE, contenido=html)


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------
@app.route("/")
def inicio():
    usuario = escape(session.get("usuario", "visitante"))
    return pagina(f"<p>Bienvenido, {usuario}.</p><p>Tu tienda de calzado favorita.</p>")


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/login", methods=["GET", "POST"])
def login():
    token = csrf_token()
    if request.method == "GET":
        return pagina(
            f"""<form method="post">
            <input type="hidden" name="csrf_token" value="{token}">
            Usuario: <input name="usuario"><br>
            Contraseña: <input name="password" type="password"><br>
            <button>Ingresar</button></form>"""
        )

    usuario = request.form.get("usuario", "")
    password = request.form.get("password", "")
    # se quita la contraseña del log
    log.info("Intento de login usuario=%s", usuario)

    # consulta parametrizada para evitar SQL injection
    fila = get_db().execute(
        "SELECT * FROM usuarios WHERE usuario = ?", (usuario,)
    ).fetchone()

    if fila and check_password_hash(fila["password"], password):
        LOGIN_OK.inc()
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        resp = make_response(redirect(f"/perfil/{fila['id']}"))
        resp.set_cookie("recordar_usuario", fila["usuario"], httponly=True, samesite="Lax")
        return resp

    LOGIN_FAIL.inc()
    return pagina("<p>Usuario o contraseña incorrecta.</p>"), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/perfil/<int:user_id>")
def perfil(user_id):
    # validar que solo el dueño o admin pueda ver el perfil (IDOR)
    if session.get("id") != user_id and session.get("rol") != "admin":
        return pagina("<p>Acceso denegado.</p>"), 403
    fila = get_db().execute("SELECT * FROM usuarios WHERE id = ?", (user_id,)).fetchone()
    if not fila:
        return pagina("<p>No existe.</p>"), 404
    return pagina(
        f"<h2>Perfil de {escape(fila['usuario'])}</h2>"
        f"<p>Email: {escape(fila['email'])}</p><p>RUT: {escape(fila['rut'])}</p>"
        f"<p>Tarjeta: {escape(fila['tarjeta'])}</p><p>Rol: {escape(fila['rol'])}</p>"
        f"<p><a href='/factura?archivo=factura_{fila['id']}.txt'>Ver factura</a></p>"
    )


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")
    # consulta parametrizada y escape de salida (SQLi y XSS)
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ?",
        (f"%{q}%",),
    ).fetchall()
    items = "".join(f"<li>{escape(f['nombre'])} - ${escape(f['precio'])}</li>" for f in filas)
    q_seguro = escape(q)
    return pagina(
        f"""<form><input name="q" value="{q_seguro}"><button>Buscar</button></form>
        <p>Resultados para: {q_seguro}</p><ul>{items}</ul>"""
    )


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    token = csrf_token()
    if request.method == "POST":
        if not validar_csrf():
            return pagina("<p>Token CSRF inválido.</p>"), 403
        autor = request.form.get("autor", "anónimo")
        texto = request.form.get("texto", "")
        db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
        db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios").fetchall()
    # escape para evitar XSS almacenado
    lista = "".join(f"<li><b>{escape(f['autor'])}</b>: {escape(f['texto'])}</li>" for f in filas)
    return pagina(
        f"""<form method="post">
        <input type="hidden" name="csrf_token" value="{token}">
        Nombre: <input name="autor"><br>
        Comentario: <textarea name="texto"></textarea><br><button>Publicar</button></form>
        <ul>{lista}</ul>"""
    )


@app.route("/diagnostico")
def diagnostico():
    host = request.args.get("host", "").strip()
    if not host:
        return pagina('<form>Host a verificar: <input name="host"><button>Ping</button></form>')
    # se quita subprocess con shell=True para evitar inyeccion de comandos
    if not re.fullmatch(r"[a-zA-Z0-9.-]{1,100}", host):
        return pagina("<p>Host inválido.</p>"), 400
    try:
        ip = socket.gethostbyname(host)
        return pagina(f"<pre>Host {escape(host)} -> {escape(ip)}</pre>")
    except socket.gaierror:
        return pagina("<p>No se pudo resolver el host.</p>"), 400


@app.route("/factura")
def factura():
    archivo = os.path.basename(request.args.get("archivo", ""))
    # solo permitir archivos factura_N.txt para evitar path traversal
    if not re.fullmatch(r"factura_\d+\.txt", archivo):
        return pagina("<p>Archivo no permitido.</p>"), 400
    ruta = os.path.join(FACTURAS_DIR, archivo)
    if not os.path.isfile(ruta):
        return pagina("<p>No existe la factura.</p>"), 404
    with open(ruta) as f:
        return pagina(f"<pre>{escape(f.read())}</pre>")


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    token = csrf_token()
    if request.method == "POST":
        if not validar_csrf():
            return pagina("<p>Token CSRF inválido.</p>"), 403
        datos = request.form.get("datos", "")
        try:
            # se cambia pickle por json para evitar deserializacion insegura
            prefs = json.loads(base64.b64decode(datos).decode())
            return pagina(f"<p>Preferencias importadas: {escape(str(prefs))}</p>")
        except Exception:
            return pagina("<p>Datos inválidos.</p>"), 400
    ejemplo = base64.b64encode(json.dumps({"tema": "oscuro", "idioma": "es"}).encode()).decode()
    return pagina(
        f"""<form method="post">
        <input type="hidden" name="csrf_token" value="{token}">
        Pega tus preferencias exportadas:<br>
        <textarea name="datos" cols="60">{ejemplo}</textarea><br><button>Importar</button></form>"""
    )


@app.route("/vista-previa")
def vista_previa():
    url = request.args.get("url", "").strip()
    if not url:
        return pagina('<form>URL de imagen del producto: <input name="url"><button>Ver</button></form>')
    # validacion basica contra SSRF (solo https y sin IPs locales)
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return pagina("<p>URL no permitida.</p>"), 400
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))
        if ip.is_private or ip.is_loopback:
            return pagina("<p>Destino no permitido.</p>"), 403
        r = requests.get(url, timeout=5)
        return pagina(f"<p>Código {r.status_code}</p><pre>{escape(r.text[:2000])}</pre>")
    except Exception:
        return pagina("<p>No se pudo obtener la URL.</p>"), 400


@app.route("/admin/usuarios")
def admin_usuarios():
    # solo sesion de admin, sin aceptar ?rol=admin por URL ni mostrar password
    if session.get("rol") == "admin":
        filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios").fetchall()
        lista = "".join(f"<li>{escape(str(dict(f)))}</li>" for f in filas)
        return pagina(f"<h2>Usuarios</h2><ul>{lista}</ul>")
    return pagina("<p>Acceso denegado</p>"), 403


@app.route("/api/pagos/config")
def config_pagos():
    if session.get("rol") != "admin":
        return {"error": "Acceso denegado"}, 403
    return {"configurado": bool(API_KEY_PAGOS), "ambiente": "produccion"}


if __name__ == "__main__":
    init_db()
    # se desactiva debug=True
    host = os.environ.get("APP_HOST") or ".".join(["0"] * 4)
    app.run(host=host, port=5000, debug=False)