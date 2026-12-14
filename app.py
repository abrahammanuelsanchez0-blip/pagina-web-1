
from http.server import HTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie, CookieError
from conexion import consultar
from urllib.parse import urlparse
import hashlib
import hmac
import json
import os
import re
import secrets
import time
 
CARPETA = os.path.dirname(os.path.abspath(__file__))
 
DURACION_SESION = 8 * 60 * 60      # la sesión dura 8 horas
MAX_INTENTOS = 5                   # intentos fallidos permitidos...
VENTANA_INTENTOS = 5 * 60          # ...cada 5 minutos
ITERACIONES = 200_000
SAL_FALSA = b"refind-sal-falsa"
 
sesiones = {}    # token -> {"usuario", "nombre", "expira"}
intentos = {}    # (ip, usuario) -> [momentos de intentos fallidos]
 
 
def calcular_hash(contrasena, sal):
    return hashlib.pbkdf2_hmac(
        "sha256", contrasena.encode("utf-8"), sal, ITERACIONES
    ).hex()
 
 
class Aplicacion(BaseHTTPRequestHandler):
 
    # ---------- Sesiones ----------
 
    def sesion_actual(self):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return None
 
        morsel = cookie.get("sesion")
        if not morsel:
            return None
 
        sesion = sesiones.get(morsel.value)
        if not sesion:
            return None
 
        if sesion["expira"] < time.time():
            sesiones.pop(morsel.value, None)
            return None
 
        return sesion
 
    def crear_sesion(self, cuenta):
        token = secrets.token_urlsafe(32)
        sesiones[token] = {
            "usuario": cuenta["usuario"],
            "nombre": cuenta["nombre"],
            "expira": time.time() + DURACION_SESION
        }
        return {
            "Set-Cookie": (
                f"sesion={token}; HttpOnly; SameSite=Strict; "
                f"Path=/; Max-Age={DURACION_SESION}"
            )
        }
 
    def buscar_cuenta(self, usuario):
        salida = consultar(
            "JSON.stringify(db.cuentas.findOne({usuario: "
            + json.dumps(usuario) + "}))"
        )
        return json.loads(salida)
 
    def demasiados_intentos(self, clave):
        ahora = time.time()
        recientes = [
            t for t in intentos.get(clave, [])
            if ahora - t < VENTANA_INTENTOS
        ]
        intentos[clave] = recientes
        return len(recientes) >= MAX_INTENTOS
 
    # ---------- Rutas GET ----------
 
    def do_GET(self):
        ruta = urlparse(self.path).path
        sesion = self.sesion_actual()
 
        if ruta == "/estilos.css":
            self.enviar_archivo("estilos.css", "text/css")
 
        elif ruta == "/login":
            if sesion:
                self.redirigir("/")
            else:
                self.enviar_archivo("login.html", "text/html")
 
        elif ruta == "/sesion":
            if not sesion:
                self.responder({"mensaje": "Inicia sesión"}, 401)
            else:
                self.responder({
                    "usuario": sesion["usuario"],
                    "nombre": sesion["nombre"]
                })
 
        elif ruta == "/":
            if not sesion:
                self.redirigir("/login")
            else:
                self.enviar_archivo("index.html", "text/html")
 
        elif ruta in ("/objetos", "/categorias", "/usuarios"):
 
            if not sesion:
                self.responder({"mensaje": "Inicia sesión"}, 401)
                return
 
            if ruta == "/objetos":
 
                comando = """
                    JSON.stringify(
                        db.objetos.aggregate([
                            {
                                $lookup: {
                                    from: "usuarios",
                                    localField: "usuario_id",
                                    foreignField: "_id",
                                    as: "usuario"
                                }
                            },
                            {
                                $addFields: {
                                    usuario_nombre: {
                                        $ifNull: [
                                            {
                                                $arrayElemAt: [
                                                    "$usuario.nombre", 0
                                                ]
                                            },
                                            "Sin nombre"
                                        ]
                                    }
                                }
                            },
                            {
                                $project: {
                                    usuario: 0
                                }
                            }
                        ]).toArray()
                    )
                """
 
                datos = consultar(comando)
 
            elif ruta == "/categorias":
                datos = consultar(
                    "JSON.stringify(db.categorias.find().toArray())"
                )
 
            else:
                datos = consultar(
                    "JSON.stringify(db.usuarios.find().toArray())"
                )
 
            self.responder(json.loads(datos))
 
        else:
            self.send_error(404)
 
    # ---------- Rutas POST ----------
 
    def do_POST(self):
        try:
            longitud = int(self.headers["Content-Length"])
            if longitud > 100_000:
                raise ValueError("Solicitud demasiado grande")
 
            cuerpo = self.rfile.read(longitud)
            datos = json.loads(cuerpo) if cuerpo else {}
            ruta = urlparse(self.path).path
            sesion = self.sesion_actual()
 
            if ruta == "/login":
                self.iniciar_sesion(datos)
                return
 
            if ruta == "/crear-cuenta":
                self.crear_cuenta(datos)
                return
 
            if ruta == "/salir":
                cookie = SimpleCookie(self.headers.get("Cookie", ""))
                if "sesion" in cookie:
                    sesiones.pop(cookie["sesion"].value, None)
                self.responder(
                    {"mensaje": "Sesión cerrada"},
                    cabeceras={
                        "Set-Cookie": (
                            "sesion=; HttpOnly; SameSite=Strict; "
                            "Path=/; Max-Age=0"
                        )
                    }
                )
                return
 
            # Desde aquí, todas las rutas exigen sesión iniciada
            if ruta in ("/registrar", "/modificar", "/eliminar") \
                    and not sesion:
                self.responder({"mensaje": "Inicia sesión"}, 401)
                return
 
            if ruta == "/registrar":
 
                # El nombre sale de la cuenta, no del formulario
                nombre_usuario = sesion["nombre"]
                contacto = datos["contacto"].strip()
 
                if not contacto:
                    self.responder(
                        {"mensaje": "Escribe tu medio de contacto"},
                        400
                    )
                    return
 
                objeto = {
                    "nombre": datos["nombre"],
                    "descripcion": datos["descripcion"],
                    "ubicacion": datos["ubicacion"],
                    "fecha": datos["fecha"],
                    "tipo_reporte": datos["tipo_reporte"],
                    "contacto": contacto,
                    "estado": "Pendiente"
                }
 
                categoria = datos["categoria_id"]
 
                if not self.id_valido(categoria):
                    raise ValueError("Categoria incorrecta")
 
                comando = (
                    "let nombre = " + json.dumps(nombre_usuario) + ";"
                    "let usuario = db.usuarios.findOne({nombre: nombre});"
                    "if (!usuario) {"
                    "let nuevo = db.usuarios.insertOne({nombre: nombre});"
                    "usuario = {_id: nuevo.insertedId};"
                    "}"
                    "let objeto = " + json.dumps(objeto) + ";"
                    "objeto.categoria_id = ObjectId('" + categoria + "');"
                    "objeto.usuario_id = usuario._id;"
                    "db.objetos.insertOne(objeto);"
                )
 
                consultar(comando)
 
                self.responder({
                    "mensaje": "Objeto registrado correctamente"
                })
 
            elif ruta == "/modificar":
 
                identificador = datos["id"]
                estado = datos["estado"]
 
                if not self.id_valido(identificador):
                    raise ValueError("Identificador incorrecto")
 
                if estado not in ["Pendiente", "Entregado"]:
                    raise ValueError("Estado incorrecto")
 
                comando = (
                    "db.objetos.updateOne("
                    "{_id: ObjectId('" + identificador + "')},"
                    "{$set: {estado: " + json.dumps(estado) + "}})"
                )
 
                consultar(comando)
 
                self.responder({
                    "mensaje": "Estado actualizado correctamente"
                })
 
            elif ruta == "/eliminar":
 
                identificador = datos["id"]
 
                if not self.id_valido(identificador):
                    raise ValueError("Identificador incorrecto")
 
                cantidad = consultar(
                    "db.reclamaciones.countDocuments("
                    "{objeto_id: ObjectId('" + identificador + "')})"
                )
 
                if int(cantidad.strip()) > 0:
                    self.responder(
                        {"mensaje": "El objeto tiene reclamaciones"},
                        409
                    )
                    return
 
                consultar(
                    "db.objetos.deleteOne("
                    "{_id: ObjectId('" + identificador + "')})"
                )
 
                self.responder({
                    "mensaje": "Objeto eliminado correctamente"
                })
 
            else:
                self.send_error(404)
 
        except Exception:
            self.responder(
                {"mensaje": "Error en la operacion"},
                400
            )
 
    # ---------- Cuentas ----------
 
    def iniciar_sesion(self, datos):
        usuario = str(datos.get("usuario", "")).strip().lower()
        contrasena = str(datos.get("contrasena", ""))
        clave = (self.client_address[0], usuario)
 
        if self.demasiados_intentos(clave):
            self.responder(
                {"mensaje": "Demasiados intentos. Espera unos minutos."},
                429
            )
            return
 
        cuenta = None
        if re.fullmatch(r"[a-z0-9_.-]{3,30}", usuario):
            cuenta = self.buscar_cuenta(usuario)
 
        # Se calcula el hash aunque la cuenta no exista, para que
        # la respuesta tarde lo mismo y no revele qué usuarios hay
        sal = bytes.fromhex(cuenta["sal"]) if cuenta else SAL_FALSA
        calculado = calcular_hash(contrasena, sal)
        esperado = cuenta["hash"] if cuenta else ""
 
        if not cuenta or not hmac.compare_digest(calculado, esperado):
            intentos.setdefault(clave, []).append(time.time())
            self.responder(
                {"mensaje": "Usuario o contraseña incorrectos"}, 401
            )
            return
 
        intentos.pop(clave, None)
        cabeceras = self.crear_sesion(cuenta)
        self.responder({"mensaje": "Bienvenido"}, cabeceras=cabeceras)
 
    def crear_cuenta(self, datos):
        nombre = " ".join(str(datos.get("nombre", "")).split())
        usuario = str(datos.get("usuario", "")).strip().lower()
        contrasena = str(datos.get("contrasena", ""))
 
        if not 3 <= len(nombre) <= 80:
            self.responder(
                {"mensaje": "Escribe tu nombre completo"}, 400
            )
            return
 
        if not re.fullmatch(r"[a-z0-9_.-]{3,30}", usuario):
            self.responder(
                {"mensaje": "El usuario debe tener de 3 a 30 caracteres: "
                            "letras, números, punto, guion o guion bajo"},
                400
            )
            return
 
        if not 8 <= len(contrasena) <= 128:
            self.responder(
                {"mensaje": "La contraseña debe tener al menos 8 caracteres"},
                400
            )
            return
 
        if self.buscar_cuenta(usuario):
            self.responder({"mensaje": "Ese usuario ya existe"}, 409)
            return
 
        sal = secrets.token_bytes(16)
        cuenta = {
            "usuario": usuario,
            "nombre": nombre,
            "sal": sal.hex(),
            "hash": calcular_hash(contrasena, sal)
        }
 
        consultar(
            "let cuenta = " + json.dumps(cuenta) + ";"
            "cuenta.creada = new Date();"
            "db.cuentas.insertOne(cuenta);"
        )
 
        cabeceras = self.crear_sesion(cuenta)
        self.responder(
            {"mensaje": "Cuenta creada correctamente"},
            201,
            cabeceras
        )
 
    # ---------- Utilidades ----------
 
    def id_valido(self, identificador):
        return isinstance(identificador, str) and bool(
            re.fullmatch(r"[a-fA-F0-9]{24}", identificador)
        )
 
    def responder(self, datos, codigo=200, cabeceras=None):
        self.send_response(codigo)
        self.send_header(
            "Content-Type", "application/json; charset=utf-8"
        )
        self.send_header("Cache-Control", "no-store")
        for nombre, valor in (cabeceras or {}).items():
            self.send_header(nombre, valor)
        self.end_headers()
        self.wfile.write(json.dumps(datos).encode("utf-8"))
 
    def redirigir(self, destino):
        self.send_response(302)
        self.send_header("Location", destino)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
 
    def enviar_archivo(self, archivo, tipo):
        with open(os.path.join(CARPETA, archivo), "rb") as contenido:
            self.send_response(200)
            self.send_header(
                "Content-Type", tipo + "; charset=utf-8"
            )
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(contenido.read())
 
 
# El usuario es único: MongoDB lo garantiza con un índice
try:
    consultar("db.cuentas.createIndex({usuario: 1}, {unique: true})")
except RuntimeError:
    print("Aviso: no se pudo crear el índice de cuentas")
 
servidor = HTTPServer(("0.0.0.0", 8000), Aplicacion)
 
print("ReFind iniciado correctamente")
print("http://localhost:8000")
 
try:
    servidor.serve_forever()
except KeyboardInterrupt:
    print("\nServidor detenido correctamente")
finally:
    servidor.server_close()
 