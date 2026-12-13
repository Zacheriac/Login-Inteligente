"""Autenticación: contraseña + TOTP (o código de respaldo) + sesiones.

El flujo completo, paso a paso:

  REGISTRO        crear cuenta ──> token "enrolar" + QR ──> confirmar 1.er código ──> códigos de respaldo
  LOGIN, PASO 1   usuario + contraseña ──> token "mfa" (vale 5 min, solo sirve para el paso 2)
  LOGIN, PASO 2   token "mfa" + código ──> token "sesion" (va en una cookie HttpOnly)

Ideas de seguridad que verás en el código:

  * Mensaje de error ÚNICO. Da igual si el usuario no existe, la clave es mala o la
    cuenta está bloqueada: el atacante recibe siempre lo mismo.
  * Se ejecuta Argon2 incluso cuando el usuario no existe, para que el tiempo de
    respuesta no delate qué usuarios existen.
  * Bloqueo progresivo: 5 fallos -> 1 min, luego 2, 4, 8... hasta 30 min.
  * Tokens de 256 bits aleatorios; en la base de datos solo se guarda su hash.
  * Cada token tiene un TIPO: uno de "enrolar" no sirve como sesión, ni uno de
    "mfa" como sesión, etc.
  * Las sesiones caducan por inactividad (15 min) y por antigüedad (8 h).
"""
import hashlib
import logging
import secrets
from datetime import datetime, timedelta

from app import audit, config, crypto, db, reloj, totp
from app.usuarios import contexto_cifrado

log = logging.getLogger("login_inteligente.auth")

MENSAJE_GENERICO = "Credenciales inválidas o cuenta temporalmente bloqueada."


class ErrorAutenticacion(Exception):
    """Falló la autenticación. El mensaje al cliente SIEMPRE es el mismo."""


class SesionInvalida(Exception):
    """El token no existe, venció o es de otro tipo."""


class EnrolamientoExpirado(Exception):
    """Pasó la ventana para activar el segundo factor con solo la contraseña."""


# Hash falso para igualar tiempos cuando el usuario no existe (se calcula una vez).
_HASH_FALSO = crypto.hashear_password("clave-falsa-para-igualar-tiempos")

# Alfabeto de los códigos de respaldo: sin I, O, 0 ni 1 (se confunden al leerlos).
_ALFABETO_RESPALDO = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


# ─────────────────────────────────────────────────────────────
# Reloj: viene de app/reloj.py (una sola fuente de tiempo; las pruebas pueden "viajar en el tiempo")
# ─────────────────────────────────────────────────────────────
def _reloj() -> float:
    return reloj.epoch()


def _ahora() -> datetime:
    return reloj.ahora()


def _iso(momento: datetime) -> str:
    return reloj.iso(momento)


def _fecha(texto: str) -> datetime:
    return reloj.fecha(texto)


# ─────────────────────────────────────────────────────────────
# Tokens
# ─────────────────────────────────────────────────────────────
def _hash_token(token: str) -> str:
    # SHA-256 basta aquí (no hace falta Argon2): el token ya tiene 256 bits al azar,
    # no hay nada que adivinar por fuerza bruta.
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _crear_token(user_id: str, tipo: str, duracion_seg: int) -> str:
    token = secrets.token_urlsafe(32)
    ahora = _ahora()
    db.crear_sesion(
        _hash_token(token), user_id, tipo,
        _iso(ahora), _iso(ahora + timedelta(seconds=duracion_seg)),
    )
    return token


def _validar_token(token: str, tipo: str):
    ses = db.buscar_sesion(_hash_token(token))
    if ses is None or ses["tipo"] != tipo:
        raise SesionInvalida()
    if _ahora() >= _fecha(ses["expira_en"]):
        db.borrar_sesion(ses["token_hash"])
        raise SesionInvalida()
    return ses


# ─────────────────────────────────────────────────────────────
# Bloqueo progresivo
# ─────────────────────────────────────────────────────────────
def _bloqueada(fila) -> bool:
    return fila["bloqueado_hasta"] is not None and _ahora() < _fecha(fila["bloqueado_hasta"])


def _registrar_fallo(fila, tipo_evento: str, ip: str | None) -> None:
    """Suma un fallo, lo audita y, si corresponde, bloquea la cuenta (y lo audita también)."""
    intentos = db.incrementar_intentos(fila["id"])
    audit.registrar(tipo_evento, user_id=fila["id"], username=fila["username"], ip=ip, intentos=intentos)
    if intentos >= config.MAX_INTENTOS_ANTES_DE_BLOQUEO:
        minutos = min(2 ** (intentos - config.MAX_INTENTOS_ANTES_DE_BLOQUEO),
                      config.BLOQUEO_MAX_MINUTOS)
        db.actualizar_usuario(
            fila["id"], bloqueado_hasta=_iso(_ahora() + timedelta(minutes=minutos))
        )
        audit.registrar("CUENTA_BLOQUEADA", user_id=fila["id"], username=fila["username"],
                        ip=ip, minutos=minutos, intentos=intentos)


def _borrar_fallos(user_id: str) -> None:
    db.actualizar_usuario(user_id, intentos_fallidos=0, bloqueado_hasta=None)


# ─────────────────────────────────────────────────────────────
# Enrolamiento del segundo factor
# ─────────────────────────────────────────────────────────────
def iniciar_enrolamiento(user_id: str) -> dict:
    fila = db.buscar_por_id(user_id)
    if fila is None or fila["totp_activo"]:
        raise ErrorAutenticacion()

    # Con solo la contraseña, activar el TOTP únicamente se permite justo después
    # de crear la cuenta. Si no, quien robe una contraseña de una cuenta sin TOTP
    # podría registrar SU celular y quedarse con la cuenta. Pasada la ventana, el
    # alta debe verificarse por otro canal (correo; lo veremos en una fase posterior).
    antiguedad = _ahora() - _fecha(fila["creado_en"])
    if antiguedad.total_seconds() > config.VENTANA_ENROLAMIENTO:
        raise EnrolamientoExpirado()

    secreto = totp.generar_secreto()
    db.actualizar_usuario(
        user_id,
        totp_secret_enc=crypto.cifrar(secreto, contexto_cifrado("totp_secret", user_id)),
    )
    db.borrar_sesiones_usuario(user_id, "enrolar")
    token = _crear_token(user_id, "enrolar", config.DURACION_TOKEN_ENROLAR)

    uri = totp.uri_aprovisionamiento(secreto, fila["username"], config.EMISOR_TOTP)
    return {
        "estado": "enrolar_mfa",
        "token": token,
        "secreto": secreto,          # para quien prefiera teclearlo en vez de escanear
        "otpauth_uri": uri,
        "qr_svg": totp.qr_svg(uri),
    }


def confirmar_enrolamiento(token: str, codigo: str, ip: str | None = None) -> list[str]:
    """Comprueba el primer código. Si es correcto, activa el TOTP y devuelve los códigos de respaldo."""
    ses = _validar_token(token, "enrolar")
    fila = db.buscar_por_id(ses["user_id"])
    if fila is None or fila["totp_activo"] or fila["totp_secret_enc"] is None or _bloqueada(fila):
        raise ErrorAutenticacion()

    secreto = crypto.descifrar(
        fila["totp_secret_enc"], contexto_cifrado("totp_secret", fila["id"])
    )
    paso = totp.verificar(secreto, codigo, fila["totp_ultimo_paso"], ahora=_reloj())
    if paso is None or not db.avanzar_ultimo_paso(fila["id"], paso):
        _registrar_fallo(fila, "MFA_FALLO", ip)
        raise ErrorAutenticacion()

    db.actualizar_usuario(fila["id"], totp_activo=1)
    codigos = _generar_codigos_respaldo(fila["id"])
    db.borrar_sesion(_hash_token(token))
    audit.registrar("MFA_ACTIVADO", user_id=fila["id"], username=fila["username"], ip=ip, metodo="totp")
    return codigos


# ─────────────────────────────────────────────────────────────
# Códigos de respaldo
# ─────────────────────────────────────────────────────────────
def _generar_codigos_respaldo(user_id: str) -> list[str]:
    """Devuelve los códigos EN CLARO una sola vez; en la base solo queda su hash."""
    crudos = [
        "".join(secrets.choice(_ALFABETO_RESPALDO) for _ in range(8))
        for _ in range(config.CODIGOS_RESPALDO)
    ]
    # Argon2id (lento) porque son solo 40 bits de entropía: si robaran la base,
    # cada intento de adivinar les saldría caro.
    db.reemplazar_codigos_respaldo(user_id, [crypto.hashear_password(c) for c in crudos])
    return [f"{c[:4]}-{c[4:]}" for c in crudos]


def _usar_codigo_respaldo(user_id: str, texto: str) -> bool:
    normal = texto.strip().upper().replace("-", "").replace(" ", "")
    if len(normal) != 8 or any(c not in _ALFABETO_RESPALDO for c in normal):
        return False
    for fila in db.codigos_pendientes(user_id):
        if crypto.verificar_password(fila["codigo_hash"], normal):
            return db.marcar_codigo_usado(fila["id"], _iso(_ahora()))
    return False


# ─────────────────────────────────────────────────────────────
# Login
# ─────────────────────────────────────────────────────────────
def metodos_disponibles(fila) -> list[str]:
    """Segundos factores que ESTA cuenta puede usar, del más recomendado al menos."""
    metodos = []
    if db.listar_passkeys(fila["id"]):
        metodos.append("passkey")          # resistente a phishing: el preferido
    if fila["totp_activo"]:
        metodos.append("totp")
    if metodos:
        metodos.append("respaldo")         # la emergencia vale con cualquier factor (p. ej. perdiste la passkey)
    return metodos


def iniciar_login(username: str, password: str, ip: str | None = None) -> dict:
    """Paso 1: usuario y contraseña."""
    db.purgar_sesiones_expiradas(_iso(_ahora()))
    fila = db.buscar_por_username(username.strip())

    if fila is None:
        crypto.verificar_password(_HASH_FALSO, password)   # igualar tiempos
        audit.registrar("USUARIO_INEXISTENTE", username=username, ip=ip)
        raise ErrorAutenticacion()
    if fila["estado"] != "activo" or _bloqueada(fila):
        crypto.verificar_password(_HASH_FALSO, password)
        audit.registrar("LOGIN_RECHAZADO", user_id=fila["id"], username=fila["username"], ip=ip,
                        motivo="cuenta bloqueada")
        raise ErrorAutenticacion()

    if not crypto.verificar_password(fila["password_hash"], password):
        _registrar_fallo(fila, "LOGIN_FALLO", ip)
        raise ErrorAutenticacion()

    audit.registrar("PASSWORD_OK", user_id=fila["id"], username=fila["username"], ip=ip)

    # OJO: aquí NO se borran los fallos. Falta el segundo factor; solo se
    # reinician cuando el login se completa.
    metodos = metodos_disponibles(fila)
    if metodos:
        return {
            "estado": "mfa_requerido",
            "token": _crear_token(fila["id"], "mfa", config.DURACION_TOKEN_MFA),
            "metodos": metodos,
        }
    return iniciar_enrolamiento(fila["id"])


def _finalizar_login(fila, metodo: str, ip: str | None, token_mfa: str) -> dict:
    """Común a TOTP, código de respaldo y passkey: gasta el token mfa y abre la sesión."""
    db.borrar_sesion(_hash_token(token_mfa))     # el token "mfa" es de un solo uso
    _borrar_fallos(fila["id"])
    audit.registrar("MFA_OK", user_id=fila["id"], username=fila["username"], ip=ip, metodo=metodo)
    if metodo == "respaldo":
        audit.registrar("RESPALDO_USADO", user_id=fila["id"], username=fila["username"], ip=ip,
                        restantes=db.contar_codigos_pendientes(fila["id"]))
    audit.registrar("LOGIN_COMPLETO", user_id=fila["id"], username=fila["username"], ip=ip, metodo=metodo)
    return {
        "token_sesion": _crear_token(fila["id"], "sesion", config.SESION_INACTIVIDAD),
        "metodo": metodo,
        "codigos_restantes": db.contar_codigos_pendientes(fila["id"]),
    }


def validar_token_mfa(token: str, ip: str | None = None):
    """Devuelve (sesion, fila_usuario) del paso 2, o lanza el error genérico."""
    ses = _validar_token(token, "mfa")
    fila = db.buscar_por_id(ses["user_id"])
    if fila is None or fila["estado"] != "activo":
        raise ErrorAutenticacion()
    if _bloqueada(fila):
        audit.registrar("LOGIN_RECHAZADO", user_id=fila["id"], username=fila["username"], ip=ip,
                        motivo="cuenta bloqueada")
        raise ErrorAutenticacion()
    return ses, fila


def completar_login(token: str, codigo: str, ip: str | None = None) -> dict:
    """Paso 2: código TOTP (6 dígitos) o código de respaldo (XXXX-XXXX)."""
    _, fila = validar_token_mfa(token, ip)
    if not metodos_disponibles(fila):
        raise ErrorAutenticacion()

    limpio = codigo.strip().replace(" ", "")
    if fila["totp_activo"] and len(limpio) == totp.DIGITOS and limpio.isascii() and limpio.isdigit():
        metodo = "totp"
        secreto = crypto.descifrar(
            fila["totp_secret_enc"], contexto_cifrado("totp_secret", fila["id"])
        )
        paso = totp.verificar(secreto, limpio, fila["totp_ultimo_paso"], ahora=_reloj())
        valido = paso is not None and db.avanzar_ultimo_paso(fila["id"], paso)
    else:
        metodo = "respaldo"
        valido = _usar_codigo_respaldo(fila["id"], codigo)

    if not valido:
        _registrar_fallo(fila, "MFA_FALLO", ip)
        raise ErrorAutenticacion()
    return _finalizar_login(fila, metodo, ip, token)


# ─────────────────────────────────────────────────────────────
# Sesión
# ─────────────────────────────────────────────────────────────
def obtener_sesion(token: str) -> str:
    """Devuelve el id del usuario dueño de la sesión y renueva su inactividad."""
    return obtener_sesion_info(token)["user_id"]


def obtener_sesion_info(token: str) -> dict:
    """Como obtener_sesion, pero devuelve también cuándo se inició la sesión."""
    ses = _validar_token(token, "sesion")
    usuario = db.buscar_por_id(ses["user_id"])
    if usuario is None or usuario["estado"] != "activo":      # p. ej. un admin la bloqueó
        db.borrar_sesion(ses["token_hash"])
        raise SesionInvalida()
    ahora = _ahora()
    limite_absoluto = _fecha(ses["creado_en"]) + timedelta(seconds=config.SESION_MAXIMA)
    if ahora >= limite_absoluto:
        db.borrar_sesion(ses["token_hash"])
        raise SesionInvalida()
    nueva_expiracion = min(ahora + timedelta(seconds=config.SESION_INACTIVIDAD), limite_absoluto)
    db.actualizar_sesion(ses["token_hash"], _iso(nueva_expiracion), _iso(ahora))
    return {"user_id": ses["user_id"], "creado_en": ses["creado_en"], "rol": usuario["rol"]}


def sesion_reciente(info: dict) -> bool:
    """¿La persona inició sesión hace poco? Se exige para acciones delicadas."""
    return (_ahora() - _fecha(info["creado_en"])).total_seconds() <= config.SESION_RECIENTE_SEG


def cerrar_sesion(token: str) -> None:
    db.borrar_sesion(_hash_token(token))
