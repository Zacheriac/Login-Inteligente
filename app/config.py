"""Configuración, claves y parámetros de seguridad.

Regla de oro: las claves no viven en el código ni en Git. Viven en variables
de entorno (en local, el archivo .env, que está en .gitignore).

Usamos DOS claves distintas a propósito (separación de claves):
  - CLAVE_CIFRADO: para cifrar datos (AES-256-GCM).
  - CLAVE_INDICES: para los índices ciegos (HMAC).
Si una se filtra, la otra sigue protegiendo lo suyo.
"""
import base64
import os
from pathlib import Path

from dotenv import load_dotenv

RAIZ = Path(__file__).resolve().parent.parent
load_dotenv(RAIZ / ".env")


class ConfiguracionError(RuntimeError):
    """Falta algo en la configuración (por ejemplo, una clave)."""


def _leer_clave(nombre: str) -> bytes:
    valor = os.environ.get(nombre)
    if not valor:
        raise ConfiguracionError(
            f"Falta {nombre}. Ejecuta: python scripts/generar_claves.py"
        )
    try:
        clave = base64.urlsafe_b64decode(valor)
    except Exception:
        raise ConfiguracionError(f"{nombre} no es base64 válido")
    if len(clave) != 32:
        raise ConfiguracionError(f"{nombre} debe tener 32 bytes (256 bits)")
    return clave


# Se leen cada vez que se piden (no al importar) para que las pruebas
# puedan cambiar las claves sin tocar el .env real.
def clave_cifrado() -> bytes:
    return _leer_clave("CLAVE_CIFRADO")


def clave_indices() -> bytes:
    return _leer_clave("CLAVE_INDICES")


def ruta_db() -> Path:
    return Path(os.environ.get("LOGIN_DB_PATH", RAIZ / "data" / "login.db"))


def es_desarrollo() -> bool:
    return os.environ.get("ENTORNO", "desarrollo").lower() != "produccion"


def cookie_segura() -> bool:
    """True = la cookie de sesión solo viaja por HTTPS. Obligatorio en producción."""
    return os.environ.get("COOKIE_SECURE", "false").lower() == "true"


# ─────────────────────────────────────────────────────────────
# Parámetros de seguridad (todos juntos para poder explicarlos y ajustarlos)
# ─────────────────────────────────────────────────────────────
EMISOR_TOTP = "Login Inteligente"   # nombre que verás en Google Authenticator

# Bloqueo progresivo: tras N fallos seguidos, 1 min; luego 2, 4, 8... hasta el tope.
MAX_INTENTOS_ANTES_DE_BLOQUEO = 5
BLOQUEO_MAX_MINUTOS = 30

# Duración (en segundos) de cada tipo de token
DURACION_TOKEN_MFA = 300            # entre "contraseña correcta" y "código TOTP"
DURACION_TOKEN_ENROLAR = 900        # para escanear el QR y confirmar el primer código
VENTANA_ENROLAMIENTO = 3600         # tiempo máximo, desde crear la cuenta, para activar el TOTP
SESION_INACTIVIDAD = 900            # sesión muere tras 15 min sin usarse
SESION_MAXIMA = 28800               # y como máximo vive 8 h aunque la uses sin parar

CODIGOS_RESPALDO = 10

# Límite de peticiones por IP a /auth/* (ventana deslizante)
LIMITE_PETICIONES_AUTH = 30
VENTANA_LIMITE_SEG = 60

# ─────────────────────────────────────────────────────────────
# Fase 3: auditoría y alertas
# ─────────────────────────────────────────────────────────────
VENTANA_ALERTAS_MIN = 10            # ventana de tiempo para contar eventos sospechosos
UMBRAL_USUARIOS_INEXISTENTES = 5    # >= N usuarios que no existen desde una IP -> escaneo
UMBRAL_SPRAYING = 3                 # >= N usernames distintos fallando desde una IP -> password spraying
UMBRAL_FALLOS_MFA = 3               # >= N fallos del 2.º factor (con la clave correcta) en la ventana
UMBRAL_LIMITE_EXCEDIDO = 3          # >= N respuestas 429 de una IP en la ventana
INTERVALO_VIGILANTE_SEG = 60        # cada cuánto el vigilante revisa la cadena de auditoría
LARGO_MAX_DETALLE = 200             # los textos que van al registro se recortan (evita inflarlo)


def _entero(nombre: str, defecto: int) -> int:
    try:
        return int(os.environ.get(nombre, defecto))
    except ValueError:
        return defecto


# ─────────────────────────────────────────────────────────────
# Fase 2b/4: passkeys, origen permitido, proxy, correo de alertas
# ─────────────────────────────────────────────────────────────
def webauthn_rp_id() -> str:
    """Dominio al que quedan atadas las passkeys. En local: localhost. En producción: tu dominio."""
    return os.environ.get("WEBAUTHN_RP_ID", "localhost")


def webauthn_origen() -> str:
    """Origen exacto desde el que se abre la web (esquema + host + puerto)."""
    return os.environ.get("WEBAUTHN_ORIGIN", "http://localhost:8000")


RP_NOMBRE = "Login Inteligente"
DURACION_DESAFIO = 300              # el desafío WebAuthn vale 5 min y se usa una sola vez
SESION_RECIENTE_SEG = 600           # acciones delicadas exigen haber iniciado sesión hace <= 10 min
MAX_PASSKEYS = 10


def proxies_confiables() -> int:
    """Cuántos proxies (de la plataforma de hosting) hay delante de la app. 0 = ninguno."""
    return _entero("PROXIES_CONFIABLES", 0)


def email_alertas() -> tuple[str, str, str] | None:
    """(remitente, app_password, destinatario) si el correo de alertas está configurado."""
    rem = os.environ.get("EMAIL_REMITENTE", "")
    pw = os.environ.get("APP_PASSWORD", "")
    dest = os.environ.get("EMAIL_ADMIN", "") or rem
    return (rem, pw, dest) if rem and pw and dest else None


def origenes_permitidos() -> set[str]:
    """Orígenes desde los que se aceptan peticiones que cambian algo (POST/PUT/DELETE).

    Es una segunda barrera contra CSRF, además de la cookie SameSite=Strict.
    """
    extra = {o.strip() for o in os.environ.get("ORIGENES_PERMITIDOS", "").split(",") if o.strip()}
    return {webauthn_origen(), *extra}


def admin_inicial() -> str:
    """Usuario a promover a admin al arrancar, SOLO si todavía no existe ningún admin.

    Sirve para hostings gratuitos que no dan terminal (donde no puedes correr crear_admin.py).
    Úsalo así: despliega, registra tu cuenta cuanto antes, pon ADMIN_INICIAL=tu_usuario y reinicia.
    Después de convertirte en admin puedes borrar la variable: con un admin ya existente se ignora.
    """
    return os.environ.get("ADMIN_INICIAL", "").strip()
