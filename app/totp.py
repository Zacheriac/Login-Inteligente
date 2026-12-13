"""TOTP (RFC 6238) implementado a mano, para que entiendas qué hace Google Authenticator.

La idea en cristiano:
  1. Tú y el servidor comparten UN secreto (lo pasas una sola vez, con el QR).
  2. Ambos miden el tiempo en "pasos" de 30 segundos:  paso = segundos_unix // 30
  3. Ambos calculan  HMAC-SHA1(secreto, paso)  y lo recortan a 6 dígitos.
  4. Si los dos llegan al mismo número, eres tú. El código cambia cada 30 s y
     NUNCA viaja por la red hasta que lo escribes.

Por eso funciona sin internet en tu celular: solo necesita el secreto y la hora.

Defensas añadidas aquí:
  - Ventana de ±1 paso: tolera relojes desfasados unos segundos (y el tiempo
    que tardas en escribir), sin abrir demasiado la puerta.
  - Anti-replay: un código ya usado no vale otra vez (ultimo_paso_usado).
  - Comparación en tiempo constante (hmac.compare_digest).
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

PASO_SEGUNDOS = 30
DIGITOS = 6
VENTANA = 1  # pasos aceptados hacia atrás y hacia adelante


def generar_secreto() -> str:
    """160 bits aleatorios en base32 (el formato que entienden las apps)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _decodificar(secreto_b32: str) -> bytes:
    relleno = "=" * (-len(secreto_b32) % 8)
    return base64.b32decode(secreto_b32.upper() + relleno)


def truncar(digest: bytes, digitos: int = DIGITOS) -> str:
    """Truncamiento dinámico (RFC 4226 §5.3): de 20 bytes a un número corto.

    (Esta es la función del ejercicio 2: aquí está mi versión para que el
    proyecto funcione, pero tú escribes la tuya en ejercicios/.)
    """
    desplazamiento = digest[-1] & 0x0F                          # último nibble = dónde cortar
    bloque = struct.unpack(">I", digest[desplazamiento:desplazamiento + 4])[0]
    bloque &= 0x7FFFFFFF                                        # quita el bit de signo
    return str(bloque % 10 ** digitos).zfill(digitos)           # zfill: conserva ceros a la izquierda


def codigo_para_paso(secreto_b32: str, paso: int, digitos: int = DIGITOS) -> str:
    mensaje = struct.pack(">Q", paso)                           # el paso como entero de 8 bytes
    digest = hmac.new(_decodificar(secreto_b32), mensaje, hashlib.sha1).digest()
    return truncar(digest, digitos)


def paso_actual(ahora: float | None = None) -> int:
    return int((time.time() if ahora is None else ahora) // PASO_SEGUNDOS)


def verificar(secreto_b32: str, codigo: str, ultimo_paso_usado: int | None = None,
              ahora: float | None = None) -> int | None:
    """Devuelve el paso que coincidió (para guardarlo como "usado"), o None si no vale."""
    codigo = codigo.strip().replace(" ", "")
    if not (len(codigo) == DIGITOS and codigo.isascii() and codigo.isdigit()):
        return None

    actual = paso_actual(ahora)
    encontrado = None
    # Se recorren TODOS los pasos de la ventana aunque ya haya coincidencia,
    # para que el tiempo de respuesta no delate cuál acertó.
    for paso in range(actual - VENTANA, actual + VENTANA + 1):
        coincide = hmac.compare_digest(codigo_para_paso(secreto_b32, paso), codigo)
        if coincide and encontrado is None:
            if ultimo_paso_usado is None or paso > ultimo_paso_usado:
                encontrado = paso
    return encontrado


def uri_aprovisionamiento(secreto_b32: str, cuenta: str, emisor: str) -> str:
    """El texto que va dentro del QR. Google Authenticator y similares lo entienden."""
    etiqueta = f"{quote(emisor, safe='')}:{quote(cuenta, safe='')}"
    return (
        f"otpauth://totp/{etiqueta}?secret={secreto_b32}"
        f"&issuer={quote(emisor, safe='')}&algorithm=SHA1&digits={DIGITOS}&period={PASO_SEGUNDOS}"
    )


def qr_svg(uri: str) -> str:
    """Dibuja el QR como SVG (texto), sin guardar ninguna imagen en disco."""
    import segno
    return segno.make(uri, error="m").svg_inline(scale=5, border=2)
