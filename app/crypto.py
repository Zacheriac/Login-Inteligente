"""Criptografía del proyecto: hash de contraseñas, cifrado de datos e índices ciegos.

Tres herramientas distintas para tres problemas distintos:

  1. HASH (Argon2id)   -> contraseñas. Es de una sola vía: nadie, ni tú,
                          puede recuperar la contraseña original.
  2. CIFRADO (AES-GCM) -> datos que sí necesitas volver a leer (DNI, teléfono...).
                          Es reversible, pero solo con la clave.
  3. HMAC              -> "huella" repetible de un dato, para buscar o detectar
                          duplicados sin descifrar nada.
"""
import base64
import hashlib
import hmac
import os

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app import config

# ─────────────────────────────────────────────────────────────
# 1. CONTRASEÑAS (Argon2id)
# ─────────────────────────────────────────────────────────────
# Argon2id es lento A PROPÓSITO y gasta memoria: así, si alguien roba la base
# de datos, probar millones de contraseñas le sale carísimo.
# La librería genera una sal aleatoria por cada contraseña y la guarda dentro
# del texto del hash, por eso no necesitamos una columna "sal".
_hasher = PasswordHasher()


def hashear_password(password: str) -> str:
    return _hasher.hash(password)


def verificar_password(hash_guardado: str, password: str) -> bool:
    try:
        return _hasher.verify(hash_guardado, password)
    except (VerificationError, InvalidHashError):
        # No coincide, o el hash guardado está corrupto: en ambos casos, no entra.
        return False


# ─────────────────────────────────────────────────────────────
# 2. CIFRADO DE DATOS (AES-256-GCM)
# ─────────────────────────────────────────────────────────────
VERSION = "v1"  # si algún día rotas la clave, usarás "v2" y podrás migrar poco a poco
_LARGO_NONCE = 12  # tamaño estándar para GCM


class DatoAlteradoError(Exception):
    """El dato cifrado fue modificado, movido o se usó otra clave."""


def cifrar(texto: str, contexto: str) -> str:
    """Cifra `texto` y devuelve un string seguro para guardar en la base de datos.

    `contexto` es un dato asociado ("AAD"): no se cifra, pero queda amarrado al
    resultado. Si alguien copia este dato cifrado a otra fila u otro campo,
    el contexto ya no coincidirá y el descifrado fallará.
    """
    # El nonce es un número que NUNCA debe repetirse con la misma clave.
    # Por eso se genera al azar en cada cifrado.
    nonce = os.urandom(_LARGO_NONCE)
    aesgcm = AESGCM(config.clave_cifrado())
    cifrado = aesgcm.encrypt(nonce, texto.encode("utf-8"), contexto.encode("utf-8"))
    empaquetado = base64.urlsafe_b64encode(nonce + cifrado).decode("ascii")
    return f"{VERSION}:{empaquetado}"


def descifrar(token: str, contexto: str) -> str:
    version, _, cuerpo = token.partition(":")
    if version != VERSION:
        raise DatoAlteradoError(f"Versión de cifrado desconocida: {version!r}")
    try:
        crudo = base64.urlsafe_b64decode(cuerpo)
        nonce, cifrado = crudo[:_LARGO_NONCE], crudo[_LARGO_NONCE:]
        aesgcm = AESGCM(config.clave_cifrado())
        return aesgcm.decrypt(nonce, cifrado, contexto.encode("utf-8")).decode("utf-8")
    except (InvalidTag, ValueError):
        # GCM incluye una etiqueta de autenticación: si cambió un solo bit,
        # o el contexto es otro, llegamos aquí. Esto es INTEGRIDAD en acción.
        raise DatoAlteradoError("El dato cifrado fue alterado o no corresponde a este registro")


# ─────────────────────────────────────────────────────────────
# 3. ÍNDICE CIEGO (HMAC-SHA256)
# ─────────────────────────────────────────────────────────────
def indice_ciego(valor: str) -> str:
    """Huella repetible de un dato (por ejemplo, un DNI o un correo).

    Sirve para preguntar "¿ya existe este DNI?" sin guardar el DNI en claro
    ni descifrar toda la tabla. Usa una clave secreta: sin ella, un atacante
    no puede probar los 100 millones de DNI posibles y comparar.
    """
    normalizado = valor.strip().lower()
    return hmac.new(
        config.clave_indices(), normalizado.encode("utf-8"), hashlib.sha256
    ).hexdigest()
