"""Configuración y claves.

Regla de oro: las claves no viven en el código ni en Git. Viven en variables
de entorno (en local, el archivo .env, que está en .gitignore).

Usamos DOS claves distintas a propósito (separación de claves):
  - CLAVE_CIFRADO: para cifrar datos (AES-256-GCM).
  - CLAVE_INDICES: para los índices ciegos (HMAC).
Si una se vulnera, la otra sigue protegiendo lo suyo.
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
