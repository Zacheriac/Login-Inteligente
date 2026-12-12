"""Genera las dos claves del proyecto y las agrega a tu archivo .env.

Uso:  python scripts/generar_claves.py

IMPORTANTE: si pierdes CLAVE_CIFRADO, pierdes para siempre los datos cifrados
con ella. Por eso este script se niega a sobrescribir una clave existente.
Guarda una copia de tu .env en un lugar seguro y SEPARADO del repositorio
(por ejemplo, un gestor de contraseñas).
"""
import base64
import os
import secrets
import sys
from pathlib import Path

ENV = Path(__file__).resolve().parent.parent / ".env"


def nueva_clave() -> str:
    # 32 bytes = 256 bits, generados con el generador seguro del sistema operativo.
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def main() -> int:
    existente = ENV.read_text() if ENV.exists() else ""
    if "CLAVE_CIFRADO=" in existente and "CLAVE_CIFRADO=\n" not in existente:
        print("Ya hay una CLAVE_CIFRADO en .env. No la sobrescribo.")
        return 1

    # Modo "a": agrega al final y respeta lo que ya tengas (EMAIL_REMITENTE, etc.)
    with open(ENV, "a", encoding="utf-8") as f:
        if existente and not existente.endswith("\n"):
            f.write("\n")
        f.write(f"CLAVE_CIFRADO={nueva_clave()}\n")
        f.write(f"CLAVE_INDICES={nueva_clave()}\n")
    os.chmod(ENV, 0o600)  # solo tú puedes leer este archivo
    print(f"Claves agregadas a {ENV}")
    print("Haz una copia de seguridad de ese archivo fuera del repo.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
