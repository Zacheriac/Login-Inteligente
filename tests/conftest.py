import base64
import os

import pytest


@pytest.fixture(autouse=True)
def entorno_aislado(monkeypatch, tmp_path):
    """Cada prueba usa claves nuevas y su propia base de datos temporal."""
    for nombre in ("CLAVE_CIFRADO", "CLAVE_INDICES"):
        monkeypatch.setenv(nombre, base64.urlsafe_b64encode(os.urandom(32)).decode())
    monkeypatch.setenv("LOGIN_DB_PATH", str(tmp_path / "prueba.db"))

    from app import db
    db.inicializar()
