import base64
import os

import pytest


@pytest.fixture(autouse=True)
def entorno_aislado(monkeypatch, tmp_path):
    """Cada prueba usa claves nuevas, su propia base de datos temporal y el limitador en cero."""
    for nombre in ("CLAVE_CIFRADO", "CLAVE_INDICES"):
        monkeypatch.setenv(nombre, base64.urlsafe_b64encode(os.urandom(32)).decode())
    monkeypatch.setenv("LOGIN_DB_PATH", str(tmp_path / "prueba.db"))

    from app import db
    from app.limitador import limitador_auth
    db.inicializar()
    limitador_auth.reiniciar()


@pytest.fixture
def reloj(monkeypatch):
    """Reloj controlable: reloj(30) avanza 30 segundos; reloj.ahora() da la hora simulada."""
    import time
    from app import reloj as reloj_mod
    estado = {"desfase": 0.0}
    base = time.time()
    monkeypatch.setattr(reloj_mod, "epoch", lambda: base + estado["desfase"])

    def avanzar(segundos):
        estado["desfase"] += segundos

    avanzar.ahora = lambda: base + estado["desfase"]
    return avanzar
