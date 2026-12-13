"""Funciones de ayuda compartidas por las pruebas de las fases 3 y 4."""
from app import db, totp

BASE = dict(
    password="Una-clave-larga-y-unica-2026",
    nombre="Ana Prueba",
    telefono="987654321",
    tarjeta="4111 1111 1111 1111",
)


def datos_registro(n: int = 1, **cambios) -> dict:
    """Cuenta de prueba n (usuario, correo y DNI distintos para cada n)."""
    d = dict(BASE, username=f"ana_{n}", email=f"ana{n}@example.com", dni=f"{12345670 + n:08d}")
    d.update(cambios)
    return d


def ip(n: int) -> dict:
    """Cabecera para simular otra IP (requiere PROXIES_CONFIABLES=1; ver fixture 'proxy')."""
    return {"X-Forwarded-For": f"10.0.0.{n}"}


def registrar_con_totp(cliente, reloj, n=1, **cambios):
    """Crea la cuenta, activa TOTP y devuelve (datos, secreto, codigos_respaldo)."""
    datos = datos_registro(n, **cambios)
    r = cliente.post("/auth/registro", json=datos)
    assert r.status_code == 201, r.text
    secreto = r.json()["secreto"]
    codigo = totp.codigo_para_paso(secreto, totp.paso_actual(reloj.ahora()))
    r = cliente.post("/auth/mfa/activar", json={"token": r.json()["token"], "codigo": codigo})
    assert r.status_code == 200, r.text
    return datos, secreto, r.json()["codigos_respaldo"]


def login_con_totp(cliente, reloj, datos, secreto, cabeceras=None):
    r = cliente.post("/auth/login", json={"username": datos["username"], "password": datos["password"]},
                     headers=cabeceras)
    assert r.status_code == 200, r.text
    reloj(30)    # pasa al siguiente código (el anterior ya se usó: anti-replay)
    codigo = totp.codigo_para_paso(secreto, totp.paso_actual(reloj.ahora()))
    return cliente.post("/auth/login/mfa", json={"token": r.json()["token"], "codigo": codigo},
                        headers=cabeceras)


def hacer_admin(username: str) -> None:
    fila = db.buscar_por_username(username)
    db.actualizar_usuario(fila["id"], rol="admin")
