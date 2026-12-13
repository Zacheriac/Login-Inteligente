import base64
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import auth, config, reloj as reloj_mod, totp
from app.api import api

REG = dict(
    username="ana_api",
    password="Una-clave-larga-y-unica-2026",
    nombre="Ana Prueba",
    email="ana@example.com",
    telefono="987654321",
    dni="12345678",
    tarjeta="4111 1111 1111 1111",
)
LOGIN = {"username": REG["username"], "password": REG["password"]}


# ─────────────────────────────────────────────────────────────
# Ayudas
# ─────────────────────────────────────────────────────────────
@pytest.fixture
def cliente():
    return TestClient(api)


@pytest.fixture
def reloj(monkeypatch):
    """Reloj controlable: reloj(30) avanza 30 segundos; reloj.ahora() da la hora simulada."""
    estado = {"desfase": 0.0}
    base = time.time()
    monkeypatch.setattr(reloj_mod, "epoch", lambda: base + estado["desfase"])

    def avanzar(segundos):
        estado["desfase"] += segundos

    avanzar.ahora = lambda: base + estado["desfase"]
    return avanzar


def codigo_valido(secreto, reloj):
    return totp.codigo_para_paso(secreto, totp.paso_actual(reloj.ahora()))


def codigo_invalido(secreto, reloj):
    """Un código de 6 dígitos que seguro NO vale en la ventana actual."""
    validos = {totp.codigo_para_paso(secreto, totp.paso_actual(reloj.ahora()) + d) for d in range(-3, 4)}
    return next(c for c in ("000000", "111111", "222222") if c not in validos)


def registrar_y_activar(cliente, reloj, **cambios):
    r = cliente.post("/auth/registro", json={**REG, **cambios})
    assert r.status_code == 201, r.text
    datos = r.json()
    secreto = datos["secreto"]
    r2 = cliente.post("/auth/mfa/activar",
                      json={"token": datos["token"], "codigo": codigo_valido(secreto, reloj)})
    assert r2.status_code == 200, r2.text
    return secreto, r2.json()["codigos_respaldo"]


def paso1(cliente, **cambios):
    return cliente.post("/auth/login", json={**LOGIN, **cambios})


def login_completo(cliente, secreto, reloj):
    """Login de 2 pasos. Avanza 30 s antes para usar un código de un paso nuevo (anti-replay)."""
    r = paso1(cliente)
    assert r.status_code == 200 and r.json()["estado"] == "mfa_requerido", r.text
    reloj(30)
    return cliente.post("/auth/login/mfa",
                        json={"token": r.json()["token"], "codigo": codigo_valido(secreto, reloj)})


def bytes_de_la_base():
    ruta = config.ruta_db()
    contenido = b""
    for sufijo in ("", "-wal"):
        archivo = Path(str(ruta) + sufijo)
        if archivo.exists():
            contenido += archivo.read_bytes()
    return contenido


# ─────────────────────────────────────────────────────────────
# TOTP (unitarias)
# ─────────────────────────────────────────────────────────────
SECRETO_RFC = base64.b32encode(b"12345678901234567890").decode()


@pytest.mark.parametrize("segundos,esperado", [
    (59, "287082"), (1111111109, "081804"), (1111111111, "050471"),
    (1234567890, "005924"), (2000000000, "279037"), (20000000000, "353130"),
])
def test_totp_vectores_oficiales_rfc6238(segundos, esperado):
    assert totp.codigo_para_paso(SECRETO_RFC, totp.paso_actual(segundos)) == esperado


def test_totp_ventana_de_mas_menos_un_paso():
    p = 1000
    ahora = p * 30 + 5
    cod = lambda paso: totp.codigo_para_paso(SECRETO_RFC, paso)
    assert totp.verificar(SECRETO_RFC, cod(p), ahora=ahora) == p
    assert totp.verificar(SECRETO_RFC, cod(p - 1), ahora=ahora) == p - 1
    assert totp.verificar(SECRETO_RFC, cod(p + 1), ahora=ahora) == p + 1
    assert totp.verificar(SECRETO_RFC, cod(p - 2), ahora=ahora) is None
    assert totp.verificar(SECRETO_RFC, cod(p + 2), ahora=ahora) is None


def test_totp_anti_replay():
    p = 1000
    cod = totp.codigo_para_paso(SECRETO_RFC, p)
    assert totp.verificar(SECRETO_RFC, cod, ultimo_paso_usado=p, ahora=p * 30) is None
    assert totp.verificar(SECRETO_RFC, cod, ultimo_paso_usado=p - 1, ahora=p * 30) == p


def test_totp_rechaza_formatos_raros():
    for malo in ("", "12345", "1234567", "abcdef", "12 34", "١٢٣٤٥٦"):
        assert totp.verificar(SECRETO_RFC, malo, ahora=59) is None


def test_totp_uri_para_la_app():
    uri = totp.uri_aprovisionamiento("ABC234", "ana_api", "Login Inteligente")
    assert uri.startswith("otpauth://totp/Login%20Inteligente:ana_api?")
    assert "secret=ABC234" in uri and "issuer=Login%20Inteligente" in uri


# ─────────────────────────────────────────────────────────────
# Registro y activación del segundo factor
# ─────────────────────────────────────────────────────────────
def test_registro_devuelve_qr_y_el_secreto_no_queda_en_claro(cliente, reloj):
    r = cliente.post("/auth/registro", json=REG)
    assert r.status_code == 201
    datos = r.json()
    assert datos["estado"] == "enrolar_mfa"
    assert datos["otpauth_uri"].startswith("otpauth://totp/")
    assert datos["qr_svg"].startswith("<svg")
    assert datos["secreto"].encode() not in bytes_de_la_base()
    assert datos["token"].encode() not in bytes_de_la_base()


def test_activar_mfa_entrega_10_codigos_de_respaldo(cliente, reloj):
    _, codigos = registrar_y_activar(cliente, reloj)
    assert len(codigos) == config.CODIGOS_RESPALDO == len(set(codigos))
    assert all(len(c) == 9 and c[4] == "-" for c in codigos)
    en_disco = bytes_de_la_base()
    for c in codigos:
        assert c.encode() not in en_disco and c.replace("-", "").encode() not in en_disco


def test_activar_con_codigo_malo_falla(cliente, reloj):
    datos = cliente.post("/auth/registro", json=REG).json()
    r = cliente.post("/auth/mfa/activar",
                     json={"token": datos["token"], "codigo": codigo_invalido(datos["secreto"], reloj)})
    assert r.status_code == 401


def test_registro_rechaza_tarjeta_que_no_pasa_luhn(cliente):
    r = cliente.post("/auth/registro", json={**REG, "tarjeta": "4111 1111 1111 1112"})
    assert r.status_code == 422


def test_registro_rechaza_digitos_de_otros_alfabetos(cliente):
    r = cliente.post("/auth/registro", json={**REG, "dni": "١٢٣٤٥٦٧٨"})
    assert r.status_code == 422


def test_registro_rechaza_campos_extra_mass_assignment(cliente):
    r = cliente.post("/auth/registro", json={**REG, "rol": "admin"})
    assert r.status_code == 422


def test_registro_rechaza_password_gigante(cliente):
    r = cliente.post("/auth/registro", json={**REG, "password": "a1" * 65})
    assert r.status_code == 422


def test_registro_duplicado_da_mensaje_generico(cliente):
    assert cliente.post("/auth/registro", json=REG).status_code == 201
    r = cliente.post("/auth/registro", json={**REG, "username": "otra_ana", "email": "otra@example.com"})
    assert r.status_code == 409          # mismo DNI
    assert "dni" not in r.text.lower()   # no revela cuál dato chocó


# ─────────────────────────────────────────────────────────────
# Login completo
# ─────────────────────────────────────────────────────────────
def test_login_completo_y_endpoint_protegido(cliente, reloj):
    secreto, _ = registrar_y_activar(cliente, reloj)
    assert cliente.get("/me").status_code == 401

    r = login_completo(cliente, secreto, reloj)
    assert r.status_code == 200 and r.json()["metodo"] == "totp"

    yo = cliente.get("/me")
    assert yo.status_code == 200
    datos = yo.json()
    assert datos["dni"] == "******78"
    assert datos["email"] == "a***@example.com"
    assert datos["tarjeta"] == "**** **** **** 1111"
    assert "12345678" not in yo.text and "4111111111111111" not in yo.text

    assert cliente.post("/auth/logout").status_code == 200
    assert cliente.get("/me").status_code == 401


def test_cookie_de_sesion_tiene_las_banderas_de_seguridad(cliente, reloj):
    secreto, _ = registrar_y_activar(cliente, reloj)
    r = login_completo(cliente, secreto, reloj)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_token_de_sesion_no_queda_en_claro_en_la_base(cliente, reloj):
    secreto, _ = registrar_y_activar(cliente, reloj)
    login_completo(cliente, secreto, reloj)
    token = cliente.cookies.get("sesion")
    assert token and token.encode() not in bytes_de_la_base()


def test_codigo_totp_no_se_puede_reutilizar_replay(cliente, reloj):
    secreto, _ = registrar_y_activar(cliente, reloj)
    token = paso1(cliente).json()["token"]
    reloj(30)
    codigo = codigo_valido(secreto, reloj)
    assert cliente.post("/auth/login/mfa", json={"token": token, "codigo": codigo}).status_code == 200

    otro = paso1(cliente).json()["token"]           # mismo paso de tiempo, mismo código
    assert cliente.post("/auth/login/mfa", json={"token": otro, "codigo": codigo}).status_code == 401


def test_errores_identicos_usuario_inexistente_o_clave_mala(cliente, reloj):
    registrar_y_activar(cliente, reloj)
    a = paso1(cliente, password="clave-incorrecta-123")
    b = paso1(cliente, username="no_existe")
    assert (a.status_code, a.json()) == (b.status_code, b.json()) == (401, {"detail": auth.MENSAJE_GENERICO})


def test_login_de_cuenta_nueva_sin_activar_devuelve_enrolamiento(cliente, reloj):
    cliente.post("/auth/registro", json=REG)
    r = paso1(cliente)
    assert r.status_code == 200 and r.json()["estado"] == "enrolar_mfa"


def test_enrolamiento_vencido_ya_no_se_ofrece_solo_con_la_clave(cliente, reloj):
    cliente.post("/auth/registro", json=REG)        # nunca activa el TOTP
    reloj(2 * 3600)
    assert paso1(cliente).status_code == 403


# ─────────────────────────────────────────────────────────────
# Fuerza bruta
# ─────────────────────────────────────────────────────────────
def test_bloqueo_progresivo_tras_cinco_fallos(cliente, reloj):
    registrar_y_activar(cliente, reloj)
    for _ in range(5):
        assert paso1(cliente, password="clave-incorrecta-123").status_code == 401
    assert paso1(cliente).status_code == 401        # la clave buena también falla: está bloqueada
    reloj(61)
    assert paso1(cliente).status_code == 200        # pasó el minuto


def test_el_bloqueo_crece_con_cada_fallo_extra(cliente, reloj):
    registrar_y_activar(cliente, reloj)
    for _ in range(5):
        paso1(cliente, password="clave-incorrecta-123")
    reloj(61)
    paso1(cliente, password="clave-incorrecta-123")     # fallo 6 -> bloqueo de 2 min
    reloj(61)
    assert paso1(cliente).status_code == 401            # a los 61 s todavía bloqueada
    reloj(61)
    assert paso1(cliente).status_code == 200


def test_fallos_de_codigo_totp_tambien_bloquean(cliente, reloj):
    secreto, _ = registrar_y_activar(cliente, reloj)
    reloj(30)
    token = paso1(cliente).json()["token"]
    for _ in range(5):
        r = cliente.post("/auth/login/mfa", json={"token": token, "codigo": codigo_invalido(secreto, reloj)})
        assert r.status_code == 401
    bueno = codigo_valido(secreto, reloj)
    assert cliente.post("/auth/login/mfa", json={"token": token, "codigo": bueno}).status_code == 401
    reloj(61)
    assert cliente.post("/auth/login/mfa", json={"token": token, "codigo": codigo_valido(secreto, reloj)}).status_code == 200


def test_limite_de_peticiones_por_ip(cliente):
    for _ in range(config.LIMITE_PETICIONES_AUTH):
        assert cliente.post("/auth/login", json={}).status_code == 422
    r = cliente.post("/auth/login", json={})
    assert r.status_code == 429 and "retry-after" in r.headers


# ─────────────────────────────────────────────────────────────
# Códigos de respaldo
# ─────────────────────────────────────────────────────────────
def test_codigo_de_respaldo_sirve_una_sola_vez(cliente, reloj):
    secreto, codigos = registrar_y_activar(cliente, reloj)
    token = paso1(cliente).json()["token"]
    r = cliente.post("/auth/login/mfa", json={"token": token, "codigo": codigos[0].lower()})
    assert r.status_code == 200
    assert r.json()["metodo"] == "respaldo" and r.json()["codigos_respaldo_restantes"] == 9

    token2 = paso1(cliente).json()["token"]
    assert cliente.post("/auth/login/mfa", json={"token": token2, "codigo": codigos[0]}).status_code == 401
    assert cliente.post("/auth/login/mfa", json={"token": token2, "codigo": codigos[1]}).status_code == 200


# ─────────────────────────────────────────────────────────────
# Tokens y sesiones
# ─────────────────────────────────────────────────────────────
def test_los_tokens_no_son_intercambiables(cliente, reloj):
    secreto, _ = registrar_y_activar(cliente, reloj)
    t_mfa = paso1(cliente).json()["token"]

    # un token "mfa" no sirve para activar, ni como cookie de sesión
    assert cliente.post("/auth/mfa/activar", json={"token": t_mfa, "codigo": "123456"}).status_code == 401
    cliente.cookies.set("sesion", t_mfa)
    assert cliente.get("/me").status_code == 401

    # un token inventado tampoco
    cliente.cookies.set("sesion", "inventado")
    assert cliente.get("/me").status_code == 401


def test_la_sesion_caduca_por_inactividad(cliente, reloj):
    secreto, _ = registrar_y_activar(cliente, reloj)
    login_completo(cliente, secreto, reloj)
    reloj(14 * 60)
    assert cliente.get("/me").status_code == 200        # usarla la renueva
    reloj(14 * 60)
    assert cliente.get("/me").status_code == 200
    reloj(16 * 60)
    assert cliente.get("/me").status_code == 401


def test_la_sesion_caduca_a_las_8_horas_aunque_se_use(cliente, reloj):
    secreto, _ = registrar_y_activar(cliente, reloj)
    login_completo(cliente, secreto, reloj)
    for _ in range(47):                                  # 47 x 10 min = 7 h 50 min, siempre activa
        reloj(600)
        assert cliente.get("/me").status_code == 200
    reloj(900)
    assert cliente.get("/me").status_code == 401


# ─────────────────────────────────────────────────────────────
# Cabeceras
# ─────────────────────────────────────────────────────────────
def test_cabeceras_de_seguridad(cliente):
    r = cliente.get("/me")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
