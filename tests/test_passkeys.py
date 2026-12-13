"""Passkeys (WebAuthn) con un autenticador de software."""
import pytest
from fastapi.testclient import TestClient

from app import db
from app.api import api
from tests.autenticador_falso import AutenticadorFalso
from tests.ayudas import datos_registro, registrar_con_totp


@pytest.fixture
def cliente():
    return TestClient(api)


def alta_con_passkey(cliente, disp=None, n=1):
    """Crea la cuenta y usa una passkey (no TOTP) como segundo factor. Devuelve (datos, disp, codigos)."""
    disp = disp or AutenticadorFalso()
    datos = datos_registro(n)
    r = cliente.post("/auth/registro", json=datos)
    assert r.status_code == 201, r.text
    token = r.json()["token"]
    opciones = cliente.post("/auth/enrolar/passkey/opciones", json={"token": token}).json()
    r = cliente.post("/auth/enrolar/passkey", json={
        "token": token, "credencial": disp.registrar(opciones), "nombre": "Mi laptop"})
    assert r.status_code == 200, r.text
    return datos, disp, r.json()["codigos_respaldo"]


def paso1(cliente, datos):
    r = cliente.post("/auth/login", json={"username": datos["username"], "password": datos["password"]})
    assert r.status_code == 200, r.text
    return r.json()


def login_passkey(cliente, datos, disp, **kw):
    p1 = paso1(cliente, datos)
    op = cliente.post("/auth/login/passkey/opciones", json={"token": p1["token"]}).json()
    return cliente.post("/auth/login/passkey", json={"token": p1["token"], "credencial": disp.firmar(op, **kw)}), p1, op


def tipos():
    return [f["tipo"] for f in db.todas_las_auditorias()]


def test_alta_con_passkey_y_login_completo(cliente):
    datos, disp, codigos = alta_con_passkey(cliente)
    assert len(codigos) == 10
    p1 = paso1(cliente, datos)
    assert p1["metodos"] == ["passkey", "respaldo"]       # sin TOTP no se ofrece TOTP
    r, _, _ = login_passkey(cliente, datos, disp)
    assert r.status_code == 200 and r.json()["metodo"] == "passkey"
    assert "sesion" in r.cookies
    yo = cliente.get("/me").json()
    assert yo["seguridad"]["passkeys"][0]["nombre"] == "Mi laptop"
    assert "LOGIN_COMPLETO" in tipos()


def test_el_servidor_solo_guarda_la_clave_publica(cliente):
    datos, disp, _ = alta_con_passkey(cliente)
    fila = db.listar_passkeys(db.buscar_por_username(datos["username"])["id"])[0]
    from tests.autenticador_falso import b64u
    privada = disp.clave.private_numbers().private_value.to_bytes(32, "big")
    assert b64u(privada) not in str(dict(fila))


def test_el_desafio_es_de_un_solo_uso_no_hay_replay(cliente):
    datos, disp, _ = alta_con_passkey(cliente)
    p1 = paso1(cliente, datos)
    op = cliente.post("/auth/login/passkey/opciones", json={"token": p1["token"]}).json()
    firma = disp.firmar(op)
    assert cliente.post("/auth/login/passkey", json={"token": p1["token"], "credencial": firma}).status_code == 200
    # El token mfa se gastó; con un token nuevo, la misma firma vieja no sirve.
    p1b = paso1(cliente, datos)
    cliente.post("/auth/login/passkey/opciones", json={"token": p1b["token"]})
    r = cliente.post("/auth/login/passkey", json={"token": p1b["token"], "credencial": firma})
    assert r.status_code == 401


def test_phishing_origen_distinto_falla(cliente):
    datos, disp, _ = alta_con_passkey(cliente)
    r, _, _ = login_passkey(cliente, datos, disp, origen="https://banco-falso.example")
    assert r.status_code == 401 and "PASSKEY_FALLO" in tipos()


def test_sin_verificacion_de_usuario_se_rechaza(cliente):
    datos, disp, _ = alta_con_passkey(cliente)
    r, _, _ = login_passkey(cliente, datos, disp, verifica_usuario=False)
    assert r.status_code == 401


def test_registro_sin_verificacion_de_usuario_se_rechaza(cliente):
    datos = datos_registro()
    token = cliente.post("/auth/registro", json=datos).json()["token"]
    op = cliente.post("/auth/enrolar/passkey/opciones", json={"token": token}).json()
    r = cliente.post("/auth/enrolar/passkey", json={
        "token": token, "credencial": AutenticadorFalso().registrar(op, verifica_usuario=False)})
    assert r.status_code == 400


def test_contador_que_retrocede_indica_clonacion(cliente):
    datos, disp, _ = alta_con_passkey(cliente)
    r, _, _ = login_passkey(cliente, datos, disp, contador=10)
    assert r.status_code == 200
    r, _, _ = login_passkey(cliente, datos, disp, contador=5)       # retrocede
    assert r.status_code == 401
    assert "PASSKEY_CLON" in tipos()
    crit = [a for a in db.listar_alertas() if a["tipo"] == "PASSKEY_CLON"]
    assert crit and crit[0]["severidad"] == "critica"


def test_autenticadores_que_siempre_envian_contador_cero_funcionan(cliente):
    datos, disp, _ = alta_con_passkey(cliente)
    for _ in range(2):
        r, _, _ = login_passkey(cliente, datos, disp, contador=0)
        assert r.status_code == 200


def test_credencial_de_otro_aparato_no_sirve(cliente):
    datos, disp, _ = alta_con_passkey(cliente)
    r, _, _ = login_passkey(cliente, datos, AutenticadorFalso())
    assert r.status_code == 401


def test_la_passkey_de_otra_cuenta_no_sirve(cliente):
    datos1, disp1, _ = alta_con_passkey(cliente, n=1)
    datos2, disp2, _ = alta_con_passkey(cliente, n=2)
    r, _, _ = login_passkey(cliente, datos2, disp1)
    assert r.status_code == 401


def test_opciones_de_login_sin_token_valido(cliente):
    assert cliente.post("/auth/login/passkey/opciones", json={"token": "inventado"}).status_code == 401


def test_desafio_vencido(cliente, reloj):
    datos, disp, _ = alta_con_passkey(cliente)
    p1 = paso1(cliente, datos)
    op = cliente.post("/auth/login/passkey/opciones", json={"token": p1["token"]}).json()
    reloj(301)    # el desafío dura 5 min (y el token mfa también)
    r = cliente.post("/auth/login/passkey", json={"token": p1["token"], "credencial": disp.firmar(op)})
    assert r.status_code == 401


def test_los_fallos_de_passkey_cuentan_para_el_bloqueo(cliente):
    datos, disp, _ = alta_con_passkey(cliente)
    for _ in range(5):
        login_passkey(cliente, datos, AutenticadorFalso())
    r = cliente.post("/auth/login", json={"username": datos["username"], "password": datos["password"]})
    assert r.status_code == 401        # cuenta bloqueada: mismo mensaje genérico


def test_el_codigo_de_respaldo_sirve_si_pierdes_la_passkey(cliente):
    datos, disp, codigos = alta_con_passkey(cliente)
    p1 = paso1(cliente, datos)
    assert p1["metodos"] == ["passkey", "respaldo"]
    r = cliente.post("/auth/login/mfa", json={"token": p1["token"], "codigo": codigos[0]})
    assert r.status_code == 200 and r.json()["metodo"] == "respaldo"
    # y cada código se gasta una sola vez
    cliente.post("/auth/logout")
    p1 = paso1(cliente, datos)
    assert cliente.post("/auth/login/mfa", json={"token": p1["token"], "codigo": codigos[0]}).status_code == 401


def test_un_codigo_de_6_digitos_no_funciona_si_no_hay_totp(cliente):
    datos, disp, _ = alta_con_passkey(cliente)
    p1 = paso1(cliente, datos)
    assert cliente.post("/auth/login/mfa", json={"token": p1["token"], "codigo": "123456"}).status_code == 401


# ───────── gestión de passkeys desde la cuenta ─────────
def test_agregar_segunda_passkey_desde_la_cuenta(cliente):
    datos, disp, _ = alta_con_passkey(cliente)
    login_passkey(cliente, datos, disp)
    nuevo = AutenticadorFalso()
    op = cliente.post("/me/passkeys/opciones").json()
    r = cliente.post("/me/passkeys", json={"credencial": nuevo.registrar(op), "nombre": "Celular"})
    assert r.status_code == 201
    assert len(cliente.get("/me").json()["seguridad"]["passkeys"]) == 2
    assert "PASSKEY_REGISTRADA" in tipos()


def test_no_se_puede_registrar_el_mismo_aparato_dos_veces(cliente):
    datos, disp, _ = alta_con_passkey(cliente)
    login_passkey(cliente, datos, disp)
    op = cliente.post("/me/passkeys/opciones").json()
    assert cliente.post("/me/passkeys", json={"credencial": disp.registrar(op)}).status_code == 400


def test_acciones_delicadas_exigen_sesion_reciente(cliente, reloj):
    datos, disp, _ = alta_con_passkey(cliente)
    login_passkey(cliente, datos, disp)
    reloj(11 * 60)       # la sesión sigue viva (se renueva)...
    assert cliente.get("/me").status_code == 200
    r = cliente.post("/me/passkeys/opciones")
    assert r.status_code == 403          # ...pero para esto hay que haber iniciado sesión hace <= 10 min
    assert cliente.post("/me/codigos-respaldo").status_code == 403


def test_no_se_puede_eliminar_el_unico_segundo_factor(cliente):
    datos, disp, _ = alta_con_passkey(cliente)
    login_passkey(cliente, datos, disp)
    pid = cliente.get("/me").json()["seguridad"]["passkeys"][0]["id"]
    assert cliente.delete(f"/me/passkeys/{pid}").status_code == 409


def test_eliminar_passkey_si_queda_otro_factor(cliente):
    datos, disp, _ = alta_con_passkey(cliente)
    login_passkey(cliente, datos, disp)
    nuevo = AutenticadorFalso()
    op = cliente.post("/me/passkeys/opciones").json()
    cliente.post("/me/passkeys", json={"credencial": nuevo.registrar(op)})
    pid = cliente.get("/me").json()["seguridad"]["passkeys"][0]["id"]
    assert cliente.delete(f"/me/passkeys/{pid}").status_code == 200
    assert len(cliente.get("/me").json()["seguridad"]["passkeys"]) == 1
    assert "PASSKEY_ELIMINADA" in tipos()


def test_no_se_pueden_borrar_passkeys_ajenas(cliente):
    d1, disp1, _ = alta_con_passkey(cliente, n=1)
    otro = TestClient(api)
    d2, disp2, _ = alta_con_passkey(otro, n=2)
    login_passkey(otro, d2, disp2)
    nueva = AutenticadorFalso()
    op = otro.post("/me/passkeys/opciones").json()
    otro.post("/me/passkeys", json={"credencial": nueva.registrar(op)})
    id_ajena = db.listar_passkeys(db.buscar_por_username(d1["username"])["id"])[0]["id"]
    assert otro.delete(f"/me/passkeys/{id_ajena}").status_code == 409
    assert len(db.listar_passkeys(db.buscar_por_username(d1["username"])["id"])) == 1


def test_regenerar_codigos_invalida_los_anteriores(cliente, reloj):
    datos, secreto, viejos = registrar_con_totp(cliente, reloj)
    from tests.ayudas import login_con_totp
    login_con_totp(cliente, reloj, datos, secreto)
    nuevos = cliente.post("/me/codigos-respaldo").json()["codigos_respaldo"]
    assert len(nuevos) == 10 and not set(nuevos) & set(viejos)
    r = cliente.post("/auth/login", json={"username": datos["username"], "password": datos["password"]}).json()
    assert cliente.post("/auth/login/mfa", json={"token": r["token"], "codigo": viejos[0]}).status_code == 401


def test_cuenta_con_totp_y_passkey_ofrece_ambos(cliente, reloj):
    datos, secreto, _ = registrar_con_totp(cliente, reloj)
    from tests.ayudas import login_con_totp
    login_con_totp(cliente, reloj, datos, secreto)
    op = cliente.post("/me/passkeys/opciones").json()
    cliente.post("/me/passkeys", json={"credencial": AutenticadorFalso().registrar(op)})
    cliente.post("/auth/logout")
    p1 = paso1(cliente, datos)
    assert p1["metodos"] == ["passkey", "totp", "respaldo"]
