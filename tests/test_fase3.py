"""Fase 3: auditoría encadenada, reglas de alerta y monitoreo."""
import json

import pytest
from fastapi.testclient import TestClient

from app import alertas, audit, config, db, notificaciones
from app.api import api
from app.vigilante import Vigilante
from tests.ayudas import datos_registro, ip, login_con_totp, registrar_con_totp


@pytest.fixture(autouse=True)
def proxy(monkeypatch):
    monkeypatch.setenv("PROXIES_CONFIABLES", "1")     # así podemos simular IPs con X-Forwarded-For


@pytest.fixture
def cliente():
    return TestClient(api)


def tipos():
    return [f["tipo"] for f in db.todas_las_auditorias()]


def alertas_de(tipo):
    return [a for a in db.listar_alertas() if a["tipo"] == tipo]


def login_malo(cliente, usuario, clave="incorrecta-123", n=1):
    return cliente.post("/auth/login", json={"username": usuario, "password": clave}, headers=ip(n))


# ───────────────────────── cadena de hashes ─────────────────────────
def cuenta_con_historial(cliente, reloj):
    """Registro + activación + un login completo: 5 eventos en la cadena."""
    datos, secreto, codigos = registrar_con_totp(cliente, reloj)
    login_con_totp(cliente, reloj, datos, secreto)
    return datos, secreto, codigos


def test_la_cadena_se_verifica_y_cada_fila_enlaza_con_la_anterior(cliente, reloj):
    cuenta_con_historial(cliente, reloj)
    filas = db.todas_las_auditorias()
    assert len(filas) >= 5
    assert filas[0]["hash_prev"] == db.GENESIS
    for anterior, actual in zip(filas, filas[1:]):
        assert actual["hash_prev"] == anterior["hash"]
    assert audit.verificar_cadena()["ok"]


def test_modificar_un_evento_rompe_la_cadena(cliente, reloj):
    cuenta_con_historial(cliente, reloj)
    with db.conexion() as con:
        con.execute("UPDATE auditoria SET username = 'otro' WHERE id = 2")
    r = audit.verificar_cadena()
    assert not r["ok"] and r["roto_en"] == 2


def test_borrar_un_evento_del_medio_rompe_la_cadena(cliente, reloj):
    cuenta_con_historial(cliente, reloj)
    with db.conexion() as con:
        con.execute("DELETE FROM auditoria WHERE id = 2")
    r = audit.verificar_cadena()
    assert not r["ok"] and r["roto_en"] == 3


def test_quien_no_tiene_la_clave_no_puede_recalcular_la_cadena(cliente, reloj):
    """Un atacante con la BD (pero sin CLAVE_INDICES) reescribe un evento y recalcula todos los hashes."""
    import base64, os
    cuenta_con_historial(cliente, reloj)
    filas = db.todas_las_auditorias()
    clave_real = os.environ["CLAVE_INDICES"]
    os.environ["CLAVE_INDICES"] = base64.urlsafe_b64encode(os.urandom(32)).decode()   # la clave "del atacante"
    try:
        previo = db.GENESIS
        with db.conexion() as con:
            for f in filas:
                campos = {k: f[k] for k in ("ts", "tipo", "user_id", "username", "ip", "detalle")}
                if f["id"] == 2:
                    campos["username"] = "falso"
                h = audit._calcular_hash(previo, campos)
                con.execute("UPDATE auditoria SET username=:u, hash_prev=:p, hash=:h WHERE id=:i",
                            {"u": campos["username"], "p": previo, "h": h, "i": f["id"]})
                previo = h
    finally:
        os.environ["CLAVE_INDICES"] = clave_real       # el servidor real usa SU clave
    assert not audit.verificar_cadena()["ok"]


def test_vigilante_detecta_modificacion_y_borrado_del_final(cliente, reloj):
    cuenta_con_historial(cliente, reloj)
    v = Vigilante()
    assert v.revisar_una_vez()["ok"]
    ultimo = db.ultimo_hash_auditoria()["id"]
    with db.conexion() as con:
        con.execute("DELETE FROM auditoria WHERE id = :i", {"i": ultimo})   # borrar la cola no rompe enlaces...
    r = v.revisar_una_vez()                                                  # ...pero el ancla lo delata
    assert not r["ok"]
    assert "INTEGRIDAD_ROTA" in tipos()
    assert alertas_de("INTEGRIDAD_ROTA")[0]["severidad"] == "critica"
    n = len(db.todas_las_auditorias())
    v.revisar_una_vez()                                                      # no repite la alarma cada minuto
    assert len(db.todas_las_auditorias()) == n


def test_la_auditoria_no_guarda_secretos(cliente, reloj):
    datos, secreto, codigos = registrar_con_totp(cliente, reloj)
    login_con_totp(cliente, reloj, datos, secreto)
    cliente.post("/auth/login", json={"username": datos["username"], "password": "Distinta-clave-99"})
    todo = json.dumps([dict(f) for f in db.todas_las_auditorias()])
    for prohibido in (datos["password"], "Distinta-clave-99", secreto, datos["tarjeta"],
                      "4111", datos["dni"], datos["email"], codigos[0]):
        assert prohibido not in todo


def test_los_saltos_de_linea_se_neutralizan_en_el_registro(cliente):
    cliente.post("/auth/login", json={"username": "x\nLOGIN_COMPLETO admin\x00", "password": "abc"})
    fila = [f for f in db.todas_las_auditorias() if f["tipo"] == "USUARIO_INEXISTENTE"][0]
    assert "\n" not in fila["username"] and "\x00" not in fila["username"]


# ───────────────────────── eventos del flujo de login ─────────────────────────
def test_el_flujo_normal_deja_el_rastro_esperado(cliente, reloj):
    datos, secreto, _ = registrar_con_totp(cliente, reloj)
    login_con_totp(cliente, reloj, datos, secreto)
    t = tipos()
    for esperado in ("REGISTRO", "MFA_ACTIVADO", "PASSWORD_OK", "MFA_OK", "LOGIN_COMPLETO"):
        assert esperado in t


def test_login_fallido_y_usuario_inexistente_se_registran(cliente, reloj):
    datos, _, _ = registrar_con_totp(cliente, reloj)
    login_malo(cliente, datos["username"])
    login_malo(cliente, "no_existe")
    assert "LOGIN_FALLO" in tipos() and "USUARIO_INEXISTENTE" in tipos()


# ───────────────────────── reglas de alerta ─────────────────────────
def test_bloqueo_de_cuenta_genera_alerta(cliente, reloj):
    datos, _, _ = registrar_con_totp(cliente, reloj)
    for _ in range(config.MAX_INTENTOS_ANTES_DE_BLOQUEO):
        login_malo(cliente, datos["username"])
    assert "CUENTA_BLOQUEADA" in tipos()
    a = alertas_de("CUENTA_BLOQUEADA")
    assert len(a) == 1 and a[0]["severidad"] == "media"


def test_muchos_usuarios_inexistentes_desde_una_ip_es_escaneo(cliente):
    for i in range(config.UMBRAL_USUARIOS_INEXISTENTES):
        login_malo(cliente, f"fantasma{i}", n=7)
    a = alertas_de("ESCANEO_DE_USUARIOS")
    assert len(a) == 1 and a[0]["ip"] == "10.0.0.7" and a[0]["severidad"] == "alta"


def test_pocos_usuarios_inexistentes_no_alertan(cliente):
    for i in range(config.UMBRAL_USUARIOS_INEXISTENTES - 1):
        login_malo(cliente, f"fantasma{i}", n=7)
        # (también son menos que los del spraying si son <3 distintos; aquí hay 4 -> sí hay spraying)
    assert not alertas_de("ESCANEO_DE_USUARIOS")


def test_password_spraying_una_ip_contra_varias_cuentas(cliente, reloj):
    nombres = []
    for n in (1, 2, 3):
        d, _, _ = registrar_con_totp(cliente, reloj, n)
        nombres.append(d["username"])
    for u in nombres:
        login_malo(cliente, u, n=9)
    assert len(alertas_de("PASSWORD_SPRAYING")) == 1


def test_el_mismo_fallo_desde_ips_distintas_no_es_spraying(cliente, reloj):
    d1, _, _ = registrar_con_totp(cliente, reloj, 1)
    for n in (1, 2, 3):
        login_malo(cliente, d1["username"], n=n)
    assert not alertas_de("PASSWORD_SPRAYING")


def test_segundo_factor_fallido_con_clave_correcta_alerta(cliente, reloj):
    datos, secreto, _ = registrar_con_totp(cliente, reloj)
    for _ in range(config.UMBRAL_FALLOS_MFA):
        r = cliente.post("/auth/login", json={"username": datos["username"], "password": datos["password"]})
        cliente.post("/auth/login/mfa", json={"token": r.json()["token"], "codigo": "000000"})
    a = alertas_de("SEGUNDO_FACTOR_FALLIDO")
    assert len(a) == 1 and a[0]["severidad"] == "alta"


def test_codigo_de_respaldo_usado_alerta(cliente, reloj):
    datos, _, codigos = registrar_con_totp(cliente, reloj)
    r = cliente.post("/auth/login", json={"username": datos["username"], "password": datos["password"]})
    r = cliente.post("/auth/login/mfa", json={"token": r.json()["token"], "codigo": codigos[0]})
    assert r.status_code == 200
    assert len(alertas_de("RESPALDO_USADO")) == 1


def test_ip_nueva_solo_avisa_si_ya_habia_historial(cliente, reloj):
    datos, secreto, _ = registrar_con_totp(cliente, reloj)
    login_con_totp(cliente, reloj, datos, secreto, ip(1))
    assert not alertas_de("IP_NUEVA")                       # primera IP conocida: sin aviso
    login_con_totp(cliente, reloj, datos, secreto, ip(1))
    assert not alertas_de("IP_NUEVA")                       # misma IP
    login_con_totp(cliente, reloj, datos, secreto, ip(2))
    assert len(alertas_de("IP_NUEVA")) == 1


def test_antirruido_no_repite_la_misma_alerta(cliente):
    for i in range(config.UMBRAL_USUARIOS_INEXISTENTES + 5):
        login_malo(cliente, f"fantasma{i}", n=7)
    assert len(alertas_de("ESCANEO_DE_USUARIOS")) == 1


def test_pasada_la_ventana_la_alerta_puede_volver_a_saltar(cliente, reloj):
    for i in range(config.UMBRAL_USUARIOS_INEXISTENTES):
        login_malo(cliente, f"fantasma{i}", n=7)
    reloj(config.VENTANA_ALERTAS_MIN * 60 + 60)
    for i in range(config.UMBRAL_USUARIOS_INEXISTENTES):
        login_malo(cliente, f"otro{i}", n=7)
    assert len(alertas_de("ESCANEO_DE_USUARIOS")) == 2


def test_exceder_el_limite_de_peticiones_se_audita_y_alerta(cliente):
    for _ in range(config.LIMITE_PETICIONES_AUTH + config.UMBRAL_LIMITE_EXCEDIDO + 1):
        cliente.post("/auth/login", json={"username": "x", "password": "y"}, headers=ip(5))
    assert "LIMITE_EXCEDIDO" in tipos()
    assert len(alertas_de("RAFAGA_DE_PETICIONES")) == 1


def test_no_se_puede_falsear_la_ip_con_x_forwarded_for(cliente):
    """Con 1 proxy confiable cuenta la ÚLTIMA entrada; lo que el atacante escriba a la izquierda se ignora."""
    cliente.post("/auth/login", json={"username": "x", "password": "y"},
                 headers={"X-Forwarded-For": "1.2.3.4, 10.0.0.77"})
    fila = db.todas_las_auditorias()[-1]
    assert fila["ip"] == "10.0.0.77"


def test_sin_proxy_confiable_la_cabecera_se_ignora(cliente, monkeypatch):
    monkeypatch.setenv("PROXIES_CONFIABLES", "0")
    cliente.post("/auth/login", json={"username": "x", "password": "y"}, headers={"X-Forwarded-For": "1.2.3.4"})
    assert db.todas_las_auditorias()[-1]["ip"] == "testclient"


# ───────────────────────── correo ─────────────────────────
def test_sin_configurar_el_correo_no_hace_nada():
    assert notificaciones.avisar("critica", "X", "desc", "1.1.1.1") is False


def test_con_correo_configurado_solo_avisa_alta_y_critica(monkeypatch):
    enviados = []
    monkeypatch.setenv("EMAIL_REMITENTE", "a@example.com")
    monkeypatch.setenv("APP_PASSWORD", "x")
    monkeypatch.setattr(notificaciones, "_enviar", lambda *a: enviados.append(a))
    assert notificaciones.avisar("info", "X", "d", None) is False
    assert notificaciones.avisar("media", "X", "d", None) is False
    assert notificaciones.avisar("alta", "X\r\nBcc: malo@example.com", "d", "1.1.1.1") is True
    import time; time.sleep(0.2)
    assert len(enviados) == 1
    assert "\n" not in enviados[0][3] and "\r" not in enviados[0][3]      # asunto sin saltos de línea
