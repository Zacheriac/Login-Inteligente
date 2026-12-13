"""Fase 4: panel de administración, roles y mínimo privilegio."""
import pytest
from fastapi.testclient import TestClient

from app import db
from app.api import api
from tests.ayudas import datos_registro, hacer_admin, login_con_totp, registrar_con_totp


@pytest.fixture
def cliente():
    return TestClient(api)


@pytest.fixture
def escenario(reloj):
    """Un admin con sesión abierta y un usuario normal (cada uno con su propio cliente)."""
    admin = TestClient(api)
    datos_a, sec_a, _ = registrar_con_totp(admin, reloj, 1)
    hacer_admin(datos_a["username"])
    assert login_con_totp(admin, reloj, datos_a, sec_a).status_code == 200
    normal = TestClient(api)
    datos_u, sec_u, _ = registrar_con_totp(normal, reloj, 2)
    assert login_con_totp(normal, reloj, datos_u, sec_u).status_code == 200
    return dict(admin=admin, normal=normal, datos_a=datos_a, datos_u=datos_u, sec_a=sec_a, sec_u=sec_u,
                id_u=db.buscar_por_username(datos_u["username"])["id"],
                id_a=db.buscar_por_username(datos_a["username"])["id"])


def test_sin_sesion_o_sin_rol_no_se_entra(escenario, cliente):
    for ruta in ("/admin/resumen", "/admin/usuarios", "/admin/alertas", "/admin/auditoria"):
        assert cliente.get(ruta).status_code == 401
        assert escenario["normal"].get(ruta).status_code == 403
        assert escenario["admin"].get(ruta).status_code == 200


def test_no_se_puede_ascender_a_admin_por_la_api(cliente):
    d = datos_registro(3) | {"rol": "admin"}
    assert cliente.post("/auth/registro", json=d).status_code == 422     # campo desconocido: rechazado


def test_listado_enmascarado_con_metadatos(escenario):
    lista = escenario["admin"].get("/admin/usuarios").json()
    u = [x for x in lista if x["id"] == escenario["id_u"]][0]
    assert u["email"].startswith("a***@") and u["dni"].startswith("******")
    assert u["tarjeta"] == "**** **** **** 1111"
    assert u["totp_activo"] is True and u["rol"] == "usuario"
    texto = str(lista)
    for secreto in (escenario["datos_u"]["dni"], "4111111111111111", escenario["datos_u"]["password"],
                    escenario["datos_u"]["email"]):
        assert secreto not in texto
    assert "password_hash" not in texto and "secret" not in texto


def test_ver_datos_completos_audita_y_nunca_muestra_la_tarjeta(escenario):
    r = escenario["admin"].get(f"/admin/usuarios/{escenario['id_u']}/completo")
    assert r.status_code == 200
    d = r.json()
    assert d["email"] == escenario["datos_u"]["email"] and d["dni"] == escenario["datos_u"]["dni"]
    assert d["tarjeta"] == "**** **** **** 1111" and "4111111111111111" not in r.text
    evento = [f for f in db.todas_las_auditorias() if f["tipo"] == "ADMIN_VER_DATOS"][0]
    assert evento["user_id"] == escenario["id_u"] and escenario["id_a"] in evento["detalle"]
    assert any(a["tipo"] == "ADMIN_VER_DATOS" for a in db.listar_alertas())


def test_ver_datos_completos_exige_sesion_reciente(escenario, reloj):
    reloj(11 * 60)
    assert escenario["admin"].get("/admin/resumen").status_code == 200       # lo normal sigue funcionando
    assert escenario["admin"].get(f"/admin/usuarios/{escenario['id_u']}/completo").status_code == 403
    assert not [f for f in db.todas_las_auditorias() if f["tipo"] == "ADMIN_VER_DATOS"]


def test_un_usuario_normal_no_ve_datos_completos_de_nadie(escenario):
    assert escenario["normal"].get(f"/admin/usuarios/{escenario['id_a']}/completo").status_code == 403


def test_bloquear_cierra_las_sesiones_y_impide_entrar(escenario, reloj):
    assert escenario["normal"].get("/me").status_code == 200
    assert escenario["admin"].post(f"/admin/usuarios/{escenario['id_u']}/bloquear").status_code == 200
    assert escenario["normal"].get("/me").status_code == 401                 # su sesión murió al instante
    r = TestClient(api).post("/auth/login", json={"username": escenario["datos_u"]["username"],
                                                  "password": escenario["datos_u"]["password"]})
    assert r.status_code == 401
    assert escenario["admin"].post(f"/admin/usuarios/{escenario['id_u']}/desbloquear").status_code == 200
    assert login_con_totp(TestClient(api), reloj, escenario["datos_u"], escenario["sec_u"]).status_code == 200
    t = [f["tipo"] for f in db.todas_las_auditorias()]
    assert "ADMIN_BLOQUEO" in t and "ADMIN_DESBLOQUEO" in t


def test_el_admin_no_puede_bloquearse_a_si_mismo(escenario):
    assert escenario["admin"].post(f"/admin/usuarios/{escenario['id_a']}/bloquear").status_code == 409


def test_revocar_sesiones(escenario):
    assert escenario["admin"].post(f"/admin/usuarios/{escenario['id_u']}/revocar-sesiones").status_code == 200
    assert escenario["normal"].get("/me").status_code == 401


def test_usuario_normal_no_puede_bloquear(escenario):
    assert escenario["normal"].post(f"/admin/usuarios/{escenario['id_a']}/bloquear").status_code == 403
    assert db.buscar_por_id(escenario["id_a"])["estado"] == "activo"


def test_usuario_inexistente_404(escenario):
    assert escenario["admin"].get("/admin/usuarios/no-existe/completo").status_code == 404


def test_alertas_listar_y_marcar_vista(escenario):
    for i in range(6):
        TestClient(api).post("/auth/login", json={"username": f"fantasma{i}", "password": "x"})
    alertas = escenario["admin"].get("/admin/alertas?solo_nuevas=true").json()
    assert alertas
    aid = alertas[0]["id"]
    assert escenario["admin"].post(f"/admin/alertas/{aid}/vista").status_code == 200
    assert escenario["admin"].post(f"/admin/alertas/{aid}/vista").status_code == 404
    assert escenario["normal"].post(f"/admin/alertas/{aid}/vista").status_code == 403


def test_resumen_trae_estadisticas_y_estado_de_la_cadena(escenario):
    TestClient(api).post("/auth/login", json={"username": "fantasma", "password": "x"})
    r = escenario["admin"].get("/admin/resumen").json()
    assert r["usuarios"]["total"] == 2 and r["usuarios"]["admins"] == 1 and r["usuarios"]["con_totp"] == 2
    assert sum(x["n"] for x in r["fallos_por_hora"]) >= 1
    assert r["cadena"]["ok"] is True and r["cadena"]["eventos"] > 0
    assert r["cuentas_por_dia"]


def test_verificar_auditoria_detecta_manipulacion(escenario):
    assert escenario["admin"].get("/admin/auditoria/verificar").json()["ok"] is True
    with db.conexion() as con:
        con.execute("UPDATE auditoria SET tipo = 'NADA' WHERE id = 3")
    r = escenario["admin"].get("/admin/auditoria/verificar").json()
    assert r["ok"] is False and r["roto_en"] == 3
    assert escenario["admin"].get("/admin/resumen").json()["cadena"]["ok"] is False


def test_auditoria_paginada_y_filtrada(escenario):
    r = escenario["admin"].get("/admin/auditoria?limite=2").json()
    assert len(r) == 2 and r[0]["id"] > r[1]["id"]
    solo = escenario["admin"].get("/admin/auditoria?tipo=REGISTRO&limite=50").json()
    assert solo and all(f["tipo"] == "REGISTRO" for f in solo)
    assert len(escenario["admin"].get("/admin/auditoria?limite=999999").json()) <= 500


def test_si_un_dato_cifrado_fue_alterado_se_alerta_y_no_se_filtra(escenario):
    with db.conexion() as con:
        con.execute("UPDATE usuarios SET dni_enc = :x WHERE id = :i",
                    {"x": db.buscar_por_id(escenario["id_a"])["dni_enc"], "i": escenario["id_u"]})  # copiar dato de otro
    assert escenario["normal"].get("/me").status_code == 500
    assert any(a["tipo"] == "DATOS_ALTERADOS" and a["severidad"] == "critica" for a in db.listar_alertas())


def test_peticion_de_otro_origen_es_rechazada(escenario):
    r = escenario["admin"].post(f"/admin/usuarios/{escenario['id_u']}/bloquear",
                                headers={"Origin": "https://sitio-malicioso.example"})
    assert r.status_code == 403
    assert db.buscar_por_id(escenario["id_u"])["estado"] == "activo"
    ok = escenario["admin"].post(f"/admin/usuarios/{escenario['id_u']}/revocar-sesiones",
                                 headers={"Origin": "http://localhost:8000"})
    assert ok.status_code == 200


def test_cabeceras_de_seguridad_y_csp_estricta(cliente):
    r = cliente.get("/salud")
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp
    assert r.headers["x-frame-options"] == "DENY"


# ───────── primer administrador (hostings sin terminal) ─────────
def test_admin_inicial_solo_promueve_si_no_hay_admin(cliente, reloj, monkeypatch):
    from app import arranque
    registrar_con_totp(cliente, reloj, 1)
    registrar_con_totp(TestClient(api), reloj, 2)
    monkeypatch.setenv("ADMIN_INICIAL", "ana_1")
    assert arranque.promover_admin_inicial() is True
    assert db.buscar_por_username("ana_1")["rol"] == "admin"
    assert any(f["tipo"] == "ADMIN_CREADO" for f in db.todas_las_auditorias())
    monkeypatch.setenv("ADMIN_INICIAL", "ana_2")             # con un admin existente, se ignora
    assert arranque.promover_admin_inicial() is False
    assert db.buscar_por_username("ana_2")["rol"] == "usuario"


def test_admin_inicial_sin_cuenta_o_sin_variable_no_hace_nada(monkeypatch):
    from app import arranque
    assert arranque.promover_admin_inicial() is False
    monkeypatch.setenv("ADMIN_INICIAL", "nadie")
    assert arranque.promover_admin_inicial() is False


def test_avisos_de_configuracion_en_produccion(monkeypatch):
    from app import arranque
    assert arranque.avisos_de_configuracion() == []                  # desarrollo: sin avisos
    monkeypatch.setenv("ENTORNO", "produccion")
    assert len(arranque.avisos_de_configuracion()) == 3              # cookie, rp_id y https
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.setenv("WEBAUTHN_RP_ID", "mi.onrender.com")
    monkeypatch.setenv("WEBAUTHN_ORIGIN", "https://mi.onrender.com")
    assert arranque.avisos_de_configuracion() == []
