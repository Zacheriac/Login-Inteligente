"""Medidor de fortaleza: débil / media / fuerte."""
import pytest
from fastapi.testclient import TestClient

from app import politicas, usuarios
from app.api import api

BASE = dict(
    username="ana_pe", password="Una-clave-larga-y-unica-2026", nombre="Ana Prueba",
    email="ana@example.com", telefono="987654321", dni="12345678",
    tarjeta="4111 1111 1111 1111",
)


# ── El mapeo de puntaje a nivel (determinista, no depende de la librería) ──
@pytest.mark.parametrize("puntaje,nivel", [(0, "debil"), (1, "debil"), (2, "media"), (3, "fuerte"), (4, "fuerte")])
def test_mapeo_de_puntaje_a_nivel(puntaje, nivel):
    assert politicas._nivel_desde_puntaje(puntaje) == nivel


# ── Contraseñas que SIEMPRE deben salir débiles ──
@pytest.mark.parametrize("pwd", [
    "12345678", "password1", "Password1!", "qwertyuiop", "abcdefgh1234",
    "aaaaaaaa1", "contraseña", "Contraseñ@2026", "Te@mo1234", "lima2026",
])
def test_contrasenas_tipicas_son_debiles(pwd):
    r = politicas.evaluar_fortaleza(pwd)
    assert r["nivel"] == "debil", (pwd, r)
    assert r["sugerencias"]            # y explica cómo mejorar


# ── Contraseñas que deben salir fuertes ──
@pytest.mark.parametrize("pwd", ["Una-clave-larga-y-unica-2026", "hQ7!vL2#pZ9&kR4@"])
def test_contrasenas_largas_o_aleatorias_son_fuertes(pwd):
    r = politicas.evaluar_fortaleza(pwd)
    assert r["nivel"] == "fuerte" and r["sugerencias"] == []


def test_el_simbolo_no_salva_una_clave_corta_y_predecible():
    # El medidor clásico ("tiene mayúscula, número y símbolo") diría "fuerte".
    assert politicas.evaluar_fortaleza("Password1!")["nivel"] == "debil"


def test_consejos_en_espanol_segun_el_problema():
    assert any("secuencias" in c for c in politicas.evaluar_fortaleza("abcdefgh1234")["sugerencias"])
    assert any("repetir" in c for c in politicas.evaluar_fortaleza("x" * 30)["sugerencias"])


def test_tus_datos_personales_debilitan_la_clave():
    sin = politicas.evaluar_fortaleza("ana_pe2026")
    con = politicas.evaluar_fortaleza("ana_pe2026", ["ana_pe", "ana"])
    assert con["puntaje"] < sin["puntaje"]
    assert con["nivel"] == "debil"


def test_no_se_rompe_con_claves_larguisimas():
    # zxcvbn se niega a analizar más de 72 caracteres; nosotros recortamos.
    assert politicas.evaluar_fortaleza("aB3$x" * 40)["nivel"] in politicas.NIVELES


# ── Integración con el registro ──
def test_registro_rechaza_contrasena_debil_con_consejos():
    with pytest.raises(usuarios.PasswordDebilError) as e:
        usuarios.registrar_usuario(**{**BASE, "password": "Password1!"})
    assert "débil" in e.value.problemas[0]
    assert len(e.value.problemas) >= 2


def test_registro_rechaza_clave_hecha_con_datos_del_usuario():
    with pytest.raises(usuarios.PasswordDebilError):
        # Su apellido + un año: sin sus datos el medidor la vería "media/fuerte"; con ellos, débil.
        usuarios.registrar_usuario(**{**BASE, "password": "Prueba1998"})


def test_api_responde_422_con_los_consejos():
    r = TestClient(api).post("/auth/registro", json={**BASE, "password": "Password1!"})
    assert r.status_code == 422
    problemas = r.json()["detail"]["problemas"]
    assert "débil" in problemas[0]


def test_api_informa_la_fortaleza_al_registrar():
    r = TestClient(api).post("/auth/registro", json=BASE)
    assert r.status_code == 201
    assert r.json()["fortaleza"]["nivel"] == "fuerte"
