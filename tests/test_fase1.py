from pathlib import Path

import pytest

from app import config, crypto, db, politicas, usuarios

DATOS = dict(
    username="ana_test",
    password="Una-clave-larga-y-unica-2026",
    nombre="Ana Prueba",
    email="ana@example.com",
    telefono="987654321",
    dni="12345678",
    tarjeta="4111 1111 1111 1111",
)


def registrar(**cambios):
    return usuarios.registrar_usuario(**{**DATOS, **cambios})


# ── Contraseñas ──────────────────────────────────────────────
def test_hash_usa_argon2id_y_sal_distinta():
    h1 = crypto.hashear_password("mi-clave-larga-123")
    h2 = crypto.hashear_password("mi-clave-larga-123")
    assert h1.startswith("$argon2id$")
    assert h1 != h2  # sal aleatoria: misma clave, hashes distintos


def test_verificar_password():
    h = crypto.hashear_password("mi-clave-larga-123")
    assert crypto.verificar_password(h, "mi-clave-larga-123") is True
    assert crypto.verificar_password(h, "otra-clave") is False
    assert crypto.verificar_password("no-es-un-hash", "x") is False


def test_politica_de_passwords():
    assert politicas.validar_password("Una-clave-larga-y-unica-2026", "ana") == []
    assert politicas.validar_password("hola-ana_test-123456", "ana_test")  # contiene el usuario
    corta = politicas.validar_password("Ab1")
    assert any(str(politicas.LARGO_MINIMO) in p for p in corta)  # lee el mínimo de la política
    for comun in ("12345678", "password1", "Contraseña", "QWERTYUIOP", "contraseña1234"):
        assert politicas.validar_password(comun), comun          # comunes, de 8 a 14 caracteres
    assert politicas.validar_password("xxxxxxxxxxxxxxxx")  # repetitiva


# ── Cifrado ──────────────────────────────────────────────────
def test_cifrado_ida_y_vuelta():
    token = crypto.cifrar("12345678", "ctx")
    assert "12345678" not in token
    assert crypto.descifrar(token, "ctx") == "12345678"


def test_nonce_distinto_en_cada_cifrado():
    assert crypto.cifrar("igual", "ctx") != crypto.cifrar("igual", "ctx")


def test_contexto_distinto_falla():
    token = crypto.cifrar("12345678", "usuarios.dni:A")
    with pytest.raises(crypto.DatoAlteradoError):
        crypto.descifrar(token, "usuarios.dni:B")


def test_dato_modificado_se_detecta():
    token = crypto.cifrar("12345678", "ctx")
    alterado = token[:-3] + ("AAA" if not token.endswith("AAA") else "BBB")
    with pytest.raises(crypto.DatoAlteradoError):
        crypto.descifrar(alterado, "ctx")


def test_indice_ciego_normaliza():
    assert crypto.indice_ciego("Ana@Example.com ") == crypto.indice_ciego("ana@example.com")
    assert crypto.indice_ciego("a") != crypto.indice_ciego("b")


# ── Registro y base de datos ─────────────────────────────────
def test_nada_en_claro_en_disco():
    registrar()
    ruta = config.ruta_db()
    contenido = b""
    for sufijo in ("", "-wal"):
        archivo = Path(str(ruta) + sufijo)
        if archivo.exists():
            contenido += archivo.read_bytes()
    for secreto in (b"12345678", b"4111111111111111", b"987654321",
                    b"ana@example.com", b"Ana Prueba", b"Una-clave-larga"):
        assert secreto not in contenido, f"{secreto!r} quedó en claro en el disco"


def test_username_malicioso_rechazado():
    for malo in ("../etc/passwd", "a b", "x'; DROP TABLE usuarios;--", "ab"):
        with pytest.raises(usuarios.ErrorValidacion):
            registrar(username=malo)


def test_password_debil_rechazada():
    with pytest.raises(usuarios.PasswordDebilError):
        registrar(password="corta")


def test_dni_duplicado_rechazado():
    registrar()
    with pytest.raises(db.UsuarioDuplicadoError):
        registrar(username="otra", email="otra@example.com")


def test_username_duplicado_sin_importar_mayusculas():
    registrar()
    with pytest.raises(db.UsuarioDuplicadoError):
        registrar(username="ANA_TEST", email="otra@example.com", dni="87654321")


def test_vista_enmascarada_y_completa():
    uid = registrar()
    m = usuarios.ver_usuario(uid)
    assert m["dni"] == "******78"
    assert m["telefono"] == "*******21"
    assert m["email"] == "a***@example.com"
    assert m["tarjeta"] == "**** **** **** 1111"

    c = usuarios.ver_usuario(uid, completo=True)
    assert c["dni"] == "12345678"
    assert c["email"] == "ana@example.com"
    assert c["tarjeta"] == "**** **** **** 1111"  # nunca el número completo


def test_dato_cifrado_movido_a_otra_fila_se_detecta():
    id_a = registrar()
    id_b = registrar(username="luis", email="luis@example.com", dni="87654321")
    fila_a = db.buscar_por_id(id_a)
    with db.conexion() as con:
        con.execute("UPDATE usuarios SET dni_enc = :d WHERE id = :id",
                    {"d": fila_a["dni_enc"], "id": id_b})
    with pytest.raises(crypto.DatoAlteradoError):
        usuarios.ver_usuario(id_b, completo=True)
