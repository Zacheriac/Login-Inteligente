"""Demostración de la Fase 1: mira qué queda REALMENTE guardado.

Uso:  python demo_fase1.py

Usa una base de datos temporal y claves de un solo uso, así que no toca tu
.env ni tus datos. Todos los datos son ficticios.
"""
import base64
import os
import tempfile
import time

# Claves efímeras solo para esta demo
for nombre in ("CLAVE_CIFRADO", "CLAVE_INDICES"):
    os.environ[nombre] = base64.urlsafe_b64encode(os.urandom(32)).decode()
os.environ["LOGIN_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "demo.db")

from app import crypto, db, usuarios  # noqa: E402  (se importa después de configurar el entorno)

db.inicializar()

print("── 1. Registrar dos usuarios ficticios ──")
inicio = time.perf_counter()
id_ana = usuarios.registrar_usuario(
    "ana_demo", "Una-clave-larga-y-unica-2026", "Ana Demo",
    "ana@example.com", "987654321", "12345678", "4111 1111 1111 1111",
)
print(f"Registro con Argon2id: {time.perf_counter() - inicio:.2f} s (lento a propósito)")
id_luis = usuarios.registrar_usuario(
    "luis_demo", "Otra-clave-muy-larga-2026", "Luis Demo",
    "luis@example.com", "912345678", "87654321", "5555 5555 5555 4444",
)

print("\n── 2. Lo que ve alguien que roba el archivo de la base de datos ──")
fila = db.buscar_por_id(id_ana)
for columna in ("password_hash", "dni_enc", "tarjeta_enc", "email_idx"):
    print(f"{columna:15} {fila[columna][:70]}...")

print("\n── 3. Lo que ve el panel de monitoreo (enmascarado) ──")
for u in usuarios.listar_usuarios_enmascarados():
    print(u["username"], "|", u["nombre"], "|", u["email"], "|", u["telefono"], "|", u["dni"], "|", u["tarjeta"])

print("\n── 4. Mismo dato, dos cifrados distintos (nonce aleatorio) ──")
a = crypto.cifrar("12345678", "demo")
b = crypto.cifrar("12345678", "demo")
print("Iguales:", a == b)

print("\n── 5. Ataque: copiar el DNI cifrado de Ana a la fila de Luis ──")
with db.conexion() as con:
    con.execute("UPDATE usuarios SET dni_enc = :d WHERE id = :id",
                {"d": fila["dni_enc"], "id": id_luis})
try:
    usuarios.ver_usuario(id_luis, completo=True)
    print("¡No detectó nada! (esto sería un fallo)")
except crypto.DatoAlteradoError as e:
    print("Detectado ->", e)
