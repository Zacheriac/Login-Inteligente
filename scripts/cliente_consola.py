"""Cliente de consola: usa la API como lo haría una app real.

Fíjate en lo que NO hace: no importa nada de app/, no toca la base de datos y no
conoce ninguna clave. Solo manda y recibe JSON por HTTP. Así funciona un cliente
de banco (web o móvil): toda la seguridad vive en el servidor.

Uso:
  1) En una terminal:   python -m uvicorn app.api:api --reload
  2) En OTRA terminal:  python scripts/cliente_consola.py
  Todos los datos que escribas deben ser FICTICIOS (DNI inventado, tarjeta de prueba
  4111 1111 1111 1111).
"""
import getpass
import sys

import httpx
import segno

# La consola de Windows a veces usa una codificación que no dibuja los bloques del QR.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

URL = "http://127.0.0.1:8000"
cliente = httpx.Client(base_url=URL, timeout=15)  # guarda la cookie de sesión por nosotros


def pedir(texto: str, secreto: bool = False) -> str:
    return (getpass.getpass(texto) if secreto else input(texto)).strip()


def mostrar_error(r: httpx.Response) -> None:
    detalle = r.json().get("detail", r.text) if r.headers.get("content-type", "").startswith("application/json") else r.text
    if isinstance(detalle, dict):
        print("  ✗", detalle.get("mensaje"), *detalle.get("problemas", []), sep="\n    ")
    elif isinstance(detalle, list):        # errores de formato de pydantic
        for e in detalle:
            print("  ✗", ".".join(str(x) for x in e["loc"][1:]), "-", e["msg"])
    else:
        print("  ✗", detalle)


def mostrar_qr(datos: dict) -> None:
    print("\nEscanea este QR con Google Authenticator (o similar):\n")
    # compact=True usa medios bloques: el QR ocupa la mitad de alto y cabe en pantalla.
    segno.make(datos["otpauth_uri"], error="l").terminal(compact=True, border=2)
    print("Si no se ve bien, agrega la cuenta a mano con esta clave:")
    print("   ", datos["secreto"], "\n")


def activar_mfa(datos: dict) -> bool:
    mostrar_qr(datos)
    r = cliente.post("/auth/mfa/activar", json={"token": datos["token"], "codigo": pedir("Código de 6 dígitos de la app: ")})
    if r.status_code != 200:
        mostrar_error(r)
        return False
    print("\n✔ Segundo factor activado. Tus códigos de respaldo (uso único, guárdalos YA):\n")
    for c in r.json()["codigos_respaldo"]:
        print("   ", c)
    return True


def registrar() -> None:
    print("\n── Registro (datos ficticios) ──")
    datos = {
        "username": pedir("Usuario: "),
        "password": pedir("Contraseña: ", secreto=True),
        "nombre": pedir("Nombre: "),
        "email": pedir("Correo: "),
        "telefono": pedir("Celular (9 dígitos, empieza con 9): "),
        "dni": pedir("DNI (8 dígitos): "),
        "tarjeta": pedir("Tarjeta (16 dígitos, de prueba): "),
    }
    r = cliente.post("/auth/registro", json=datos)
    if r.status_code != 201:
        mostrar_error(r)
        return
    fortaleza = r.json().get("fortaleza", {})
    print(f"\nFortaleza de tu contraseña: {fortaleza.get('nivel', '?').upper()}")
    for consejo in fortaleza.get("sugerencias", []):
        print("   -", consejo)
    activar_mfa(r.json())


def iniciar_sesion() -> None:
    print("\n── Iniciar sesión ──")
    r = cliente.post("/auth/login", json={"username": pedir("Usuario: "), "password": pedir("Contraseña: ", secreto=True)})
    if r.status_code != 200:
        mostrar_error(r)
        return
    datos = r.json()
    if datos["estado"] == "enrolar_mfa":
        print("Tu cuenta aún no tiene segundo factor. Vamos a activarlo.")
        activar_mfa(datos)
        return
    r = cliente.post("/auth/login/mfa", json={
        "token": datos["token"],
        "codigo": pedir("Código de la app (o un código de respaldo XXXX-XXXX): "),
    })
    if r.status_code != 200:
        mostrar_error(r)
        return
    print("\n✔ Sesión iniciada. Códigos de respaldo restantes:", r.json()["codigos_respaldo_restantes"])
    ver_perfil()


def ver_perfil() -> None:
    r = cliente.get("/me")
    if r.status_code != 200:
        print("  ✗ No hay sesión activa.")
        return
    print("\nLo que ve el cliente (datos enmascarados por el servidor):")
    for k, v in r.json().items():
        print(f"   {k:10} {v}")


def cerrar_sesion() -> None:
    cliente.post("/auth/logout")
    print("Sesión cerrada.")


def main() -> int:
    opciones = {"1": registrar, "2": iniciar_sesion, "3": ver_perfil, "4": cerrar_sesion}
    while True:
        print("\n1) Registrarme  2) Iniciar sesión  3) Ver mi perfil  4) Cerrar sesión  5) Salir")
        eleccion = pedir("> ")
        if eleccion == "5":
            return 0
        try:
            opciones.get(eleccion, lambda: print("Opción no válida."))()
        except httpx.ConnectError:
            print(f"  ✗ No pude conectar con {URL}. ¿Está corriendo uvicorn?")


if __name__ == "__main__":
    sys.exit(main())
