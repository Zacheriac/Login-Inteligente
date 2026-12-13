"""Pruebas ofensivas: ataca TU PROPIA app y comprueba que las defensas funcionan.

Uso (con el servidor encendido en otra terminal):
    python scripts/pruebas_ofensivas.py
    python scripts/pruebas_ofensivas.py --url http://localhost:8000

Solo ataca la URL que le indiques: úsalo únicamente contra tu propia aplicación.
Cada prueba imprime PASS (la defensa funcionó) o FAIL (hay una brecha).
Crea cuentas ficticias "pentest_xxxx" con datos inventados.

Cada prueba corresponde a una vulnerabilidad del código original (ver docs/ANTES_Y_DESPUES.md).
"""
import argparse
import os
import random
import secrets
import statistics
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import totp  # noqa: E402  (para generar códigos TOTP de la cuenta de prueba)

RESULTADOS: list[tuple[str, bool, str]] = []
CLAVE = "Una-clave-larga-y-unica-2026"


def registrar(nombre: str, ok: bool, detalle: str = "") -> None:
    RESULTADOS.append((nombre, ok, detalle))
    print(f"  [{'PASS' if ok else 'FAIL'}] {nombre}" + (f"  → {detalle}" if detalle else ""))


class Cliente:
    def __init__(self, base: str):
        self.base = base.rstrip("/")
        self.http = httpx.Client(timeout=30)

    def post(self, ruta: str, esperar_429: bool = True, **kw):
        """POST que espera si el límite de peticiones nos frena (para no falsear otras pruebas)."""
        while True:
            r = self.http.post(self.base + ruta, **kw)
            if r.status_code == 429 and esperar_429:
                time.sleep(min(int(r.headers.get("retry-after", "5")), 65))
                continue
            return r

    def get(self, ruta: str, **kw):
        return self.http.get(self.base + ruta, **kw)


def nueva_cuenta(c: Cliente, con_totp=True):
    sufijo = secrets.token_hex(3)
    n = random.randint(10_000_000, 99_999_999)
    datos = dict(username=f"pentest_{sufijo}", password=CLAVE, nombre="Cuenta Pentest",
                 email=f"pentest_{sufijo}@example.com", telefono="9" + str(random.randint(10**7, 10**8 - 1)),
                 dni=str(n), tarjeta="4111 1111 1111 1111")
    r = c.post("/auth/registro", json=datos)
    assert r.status_code == 201, f"No pude crear la cuenta de prueba: {r.status_code} {r.text}"
    secreto = r.json()["secreto"]
    codigo = totp.codigo_para_paso(secreto, totp.paso_actual(time.time()))
    r2 = c.post("/auth/mfa/activar", json={"token": r.json()["token"], "codigo": codigo})
    assert r2.status_code == 200, r2.text
    return datos, secreto


def login(c: Cliente, datos, clave=None):
    return c.post("/auth/login", json={"username": datos["username"], "password": clave or datos["password"]})


# ─────────────────────────────────────────────────────────────
def prueba_fuerza_bruta(c: Cliente):
    print("\n1. Fuerza bruta contra el login (vulnerabilidad 4: sin límite de intentos)")
    datos, secreto = nueva_cuenta(c)
    codigos = []
    for i in range(8):
        codigos.append(login(c, datos, f"intento-incorrecto-{i}").status_code)
    registrar("Todos los intentos fallidos reciben 401", set(codigos) == {401}, str(codigos))
    r = login(c, datos)   # ahora con la contraseña CORRECTA
    registrar("Con la contraseña correcta, la cuenta sigue bloqueada (mismo mensaje genérico)",
              r.status_code == 401 and "bloqueada" in r.json().get("detail", ""), f"{r.status_code}")


def prueba_enumeracion(c: Cliente):
    print("\n2. Enumeración de usuarios (vulnerabilidad 3: mensajes distintos)")
    datos, _ = nueva_cuenta(c)
    a = login(c, datos, "clave-incorrecta-1")
    b = c.post("/auth/login", json={"username": "no_existe_" + secrets.token_hex(3), "password": "clave-incorrecta-1"})
    registrar("Usuario real con clave mala vs. usuario inexistente: misma respuesta",
              (a.status_code, a.text) == (b.status_code, b.text), f"{a.status_code} / {b.status_code}")

    def mediana(usuario, n=5):
        tiempos = []
        for _ in range(n):
            t = time.perf_counter()
            c.post("/auth/login", json={"username": usuario, "password": "clave-incorrecta-2"})
            tiempos.append(time.perf_counter() - t)
        return statistics.median(tiempos)
    otro, _ = nueva_cuenta(c)
    t_real, t_falso = mediana(otro["username"], 4), mediana("no_existe_" + secrets.token_hex(3), 4)
    razon = max(t_real, t_falso) / max(min(t_real, t_falso), 1e-6)
    registrar("El tiempo de respuesta no delata si el usuario existe", razon < 2.0,
              f"real={t_real*1000:.0f} ms, inexistente={t_falso*1000:.0f} ms")


def prueba_traversal(c: Cliente):
    print("\n3. Path traversal con el nombre de usuario (vulnerabilidad 2)")
    for payload in ("../x", "..\\..\\windows\\win.ini", "../../etc/passwd", "a/../b"):
        d = dict(username=payload, password=CLAVE, nombre="X Y", email="x@example.com",
                 telefono="987654321", dni="12345678", tarjeta="4111 1111 1111 1111")
        r = c.post("/auth/registro", json=d)
        registrar(f"Registro con usuario {payload!r} rechazado", r.status_code == 422, str(r.status_code))
    r = c.post("/auth/login", json={"username": "../../etc/passwd", "password": "x"})
    registrar("Login con '../../etc/passwd' no filtra nada", r.status_code in (401, 422) and "root:" not in r.text)


def prueba_sqli(c: Cliente):
    print("\n4. Inyección SQL")
    for payload in ("' OR '1'='1", "admin'--", "'; DROP TABLE usuarios;--", "\" OR \"\"=\""):
        r = c.post("/auth/login", json={"username": payload[:30], "password": payload})
        registrar(f"Login con {payload!r} no concede acceso", r.status_code in (401, 422), str(r.status_code))
    datos, _ = nueva_cuenta(c)
    registrar("La tabla de usuarios sigue funcionando después de los ataques", login(c, datos).status_code == 200)


def prueba_mass_assignment(c: Cliente):
    print("\n5. Asignación masiva (intentar hacerse admin al registrarse)")
    d = dict(username="pentest_" + secrets.token_hex(3), password=CLAVE, nombre="X Y", email="m@example.com",
             telefono="987654321", dni="87654321", tarjeta="4111 1111 1111 1111", rol="admin", estado="activo")
    r = c.post("/auth/registro", json=d)
    registrar("Campos extra como 'rol' son rechazados", r.status_code == 422, str(r.status_code))


def prueba_acceso(c: Cliente):
    print("\n6. Control de acceso y sesiones")
    for ruta in ("/me", "/admin/usuarios", "/admin/auditoria", "/admin/resumen"):
        r = c.get(ruta)
        registrar(f"{ruta} sin sesión → 401", r.status_code == 401, str(r.status_code))
    falsa = httpx.Client(cookies={"sesion": "admin"}, timeout=30)
    r = falsa.get(c.base + "/admin/usuarios")
    registrar("Cookie de sesión inventada ('admin') no sirve", r.status_code == 401, str(r.status_code))
    token_real_pero_mfa = None
    datos, _ = nueva_cuenta(c)
    token_real_pero_mfa = login(c, datos).json().get("token", "")
    falsa2 = httpx.Client(cookies={"sesion": token_real_pero_mfa}, timeout=30)
    r = falsa2.get(c.base + "/me")
    registrar("El token intermedio del paso 1 NO sirve como sesión", r.status_code == 401, str(r.status_code))
    # Un usuario normal no entra al panel admin
    d2, s2 = nueva_cuenta(c)
    p1 = login(c, d2).json()
    time.sleep(1)
    r = c.post("/auth/login/mfa", json={"token": p1["token"], "codigo": totp.codigo_para_paso(s2, totp.paso_actual(time.time()) + 1)})
    if r.status_code == 200:
        r = c.get("/admin/usuarios")
        registrar("Usuario normal (con sesión válida) recibe 403 en /admin", r.status_code == 403, str(r.status_code))
    c.http.cookies.clear()


def prueba_totp(c: Cliente):
    print("\n7. Segundo factor: replay y adivinanza (vulnerabilidad 6: código sin expiración ni límite)")
    datos, secreto = nueva_cuenta(c)
    paso = totp.paso_actual(time.time()) + 1       # el siguiente código (el de activación ya se gastó)
    time.sleep(max(0, (paso * 30) - time.time()) + 0.5)
    p1 = login(c, datos).json()
    codigo = totp.codigo_para_paso(secreto, paso)
    r1 = c.post("/auth/login/mfa", json={"token": p1["token"], "codigo": codigo})
    c.http.cookies.clear()
    p1b = login(c, datos).json()
    r2 = c.post("/auth/login/mfa", json={"token": p1b["token"], "codigo": codigo})
    registrar("Un código válido funciona una vez", r1.status_code == 200, str(r1.status_code))
    registrar("Reutilizar el mismo código (replay) falla", r2.status_code == 401, str(r2.status_code))
    c.http.cookies.clear()
    d2, _ = nueva_cuenta(c)
    estados = []
    for _ in range(7):
        t = login(c, d2).json().get("token")
        if not t:
            estados.append("bloqueada")
            break
        estados.append(c.post("/auth/login/mfa", json={"token": t, "codigo": f"{random.randint(0, 999999):06d}"}).status_code)
    registrar("Adivinar el código de 6 dígitos termina en bloqueo", "bloqueada" in estados, str(estados))


def prueba_origen_y_cabeceras(c: Cliente):
    print("\n8. CSRF, cabeceras y exposición")
    r = c.post("/auth/login", json={"username": "x", "password": "y"}, headers={"Origin": "https://sitio-malicioso.example"})
    registrar("POST desde otro origen rechazado (403)", r.status_code == 403, str(r.status_code))
    r = c.get("/")
    h = r.headers
    csp = h.get("content-security-policy", "")
    registrar("CSP estricta (sin 'unsafe-inline')", "script-src 'self'" in csp and "unsafe-inline" not in csp)
    registrar("X-Frame-Options: DENY", h.get("x-frame-options") == "DENY")
    registrar("X-Content-Type-Options: nosniff", h.get("x-content-type-options") == "nosniff")
    registrar("No se revela la versión del servidor/framework en el cuerpo de un error",
              "traceback" not in c.get("/ruta-que-no-existe").text.lower())
    docs = c.get("/docs").status_code
    print(f"     (info) /docs devuelve {docs}: en producción debe ser 404")
    registrar("Archivos del proyecto no son accesibles por la web",
              all(c.get(p).status_code == 404 for p in ("/.env", "/app/config.py", "/static/../.env", "/data/login.db")))


def prueba_payload_grande(c: Cliente):
    print("\n9. Denegación de servicio por datos enormes")
    t = time.perf_counter()
    r = c.post("/auth/login", json={"username": "a", "password": "A" * 5_000_000})
    registrar("Contraseña de 5 MB rechazada rápido (no ahoga a Argon2)", r.status_code == 422 and time.perf_counter() - t < 5,
              f"{r.status_code} en {time.perf_counter() - t:.1f}s")


def prueba_limite(c: Cliente):
    print("\n10. Límite de peticiones por IP (ráfaga automatizada)")
    time.sleep(61)       # ventana limpia
    codigos = [c.post("/auth/login", esperar_429=False, json={"username": "x", "password": "y"}).status_code for _ in range(45)]
    registrar("Tras ~30 peticiones en un minuto llegan respuestas 429", 429 in codigos, f"primer 429 en la petición {codigos.index(429) + 1}" if 429 in codigos else "nunca")


def alertas_generadas():
    """Si el script corre en la misma máquina/BD que el servidor, muestra las alertas que quedaron."""
    try:
        from app import db
        filas = db.listar_alertas(20)
    except Exception:
        print("\n(No pude leer la base de datos local: revisa las alertas desde el panel de administración.)")
        return
    print("\nAlertas que dejaron estos ataques (detección):")
    for a in filas:
        print(f"  [{a['severidad'].upper():7}] {a['tipo']:24} {a['descripcion'][:80]}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=os.environ.get("URL_PRUEBAS", "http://localhost:8000"))
    ap.add_argument("--rapido", action="store_true", help="omite la prueba de límite (tarda ~1 min más)")
    args = ap.parse_args()
    c = Cliente(args.url)
    try:
        c.get("/salud")
    except httpx.HTTPError:
        print(f"No hay servidor en {args.url}. Enciéndelo primero (python -m uvicorn app.api:api).")
        return 2
    print(f"Atacando {args.url} (solo tu propia app, con datos ficticios)…")
    pruebas = [prueba_fuerza_bruta, prueba_enumeracion, prueba_traversal, prueba_sqli, prueba_mass_assignment,
               prueba_acceso, prueba_totp, prueba_origen_y_cabeceras, prueba_payload_grande]
    if not args.rapido:
        pruebas.append(prueba_limite)
    for p in pruebas:
        p(c)
    alertas_generadas()
    fallos = [r for r in RESULTADOS if not r[1]]
    print(f"\nResultado: {len(RESULTADOS) - len(fallos)}/{len(RESULTADOS)} defensas funcionaron.")
    for nombre, _, detalle in fallos:
        print(f"  ✗ {nombre} {detalle}")
    return 1 if fallos else 0


if __name__ == "__main__":
    sys.exit(main())
