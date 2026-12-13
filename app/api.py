"""API HTTP (FastAPI). Es la ÚNICA puerta de entrada a los datos.

El cliente (web, consola, móvil...) nunca toca la base de datos ni conoce
ninguna clave: solo envía JSON y recibe JSON. Toda validación importante se hace
AQUÍ, en el servidor, porque todo lo que llega desde fuera se considera no confiable.

Cómo arrancarla (desde la raíz del proyecto):
    python -m uvicorn app.api:api --reload
Abre   http://localhost:8000   (usa "localhost", no 127.0.0.1: las passkeys lo exigen)
Documentación interactiva (solo en desarrollo):  http://localhost:8000/docs

Las funciones de los endpoints son "def" normales (no "async def") a propósito. Argon2 es
lento y bloquea; FastAPI ejecuta las "def" en hilos aparte y así no congela el servidor.

Organización:
    deps.py          dependencias: IP real, límite de peticiones, control de acceso
    esquemas.py      formato de lo que se acepta
    rutas_auth.py    registro, login, passkeys, mi cuenta
    rutas_admin.py   panel de administración
"""
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app import arranque, config, db
from app.rutas_admin import router as router_admin
from app.rutas_auth import cuenta as router_cuenta
from app.rutas_auth import router as router_auth
from app.vigilante import vigilante

log = logging.getLogger("login_inteligente.api")

_RUTAS_DOCS = ("/docs", "/openapi.json", "/docs/oauth2-redirect")
WEB = Path(__file__).resolve().parent.parent / "web"

# Política de contenido: la página solo puede cargar SUS PROPIOS archivos. Sin scripts ni
# estilos "en línea": aunque alguien lograra inyectar HTML (XSS), el navegador no lo ejecutaría.
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


@asynccontextmanager
async def _ciclo_de_vida(_):
    db.inicializar()
    arranque.avisos_de_configuracion()
    arranque.promover_admin_inicial()
    vigilante.iniciar()          # monitoreo continuo en segundo plano
    yield
    vigilante.detener()


api = FastAPI(
    title="Login Inteligente",
    lifespan=_ciclo_de_vida,
    # En producción no se publica la documentación (menos información para un atacante).
    docs_url="/docs" if config.es_desarrollo() else None,
    openapi_url="/openapi.json" if config.es_desarrollo() else None,
    redoc_url=None,
)


@api.middleware("http")
async def barreras(request: Request, call_next):
    # 1) Comprobación de origen en peticiones que modifican algo (defensa extra contra CSRF).
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origen = request.headers.get("origin")
        if origen is not None and origen not in config.origenes_permitidos():
            return JSONResponse({"detail": "Origen no permitido."}, status_code=403)

    respuesta = await call_next(request)

    # 2) Cabeceras de seguridad en TODAS las respuestas.
    respuesta.headers["X-Content-Type-Options"] = "nosniff"        # el navegador no "adivina" tipos
    respuesta.headers["X-Frame-Options"] = "DENY"                  # nadie puede meterte en un iframe
    respuesta.headers["Referrer-Policy"] = "no-referrer"
    respuesta.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    respuesta.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if request.url.path.startswith(("/auth", "/me", "/admin")):
        respuesta.headers["Cache-Control"] = "no-store"            # nada sensible queda en caché
    if request.url.path not in _RUTAS_DOCS:                        # /docs necesita cargar scripts externos
        respuesta.headers["Content-Security-Policy"] = CSP
    if config.cookie_segura():
        respuesta.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return respuesta


api.include_router(router_auth)
api.include_router(router_cuenta)
api.include_router(router_admin)


@api.get("/salud")
def salud():
    """Para que la plataforma de hosting compruebe que la app está viva. No revela nada."""
    return {"estado": "ok"}


# ─────────────────────────────────────────────────────────────
# Cliente web (HTML/CSS/JS plano, sin instalar nada)
# ─────────────────────────────────────────────────────────────
if WEB.is_dir():
    api.mount("/static", StaticFiles(directory=WEB / "static"), name="static")

    @api.get("/", include_in_schema=False)
    def inicio():
        return FileResponse(WEB / "index.html", headers={"Cache-Control": "no-cache"})
