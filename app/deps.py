"""Dependencias compartidas por las rutas: IP real, límite de peticiones y control de acceso."""
from fastapi import Depends, HTTPException, Request

from app import audit, auth, config
from app.limitador import limitador_auth

COOKIE_SESION = "sesion"


def ip_cliente(request: Request) -> str:
    """IP del cliente.

    Sin proxy delante, es la IP de la conexión. Detrás de un proxy (Render, Fly...) la IP de
    la conexión es la del proxy y la real viene en X-Forwarded-For. Esa cabecera la puede
    escribir cualquiera, así que SOLO se confía en lo que añadieron NUESTROS proxies:
    se cuenta desde la derecha, saltando tantas entradas como proxies confiables haya
    (PROXIES_CONFIABLES). Lo que el atacante ponga a la izquierda se ignora.
    """
    saltos = config.proxies_confiables()
    if saltos > 0:
        cadena = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
        if len(cadena) >= saltos:
            return cadena[-saltos]
    return request.client.host if request.client else "desconocida"


def limitar(request: Request) -> None:
    ip = ip_cliente(request)
    permitido, espera = limitador_auth.permitir(ip)
    if not permitido:
        audit.registrar("LIMITE_EXCEDIDO", ip=ip, ruta=request.url.path)
        raise HTTPException(
            429, "Demasiadas solicitudes. Intenta más tarde.",
            headers={"Retry-After": str(espera)},
        )


def sesion_actual(request: Request) -> dict:
    """Sesión válida (cookie) -> {'user_id', 'creado_en', 'rol'}."""
    token = request.cookies.get(COOKIE_SESION)
    if not token:
        raise HTTPException(401, "No autenticado.")
    try:
        return auth.obtener_sesion_info(token)
    except auth.SesionInvalida:
        raise HTTPException(401, "No autenticado.")


def usuario_actual(sesion: dict = Depends(sesion_actual)) -> str:
    return sesion["user_id"]


def sesion_reciente(sesion: dict = Depends(sesion_actual)) -> dict:
    """Para acciones delicadas: hay que haber iniciado sesión hace poco (10 min)."""
    if not auth.sesion_reciente(sesion):
        raise HTTPException(403, "Por seguridad, vuelve a iniciar sesión para continuar con esta acción.")
    return sesion


def admin_actual(sesion: dict = Depends(sesion_actual)) -> dict:
    # El rol se lee de la BASE DE DATOS en cada petición, nunca de lo que diga el cliente.
    if sesion["rol"] != "admin":
        raise HTTPException(403, "No tienes permiso para esto.")
    return sesion


def admin_reciente(sesion: dict = Depends(admin_actual)) -> dict:
    if not auth.sesion_reciente(sesion):
        raise HTTPException(403, "Por seguridad, vuelve a iniciar sesión para continuar con esta acción.")
    return sesion
