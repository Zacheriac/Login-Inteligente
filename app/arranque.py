"""Tareas que se hacen una vez al encender el servidor."""
import logging

from app import audit, config, db

log = logging.getLogger("login_inteligente.arranque")


def promover_admin_inicial() -> bool:
    """Crea el primer administrador a partir de ADMIN_INICIAL (ver config.admin_inicial)."""
    usuario = config.admin_inicial()
    if not usuario:
        return False
    if db.contar_usuarios()["admins"] > 0:
        log.info("ADMIN_INICIAL ignorado: ya existe un administrador. Puedes borrar la variable.")
        return False
    fila = db.buscar_por_username(usuario)
    if fila is None:
        log.warning("ADMIN_INICIAL=%s pero esa cuenta todavía no existe. Regístrala y reinicia.", audit.limpiar(usuario, 40))
        return False
    db.actualizar_usuario(fila["id"], rol="admin")
    audit.registrar("ADMIN_CREADO", user_id=fila["id"], username=fila["username"], via="ADMIN_INICIAL")
    log.warning("La cuenta %s fue promovida a administradora (ADMIN_INICIAL).", fila["username"])
    return True


def avisos_de_configuracion() -> list[str]:
    """Advertencias de configuración insegura al arrancar (quedan en el log del servidor)."""
    avisos = []
    if not config.es_desarrollo():
        if not config.cookie_segura():
            avisos.append("ENTORNO=produccion pero COOKIE_SECURE no es true: la cookie de sesión viajaría sin HTTPS.")
        if config.webauthn_rp_id() == "localhost":
            avisos.append("WEBAUTHN_RP_ID sigue en 'localhost': las passkeys no funcionarán en tu dominio público.")
        if not config.webauthn_origen().startswith("https://"):
            avisos.append("WEBAUTHN_ORIGIN no empieza con https:// en producción.")
    for a in avisos:
        log.warning("CONFIGURACIÓN: %s", a)
    return avisos
