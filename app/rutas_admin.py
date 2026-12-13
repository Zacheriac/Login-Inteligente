"""Panel de administración: SOLO rol admin. Mínimo privilegio y todo auditado.

  * Listados: datos enmascarados.
  * Ver datos completos: exige sesión reciente (<= 10 min) y queda en la auditoría con
    el nombre del admin que lo vio. Aun así, la tarjeta NUNCA se muestra completa.
  * El rol se lee de la base de datos en cada petición.
"""
from fastapi import APIRouter, Depends, HTTPException, Request

from app import alertas, audit, config, crypto, db, reloj, usuarios
from app.deps import admin_actual, admin_reciente, ip_cliente

router = APIRouter(prefix="/admin", dependencies=[Depends(admin_actual)])


def _fila_publica(fila) -> dict:
    """Metadatos de la cuenta + datos enmascarados (nunca datos completos)."""
    datos = usuarios.ver_usuario(fila["id"])
    datos.update({
        "totp_activo": bool(fila["totp_activo"]),
        "passkeys": len(db.listar_passkeys(fila["id"])),
        "intentos_fallidos": fila["intentos_fallidos"],
        "bloqueado_hasta": fila["bloqueado_hasta"],
    })
    return datos


@router.get("/resumen")
def resumen():
    desde_24h = reloj.hace(minutos=24 * 60)
    desde_14d = reloj.hace(minutos=14 * 24 * 60)
    cadena = audit.verificar_cadena()
    return {
        "usuarios": db.contar_usuarios(),
        "alertas_nuevas": db.contar_alertas_nuevas(),
        "fallos_por_hora": [{"hora": f["hora"], "n": f["n"]} for f in db.fallos_por_hora(desde_24h)],
        "eventos_por_tipo": [{"tipo": f["tipo"], "n": f["n"]} for f in db.eventos_por_tipo(desde_24h)],
        "cuentas_por_dia": [{"dia": f["dia"], "n": f["n"]} for f in db.cuentas_creadas_por_dia(desde_14d)],
        "cadena": {"ok": cadena["ok"], "eventos": cadena["total"], "roto_en": cadena["roto_en"],
                   "motivo": cadena["motivo"]},
    }


@router.get("/usuarios")
def listar_usuarios():
    try:
        return [_fila_publica(f) for f in db.listar_usuarios()]
    except crypto.DatoAlteradoError:
        audit.registrar("DATOS_ALTERADOS", detalle_origen="listado admin")
        raise HTTPException(500, "Error interno.")


@router.get("/usuarios/{user_id}/completo")
def ver_completo(user_id: str, request: Request, sesion: dict = Depends(admin_reciente)):
    fila = db.buscar_por_id(user_id)
    if fila is None:
        raise HTTPException(404, "No existe.")
    # Primero se AUDITA, luego se entrega: si el registro falla, igual queda rastro en el log del servidor.
    audit.registrar("ADMIN_VER_DATOS", user_id=user_id, username=fila["username"], ip=ip_cliente(request),
                    admin=sesion["user_id"])
    try:
        return usuarios.ver_usuario(user_id, completo=True)
    except crypto.DatoAlteradoError:
        audit.registrar("DATOS_ALTERADOS", user_id=user_id, username=fila["username"])
        raise HTTPException(500, "Error interno.")


def _cuenta_ajena(user_id: str, sesion: dict):
    fila = db.buscar_por_id(user_id)
    if fila is None:
        raise HTTPException(404, "No existe.")
    if fila["id"] == sesion["user_id"]:
        raise HTTPException(409, "No puedes hacer esto sobre tu propia cuenta.")
    return fila


@router.post("/usuarios/{user_id}/bloquear")
def bloquear(user_id: str, request: Request, sesion: dict = Depends(admin_reciente)):
    fila = _cuenta_ajena(user_id, sesion)
    db.actualizar_usuario(user_id, estado="bloqueado")
    db.borrar_sesiones_usuario(user_id)                  # cualquier sesión abierta muere al instante
    audit.registrar("ADMIN_BLOQUEO", user_id=user_id, username=fila["username"],
                    ip=ip_cliente(request), admin=sesion["user_id"])
    return {"estado": "bloqueado"}


@router.post("/usuarios/{user_id}/desbloquear")
def desbloquear(user_id: str, request: Request, sesion: dict = Depends(admin_reciente)):
    fila = _cuenta_ajena(user_id, sesion)
    db.actualizar_usuario(user_id, estado="activo", intentos_fallidos=0, bloqueado_hasta=None)
    audit.registrar("ADMIN_DESBLOQUEO", user_id=user_id, username=fila["username"],
                    ip=ip_cliente(request), admin=sesion["user_id"])
    return {"estado": "activo"}


@router.post("/usuarios/{user_id}/revocar-sesiones")
def revocar_sesiones(user_id: str, request: Request, sesion: dict = Depends(admin_reciente)):
    fila = _cuenta_ajena(user_id, sesion)
    db.borrar_sesiones_usuario(user_id)
    audit.registrar("ADMIN_REVOCAR_SESIONES", user_id=user_id, username=fila["username"],
                    ip=ip_cliente(request), admin=sesion["user_id"])
    return {"estado": "sesiones_revocadas"}


@router.get("/alertas")
def listar_alertas(solo_nuevas: bool = False, limite: int = 100):
    limite = max(1, min(limite, 500))
    return [dict(a) for a in db.listar_alertas(limite, solo_nuevas)]


@router.post("/alertas/{alerta_id}/vista")
def alerta_vista(alerta_id: int):
    if not db.marcar_alerta_vista(alerta_id):
        raise HTTPException(404, "No existe o ya estaba marcada.")
    return {"estado": "vista"}


@router.get("/auditoria")
def ver_auditoria(limite: int = 100, tipo: str | None = None):
    limite = max(1, min(limite, 500))
    return [dict(f) for f in db.ultimas_auditorias(limite, tipo[:40] if tipo else None)]


@router.get("/auditoria/verificar")
def verificar_auditoria():
    r = audit.verificar_cadena()
    return {"ok": r["ok"], "eventos": r["total"], "roto_en": r["roto_en"], "motivo": r["motivo"]}
