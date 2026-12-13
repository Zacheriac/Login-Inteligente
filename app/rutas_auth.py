"""Rutas de autenticación y de la cuenta propia."""
import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from app import audit, auth, config, crypto, db, passkeys, usuarios
from app.deps import COOKIE_SESION, ip_cliente, limitar, sesion_reciente, usuario_actual
from app.esquemas import (CodigoIn, EvaluarPasswordIn, LoginIn, PasskeyEnrolarIn, PasskeyLoginIn,
                          PasskeyRegistroIn, RegistroIn, TokenIn)

log = logging.getLogger("login_inteligente.api")

router = APIRouter(prefix="/auth", dependencies=[Depends(limitar)])
cuenta = APIRouter()      # /me y gestión de la propia cuenta


def _error_passkey():
    return HTTPException(400, "No se pudo completar la operación con la passkey.")


def _cookie_de_sesion(respuesta: JSONResponse, token: str) -> JSONResponse:
    respuesta.set_cookie(
        COOKIE_SESION, token,
        httponly=True,                      # JavaScript no puede leerla (protege contra XSS)
        secure=config.cookie_segura(),      # en producción, solo viaja por HTTPS
        samesite="strict",                  # no se envía desde otros sitios (protege contra CSRF)
        max_age=config.SESION_MAXIMA,
        path="/",
    )
    return respuesta


# ─────────────────────────────────────────────────────────────
# Registro y alta del segundo factor
# ─────────────────────────────────────────────────────────────
@router.post("/registro", status_code=201)
def registro(datos: RegistroIn, ip: str = Depends(ip_cliente)):
    try:
        uid = usuarios.registrar_usuario(**datos.model_dump())
    except usuarios.PasswordDebilError as e:
        raise HTTPException(422, {"mensaje": "Contraseña insegura.", "problemas": e.problemas})
    except usuarios.ErrorValidacion as e:
        raise HTTPException(422, str(e))
    except db.UsuarioDuplicadoError:
        raise HTTPException(409, "No se pudo crear la cuenta con esos datos.")
    audit.registrar("REGISTRO", user_id=uid, username=datos.username.strip(), ip=ip)
    respuesta = auth.iniciar_enrolamiento(uid)
    # Se informa al cliente de qué tan fuerte es su contraseña (débil ya fue rechazada arriba).
    respuesta["fortaleza"] = usuarios.evaluar_password(
        datos.password, datos.username.strip(), datos.nombre.strip(),
        datos.email.strip().lower(), datos.dni, datos.telefono,
    )
    return respuesta


@router.post("/password/evaluar")
def evaluar_password(datos: EvaluarPasswordIn):
    """Medidor de fortaleza en vivo. No guarda nada. Está limitado por IP como el resto de /auth."""
    return usuarios.evaluar_password(
        datos.password, datos.username.strip(), datos.nombre.strip(),
        datos.email.strip().lower(), datos.dni, datos.telefono,
    )


@router.post("/mfa/activar")
def activar_mfa(datos: CodigoIn, ip: str = Depends(ip_cliente)):
    try:
        codigos = auth.confirmar_enrolamiento(datos.token, datos.codigo, ip)
    except (auth.ErrorAutenticacion, auth.SesionInvalida):
        raise HTTPException(401, "Código o sesión inválidos.")
    return {
        "estado": "mfa_activo",
        "codigos_respaldo": codigos,
        "aviso": "Guárdalos ahora en un lugar seguro. No se volverán a mostrar.",
    }


@router.post("/enrolar/passkey/opciones")
def enrolar_passkey_opciones(datos: TokenIn):
    try:
        ses = auth._validar_token(datos.token, "enrolar")
        return passkeys.opciones_registro(ses["user_id"])
    except (auth.SesionInvalida, passkeys.ErrorPasskey):
        raise _error_passkey()


@router.post("/enrolar/passkey")
def enrolar_passkey(datos: PasskeyEnrolarIn, ip: str = Depends(ip_cliente)):
    try:
        codigos = passkeys.finalizar_enrolamiento_con_passkey(datos.token, datos.credencial, datos.nombre, ip)
    except (auth.SesionInvalida, passkeys.ErrorPasskey):
        raise _error_passkey()
    return {
        "estado": "mfa_activo",
        "codigos_respaldo": codigos,
        "aviso": "Guárdalos ahora en un lugar seguro. No se volverán a mostrar.",
    }


# ─────────────────────────────────────────────────────────────
# Login
# ─────────────────────────────────────────────────────────────
@router.post("/login")
def login(datos: LoginIn, ip: str = Depends(ip_cliente)):
    try:
        return auth.iniciar_login(datos.username, datos.password, ip)
    except auth.ErrorAutenticacion:
        raise HTTPException(401, auth.MENSAJE_GENERICO)
    except auth.EnrolamientoExpirado:
        # Solo se llega aquí con la contraseña CORRECTA, así que no filtra nada a un extraño.
        raise HTTPException(403, "La verificación de tu cuenta venció. Contacta a soporte.")


@router.post("/login/mfa")
def login_mfa(datos: CodigoIn, ip: str = Depends(ip_cliente)):
    try:
        r = auth.completar_login(datos.token, datos.codigo, ip)
    except (auth.ErrorAutenticacion, auth.SesionInvalida):
        raise HTTPException(401, auth.MENSAJE_GENERICO)
    return _cookie_de_sesion(JSONResponse({
        "estado": "ok",
        "metodo": r["metodo"],
        "codigos_respaldo_restantes": r["codigos_restantes"],
    }), r["token_sesion"])


@router.post("/login/passkey/opciones")
def login_passkey_opciones(datos: TokenIn, ip: str = Depends(ip_cliente)):
    try:
        return passkeys.opciones_login(datos.token, ip)
    except (auth.ErrorAutenticacion, auth.SesionInvalida):
        raise HTTPException(401, auth.MENSAJE_GENERICO)


@router.post("/login/passkey")
def login_passkey(datos: PasskeyLoginIn, ip: str = Depends(ip_cliente)):
    try:
        r = passkeys.completar_login(datos.token, datos.credencial, ip)
    except (auth.ErrorAutenticacion, auth.SesionInvalida):
        raise HTTPException(401, auth.MENSAJE_GENERICO)
    return _cookie_de_sesion(JSONResponse({
        "estado": "ok",
        "metodo": r["metodo"],
        "codigos_respaldo_restantes": r["codigos_restantes"],
    }), r["token_sesion"])


@router.post("/logout")
def logout(request: Request, ip: str = Depends(ip_cliente)):
    token = request.cookies.get(COOKIE_SESION)
    if token:
        auth.cerrar_sesion(token)
    respuesta = JSONResponse({"estado": "sesion_cerrada"})
    respuesta.delete_cookie(COOKIE_SESION, path="/")
    return respuesta


# ─────────────────────────────────────────────────────────────
# Mi cuenta (requiere sesión)
# ─────────────────────────────────────────────────────────────
@cuenta.get("/me")
def me(user_id: str = Depends(usuario_actual)):
    try:
        datos = usuarios.ver_usuario(user_id)       # enmascarado por defecto
    except crypto.DatoAlteradoError:
        audit.registrar("DATOS_ALTERADOS", user_id=user_id)
        raise HTTPException(500, "Error interno.")
    if datos is None:
        raise HTTPException(401, "No autenticado.")
    fila = db.buscar_por_id(user_id)
    datos["seguridad"] = {
        "passkeys": [
            {"id": p["id"], "nombre": p["nombre"], "creado_en": p["creado_en"], "ultimo_uso": p["ultimo_uso"]}
            for p in db.listar_passkeys(user_id)
        ],
        "totp_activo": bool(fila["totp_activo"]),
        "codigos_respaldo_restantes": db.contar_codigos_pendientes(user_id),
    }
    return datos


@cuenta.post("/me/passkeys/opciones")
def mis_passkeys_opciones(sesion: dict = Depends(sesion_reciente)):
    try:
        return passkeys.opciones_registro(sesion["user_id"])
    except passkeys.ErrorPasskey:
        raise _error_passkey()


@cuenta.post("/me/passkeys", status_code=201)
def mis_passkeys_agregar(datos: PasskeyRegistroIn, request: Request, sesion: dict = Depends(sesion_reciente)):
    try:
        passkeys.confirmar_registro(sesion["user_id"], datos.credencial, datos.nombre, ip_cliente(request))
    except passkeys.ErrorPasskey:
        raise _error_passkey()
    return {"estado": "passkey_registrada"}


@cuenta.delete("/me/passkeys/{passkey_id}")
def mis_passkeys_borrar(passkey_id: int, request: Request, sesion: dict = Depends(sesion_reciente)):
    try:
        passkeys.eliminar(sesion["user_id"], passkey_id, ip_cliente(request))
    except passkeys.ErrorPasskey as e:
        raise HTTPException(409, "No se puede eliminar: " + str(e) + ".")
    return {"estado": "passkey_eliminada"}


@cuenta.post("/me/codigos-respaldo")
def regenerar_codigos(request: Request, sesion: dict = Depends(sesion_reciente)):
    """Genera 10 códigos nuevos; los anteriores dejan de servir."""
    fila = db.buscar_por_id(sesion["user_id"])
    codigos = auth._generar_codigos_respaldo(fila["id"])
    audit.registrar("RESPALDO_REGENERADOS", user_id=fila["id"], username=fila["username"], ip=ip_cliente(request))
    return {"codigos_respaldo": codigos, "aviso": "Guárdalos ahora. Los anteriores ya no sirven."}
