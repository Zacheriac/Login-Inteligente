"""Passkeys (WebAuthn): el método principal y resistente al phishing.

Cómo funciona, en simple:
  * Al REGISTRAR una passkey, tu dispositivo (Windows Hello, huella del celular, llave USB)
    crea un par de claves. La PRIVADA nunca sale del dispositivo; al servidor solo llega la
    PÚBLICA. Para usarla, el dispositivo te pide tu rostro/huella/PIN (eso pasa en TU equipo:
    el servidor jamás recibe ni guarda tu cara).
  * Al INICIAR SESIÓN, el servidor envía un "desafío" aleatorio; el dispositivo lo firma con
    la clave privada y el servidor verifica la firma con la pública.
  * La firma incluye el dominio real del sitio. Una página falsa (phishing) tiene otro
    dominio, así que la firma no sirve. TOTP no tiene esa protección.

Reglas que aplicamos:
  * user_verification = REQUIRED: el dispositivo DEBE verificar a la persona (rostro/huella/PIN).
  * Cada desafío vale 5 min y se usa UNA sola vez.
  * Contador de firmas: si retrocede, la credencial pudo clonarse -> falla + alerta crítica.
  * Attestation "none": no pedimos al fabricante que certifique el aparato (más privacidad).
"""
import json
import logging
from datetime import timedelta

from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app import audit, auth, config, db, reloj

log = logging.getLogger("login_inteligente.passkeys")


class ErrorPasskey(Exception):
    """Falló una operación de passkeys. Al cliente solo se le dice algo genérico."""


def _guardar_desafio(user_id: str, tipo: str, challenge: bytes) -> None:
    expira = reloj.iso(reloj.ahora() + timedelta(seconds=config.DURACION_DESAFIO))
    db.guardar_desafio(user_id, tipo, bytes_to_base64url(challenge), expira)


def _tomar_desafio(user_id: str, tipo: str) -> bytes:
    fila = db.tomar_desafio(user_id, tipo)           # lo borra: un solo uso
    if fila is None or reloj.iso() >= fila["expira_en"]:
        raise ErrorPasskey("desafío inexistente o vencido")
    return base64url_to_bytes(fila["challenge"])


def _descriptores(user_id: str) -> list[PublicKeyCredentialDescriptor]:
    return [PublicKeyCredentialDescriptor(id=base64url_to_bytes(p["credential_id"]))
            for p in db.listar_passkeys(user_id)]


# ─────────────────────────────────────────────────────────────
# Registro de una passkey nueva
# ─────────────────────────────────────────────────────────────
def opciones_registro(user_id: str) -> dict:
    fila = db.buscar_por_id(user_id)
    if fila is None:
        raise ErrorPasskey("usuario inexistente")
    if len(db.listar_passkeys(user_id)) >= config.MAX_PASSKEYS:
        raise ErrorPasskey("máximo de passkeys alcanzado")

    opciones = generate_registration_options(
        rp_id=config.webauthn_rp_id(),
        rp_name=config.RP_NOMBRE,
        user_name=fila["username"],
        user_id=fila["id"].encode("utf-8"),
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=_descriptores(user_id),     # no registrar dos veces el mismo aparato
    )
    _guardar_desafio(user_id, "registro", opciones.challenge)
    return json.loads(options_to_json(opciones))


def confirmar_registro(user_id: str, credencial: dict, nombre: str, ip: str | None = None) -> None:
    fila = db.buscar_por_id(user_id)
    if fila is None:
        raise ErrorPasskey("usuario inexistente")
    try:
        verificado = verify_registration_response(
            credential=credencial,
            expected_challenge=_tomar_desafio(user_id, "registro"),
            expected_rp_id=config.webauthn_rp_id(),
            expected_origin=config.webauthn_origen(),
            require_user_verification=True,
        )
    except ErrorPasskey:
        raise
    except Exception as e:
        log.info("Registro de passkey rechazado: %s", e)
        raise ErrorPasskey("credencial inválida")

    try:
        db.crear_passkey(
            user_id,
            bytes_to_base64url(verificado.credential_id),
            bytes_to_base64url(verificado.credential_public_key),
            verificado.sign_count,
            audit.limpiar(nombre.strip() or "Mi dispositivo", 40),
            reloj.iso(),
        )
    except Exception:
        raise ErrorPasskey("credencial ya registrada")
    audit.registrar("PASSKEY_REGISTRADA", user_id=user_id, username=fila["username"], ip=ip)


def eliminar(user_id: str, passkey_id: int, ip: str | None = None) -> None:
    fila = db.buscar_por_id(user_id)
    pks = db.listar_passkeys(user_id)
    # No dejar la cuenta sin ningún segundo factor (quedaría imposible de usar).
    if len(pks) <= 1 and not (fila and fila["totp_activo"]):
        raise ErrorPasskey("es tu único segundo factor")
    if not db.borrar_passkey(user_id, passkey_id):
        raise ErrorPasskey("passkey inexistente")
    audit.registrar("PASSKEY_ELIMINADA", user_id=user_id, username=fila["username"], ip=ip)


def finalizar_enrolamiento_con_passkey(token_enrolar: str, credencial: dict, nombre: str,
                                       ip: str | None = None) -> list[str]:
    """Alta inicial: se usa el token 'enrolar' (recién creada la cuenta) para registrar la 1.ª passkey."""
    ses = auth._validar_token(token_enrolar, "enrolar")
    confirmar_registro(ses["user_id"], credencial, nombre, ip)
    db.borrar_sesion(auth._hash_token(token_enrolar))
    fila = db.buscar_por_id(ses["user_id"])
    audit.registrar("MFA_ACTIVADO", user_id=fila["id"], username=fila["username"], ip=ip, metodo="passkey")
    return auth._generar_codigos_respaldo(fila["id"])


# ─────────────────────────────────────────────────────────────
# Login con passkey (segundo paso)
# ─────────────────────────────────────────────────────────────
def opciones_login(token_mfa: str, ip: str | None = None) -> dict:
    _, fila = auth.validar_token_mfa(token_mfa, ip)
    descriptores = _descriptores(fila["id"])
    if not descriptores:
        raise auth.ErrorAutenticacion()
    opciones = generate_authentication_options(
        rp_id=config.webauthn_rp_id(),
        allow_credentials=descriptores,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    _guardar_desafio(fila["id"], "login", opciones.challenge)
    return json.loads(options_to_json(opciones))


def completar_login(token_mfa: str, credencial: dict, ip: str | None = None) -> dict:
    _, fila = auth.validar_token_mfa(token_mfa, ip)
    try:
        challenge = _tomar_desafio(fila["id"], "login")
        cred_id = credencial.get("id", "") if isinstance(credencial, dict) else ""
        pk = db.buscar_passkey(fila["id"], cred_id) if isinstance(cred_id, str) else None
        if pk is None:
            raise ErrorPasskey("credencial desconocida")
        # Se pasa 0 como contador "actual" a propósito: el chequeo de retroceso lo hacemos
        # nosotros abajo para poder AUDITAR el caso y lanzar la alerta crítica.
        v = verify_authentication_response(
            credential=credencial,
            expected_challenge=challenge,
            expected_rp_id=config.webauthn_rp_id(),
            expected_origin=config.webauthn_origen(),
            credential_public_key=base64url_to_bytes(pk["public_key"]),
            credential_current_sign_count=0,
            require_user_verification=True,
        )
    except Exception as e:
        if not isinstance(e, ErrorPasskey):
            log.info("Login con passkey rechazado: %s", e)
        auth._registrar_fallo(fila, "PASSKEY_FALLO", ip)
        raise auth.ErrorAutenticacion()

    if (v.new_sign_count != 0 or pk["sign_count"] != 0) and v.new_sign_count <= pk["sign_count"]:
        audit.registrar("PASSKEY_CLON", user_id=fila["id"], username=fila["username"], ip=ip,
                        esperado_mayor_que=pk["sign_count"], recibido=v.new_sign_count)
        auth._registrar_fallo(fila, "PASSKEY_FALLO", ip)
        raise auth.ErrorAutenticacion()

    db.actualizar_uso_passkey(pk["id"], v.new_sign_count, reloj.iso())
    return auth._finalizar_login(fila, "passkey", ip, token_mfa)
