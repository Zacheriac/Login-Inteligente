"""Reglas de detección: convierten eventos de auditoría en ALERTAS.

Cada evento que se audita pasa por `evaluar()`. Las reglas miran el evento y, cuando
hace falta, cuentan eventos parecidos en una ventana de tiempo (10 min por defecto).

  Evento                                   Regla                               Severidad
  ───────────────────────────────────────  ──────────────────────────────────  ─────────
  CUENTA_BLOQUEADA                         Se agotaron los intentos             media
  USUARIO_INEXISTENTE  (>= 5 en 10 min/IP) Escaneo de usuarios                  alta
  LOGIN_FALLO/USUARIO_INEXISTENTE          Password spraying: una IP prueba     alta
                       (>= 3 usernames)    pocas claves en muchas cuentas
  MFA_FALLO            (>= 3 en 10 min)    Clave correcta, 2.º factor falla:    alta
                                           posible contraseña robada
  RESPALDO_USADO                           Se gastó un código de emergencia     media
  LOGIN_COMPLETO       desde IP nueva      Acceso desde un lugar nunca visto    info
  LIMITE_EXCEDIDO      (>= 3 en 10 min)    Ráfaga de peticiones (automatizada)  media
  PASSKEY_CLON                             Contador de la passkey retrocedió:   crítica
                                           posible clonación
  INTEGRIDAD_ROTA / DATOS_ALTERADOS        La cadena o un dato cifrado fue      crítica
                                           manipulado
  ADMIN_VER_DATOS                          Un admin vio datos completos         info

Antirruido: si ya existe una alerta del mismo tipo, usuario e IP en la ventana, no se repite.
"""
import logging

from app import config, db, notificaciones, reloj

log = logging.getLogger("login_inteligente.alertas")

SEVERIDADES = ("info", "media", "alta", "critica")
_FALLOS_DE_LOGIN = ("LOGIN_FALLO", "USUARIO_INEXISTENTE")


def crear(severidad: str, tipo: str, descripcion: str,
          user_id: str | None = None, ip: str | None = None) -> int | None:
    desde = reloj.hace(minutos=config.VENTANA_ALERTAS_MIN)
    if db.alerta_reciente(tipo, user_id, ip, desde):
        return None
    alerta_id = db.crear_alerta(reloj.iso(), severidad, tipo, descripcion, user_id, ip)
    log.warning("ALERTA %s [%s] %s (ip=%s)", severidad.upper(), tipo, descripcion, ip)
    notificaciones.avisar(severidad, tipo, descripcion, ip)
    return alerta_id


def evaluar(evento: dict) -> None:
    tipo, ip, uid = evento["tipo"], evento["ip"], evento["user_id"]
    desde = reloj.hace(minutos=config.VENTANA_ALERTAS_MIN)
    ventana = f"{config.VENTANA_ALERTAS_MIN} min"

    if tipo == "CUENTA_BLOQUEADA":
        crear("media", "CUENTA_BLOQUEADA",
              f"La cuenta '{evento['username']}' se bloqueó por demasiados intentos fallidos.", uid, ip)

    if tipo == "USUARIO_INEXISTENTE" and ip:
        n = db.contar_eventos(("USUARIO_INEXISTENTE",), desde, ip=ip)
        if n >= config.UMBRAL_USUARIOS_INEXISTENTES:
            crear("alta", "ESCANEO_DE_USUARIOS",
                  f"La IP probó {n} usuarios que no existen en {ventana}: posible enumeración.", None, ip)

    if tipo in _FALLOS_DE_LOGIN and ip:
        distintos = db.contar_usernames_distintos(_FALLOS_DE_LOGIN, desde, ip)
        if distintos >= config.UMBRAL_SPRAYING:
            crear("alta", "PASSWORD_SPRAYING",
                  f"La IP falló contra {distintos} cuentas distintas en {ventana}: posible password spraying.",
                  None, ip)

    if tipo == "MFA_FALLO" and uid:
        n = db.contar_eventos(("MFA_FALLO", "PASSKEY_FALLO"), desde, user_id=uid)
        if n >= config.UMBRAL_FALLOS_MFA:
            crear("alta", "SEGUNDO_FACTOR_FALLIDO",
                  f"{n} fallos del segundo factor en {ventana} con la contraseña correcta: "
                  f"posible contraseña robada en la cuenta '{evento['username']}'.", uid, ip)

    if tipo == "RESPALDO_USADO":
        crear("media", "RESPALDO_USADO",
              f"Se usó un código de respaldo en '{evento['username']}'. Si no fue el titular, la cuenta está en riesgo.",
              uid, ip)

    if tipo == "LOGIN_COMPLETO" and uid and ip:
        previas = db.ips_de_logins_previos(uid, evento["id"])
        if previas and ip not in previas:       # sin historial no avisamos: la primera vez no es "nueva"
            crear("info", "IP_NUEVA", f"'{evento['username']}' inició sesión desde una IP nueva.", uid, ip)

    if tipo == "LIMITE_EXCEDIDO" and ip:
        n = db.contar_eventos(("LIMITE_EXCEDIDO",), desde, ip=ip)
        if n >= config.UMBRAL_LIMITE_EXCEDIDO:
            crear("media", "RAFAGA_DE_PETICIONES",
                  f"La IP superó el límite de peticiones {n} veces en {ventana}: tráfico automatizado.", None, ip)

    if tipo == "PASSKEY_CLON":
        crear("critica", "PASSKEY_CLON",
              "El contador de una passkey retrocedió: la credencial pudo haber sido clonada.", uid, ip)

    if tipo in ("INTEGRIDAD_ROTA", "DATOS_ALTERADOS"):
        crear("critica", tipo, "Se detectó manipulación de datos protegidos. Iniciar el plan de respuesta a incidentes.",
              uid, ip)

    if tipo == "ADMIN_VER_DATOS":
        crear("info", "ADMIN_VER_DATOS", "Un administrador consultó datos completos de una cuenta.", uid, ip)
