"""Registro de auditoría con CADENA DE HASHES (integridad: la "I" de la tríada CIA).

Idea: cada evento guarda el hash del evento anterior. El hash de cada fila se calcula
sobre TODO su contenido + el hash previo:

    hash_n = HMAC( clave , hash_(n-1) | ts | tipo | usuario | ip | detalle )

Consecuencias:
  * Cambiar un evento viejo cambia su hash, y rompe el enlace con el siguiente.
  * Borrar un evento del medio deja un "hash anterior" que no coincide.
  * Insertar uno falso en el medio es imposible sin conocer la clave (por eso es HMAC
    y no un SHA-256 simple: con SHA-256 un atacante con acceso a la BD recalcularía
    toda la cadena).
  * Borrar los ÚLTIMOS eventos no rompe la cadena por sí sola; para eso el vigilante
    recuerda el último hash que ya verificó (ver vigilante.py) y se queja si desaparece.

Lo que NO hace: no impide que alguien con acceso a la BD y a la clave reescriba todo.
Por eso en producción se sacan copias de los hashes a otro lugar (ver docs/).

audit.registrar() nunca lanza excepciones hacia el flujo de login: si el registro falla,
se escribe en el log del servidor y el usuario sigue. (Un banco real preferiría bloquear
la operación; aquí priorizamos disponibilidad y lo dejamos documentado.)
"""
import hashlib
import hmac
import json
import logging
import re

from app import config, db, reloj

log = logging.getLogger("login_inteligente.audit")

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _subclave() -> bytes:
    # Subclave derivada: no usamos CLAVE_INDICES "tal cual" para otro propósito.
    return hmac.new(config.clave_indices(), b"auditoria-v1", hashlib.sha256).digest()


def limpiar(valor, largo: int | None = None):
    """Quita saltos de línea y caracteres de control y recorta.

    Evita "log injection": que un atacante use un username como 'x\\n2026-... LOGIN_COMPLETO admin'
    para falsificar líneas en un registro de texto.
    """
    if valor is None:
        return None
    texto = _CONTROL.sub(" ", str(valor))
    return texto[: largo or config.LARGO_MAX_DETALLE]


def _calcular_hash(hash_prev: str, campos: dict) -> str:
    cuerpo = json.dumps(
        [campos["ts"], campos["tipo"], campos["user_id"], campos["username"],
         campos["ip"], campos["detalle"]],
        ensure_ascii=False, separators=(",", ":"),
    )
    return hmac.new(_subclave(), f"{hash_prev}|{cuerpo}".encode("utf-8"), hashlib.sha256).hexdigest()


def registrar(tipo: str, *, user_id: str | None = None, username: str | None = None,
              ip: str | None = None, **detalle) -> dict | None:
    """Agrega un evento a la cadena y evalúa las reglas de alerta."""
    try:
        campos = {
            "ts": reloj.iso(),
            "tipo": tipo,
            "user_id": user_id,
            "username": limpiar(username, 60),
            "ip": limpiar(ip, 64),
            "detalle": json.dumps(
                {k: limpiar(v) if isinstance(v, str) else v for k, v in sorted(detalle.items())},
                ensure_ascii=False, separators=(",", ":"),
            ),
        }
        evento = db.agregar_auditoria(_calcular_hash, campos)
    except Exception:
        log.exception("No se pudo escribir en la auditoría (tipo=%s)", tipo)
        return None

    # Las reglas de alerta se importan aquí para evitar un import circular.
    try:
        from app import alertas
        alertas.evaluar(evento | {"id": _ultimo_id()})
    except Exception:
        log.exception("Falló la evaluación de alertas (tipo=%s)", tipo)
    return evento


def _ultimo_id() -> int:
    ultimo = db.ultimo_hash_auditoria()
    return ultimo["id"] if ultimo else 0


def verificar_cadena(ancla: tuple[int, str] | None = None, desde_id: int = 0,
                     hash_previo: str = db.GENESIS) -> dict:
    """Recorre la cadena y comprueba cada eslabón.

    ancla       (id, hash) que ya se verificó antes: debe seguir existiendo igual.
    desde_id    permite verificar solo lo nuevo (el vigilante no relee toda la tabla cada minuto).
    hash_previo hash del evento `desde_id` (para continuar la verificación).

    Devuelve {"ok": bool, "total": n, "ultimo": (id, hash) | None, "roto_en": id | None, "motivo": str}.
    """
    if ancla is not None:
        actual = db.hash_de_auditoria(ancla[0])
        if actual != ancla[1]:
            return {"ok": False, "total": 0, "ultimo": None, "roto_en": ancla[0],
                    "motivo": "Un evento ya verificado fue modificado o borrado."}

    previo, ultimo, total = hash_previo, None, 0
    cursor = desde_id
    while True:
        filas = db.auditoria_desde(cursor, 1000)
        if not filas:
            break
        for f in filas:
            campos = {k: f[k] for k in ("ts", "tipo", "user_id", "username", "ip", "detalle")}
            if f["hash_prev"] != previo:
                return {"ok": False, "total": total, "ultimo": ultimo, "roto_en": f["id"],
                        "motivo": "El enlace con el evento anterior no coincide (¿se borró algo?)."}
            if not hmac.compare_digest(f["hash"], _calcular_hash(previo, campos)):
                return {"ok": False, "total": total, "ultimo": ultimo, "roto_en": f["id"],
                        "motivo": "El contenido del evento fue modificado."}
            previo, ultimo, total = f["hash"], (f["id"], f["hash"]), total + 1
            cursor = f["id"]
    return {"ok": True, "total": total, "ultimo": ultimo, "roto_en": None, "motivo": ""}
