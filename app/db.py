"""Acceso a la base de datos (SQLite).

Este módulo solo guarda y lee filas. NO sabe cifrar ni validar: recibe los
datos ya protegidos desde usuarios.py / auth.py. Separar así las
responsabilidades hace el código más fácil de revisar y de probar.

Regla anti inyección SQL: los valores SIEMPRE van como parámetros (:nombre),
nunca pegados al texto de la consulta con f-strings o concatenación.
"""
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from app import config

ESQUEMA = """
CREATE TABLE IF NOT EXISTS usuarios (
    id                TEXT PRIMARY KEY,
    username          TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash     TEXT NOT NULL,

    -- Datos personales: todos cifrados (sufijo _enc)
    nombre_enc        TEXT NOT NULL,
    email_enc         TEXT NOT NULL,
    telefono_enc      TEXT NOT NULL,
    dni_enc           TEXT NOT NULL,
    tarjeta_enc       TEXT NOT NULL,
    tarjeta_ult4_enc  TEXT NOT NULL,

    -- Índices ciegos (sufijo _idx): para evitar duplicados sin descifrar
    email_idx         TEXT NOT NULL UNIQUE,
    dni_idx           TEXT NOT NULL UNIQUE,

    -- Segundo factor (TOTP)
    totp_secret_enc   TEXT,
    totp_activo       INTEGER NOT NULL DEFAULT 0,
    totp_ultimo_paso  INTEGER,   -- anti-replay: un código no se puede usar dos veces

    rol               TEXT NOT NULL DEFAULT 'usuario'
                      CHECK (rol IN ('usuario', 'admin')),
    estado            TEXT NOT NULL DEFAULT 'activo'
                      CHECK (estado IN ('activo', 'bloqueado')),
    intentos_fallidos INTEGER NOT NULL DEFAULT 0,
    bloqueado_hasta   TEXT,
    creado_en         TEXT NOT NULL
);

-- Tokens de tres tipos: 'enrolar' (activar TOTP), 'mfa' (paso 2 del login) y 'sesion'.
-- Se guarda solo el HASH del token: si roban la base, no pueden usar las sesiones.
CREATE TABLE IF NOT EXISTS sesiones (
    token_hash  TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    tipo        TEXT NOT NULL CHECK (tipo IN ('enrolar', 'mfa', 'sesion')),
    creado_en   TEXT NOT NULL,
    expira_en   TEXT NOT NULL,
    ultimo_uso  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sesiones_user ON sesiones(user_id);

-- Códigos de respaldo: solo el hash (Argon2id) y si ya se usaron.
CREATE TABLE IF NOT EXISTS codigos_respaldo (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      TEXT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    codigo_hash  TEXT NOT NULL,
    usado_en     TEXT
);
CREATE INDEX IF NOT EXISTS idx_respaldo_user ON codigos_respaldo(user_id);

-- Passkeys (WebAuthn). Solo se guarda la CLAVE PÚBLICA: la privada nunca sale del dispositivo.
CREATE TABLE IF NOT EXISTS passkeys (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id        TEXT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    credential_id  TEXT NOT NULL UNIQUE,   -- base64url
    public_key     TEXT NOT NULL,          -- base64url (clave pública COSE)
    sign_count     INTEGER NOT NULL DEFAULT 0,
    nombre         TEXT NOT NULL,
    creado_en      TEXT NOT NULL,
    ultimo_uso     TEXT
);
CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id);

-- Desafíos de un solo uso para WebAuthn (uno por usuario y tipo).
CREATE TABLE IF NOT EXISTS desafios_webauthn (
    user_id    TEXT NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    tipo       TEXT NOT NULL CHECK (tipo IN ('registro', 'login')),
    challenge  TEXT NOT NULL,
    expira_en  TEXT NOT NULL,
    PRIMARY KEY (user_id, tipo)
);

-- Auditoría: cada fila incluye el hash de la anterior (cadena). Ver app/audit.py.
-- user_id NO es clave foránea a propósito: borrar un usuario no debe borrar su historial.
CREATE TABLE IF NOT EXISTS auditoria (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    tipo       TEXT NOT NULL,
    user_id    TEXT,
    username   TEXT,
    ip         TEXT,
    detalle    TEXT NOT NULL,
    hash_prev  TEXT NOT NULL,
    hash       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auditoria_tipo_ts ON auditoria(tipo, ts);
CREATE INDEX IF NOT EXISTS idx_auditoria_ip ON auditoria(ip, ts);

CREATE TABLE IF NOT EXISTS alertas (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           TEXT NOT NULL,
    severidad    TEXT NOT NULL CHECK (severidad IN ('info', 'media', 'alta', 'critica')),
    tipo         TEXT NOT NULL,
    descripcion  TEXT NOT NULL,
    user_id      TEXT,
    ip           TEXT,
    estado       TEXT NOT NULL DEFAULT 'nueva' CHECK (estado IN ('nueva', 'vista'))
);
CREATE INDEX IF NOT EXISTS idx_alertas_estado ON alertas(estado, ts);
"""

GENESIS = "0" * 64   # "hash anterior" de la primera fila de la auditoría

# Campos de `usuarios` que auth.py puede modificar. Lista blanca: los NOMBRES de
# columna nunca vienen del usuario, y los VALORES siempre van parametrizados.
_CAMPOS_ACTUALIZABLES = {
    "intentos_fallidos", "bloqueado_hasta", "totp_secret_enc", "totp_activo", "estado", "rol",
}


class UsuarioDuplicadoError(Exception):
    """Ya existe una cuenta con ese usuario, correo o DNI."""


@contextmanager
def conexion():
    """Abre una conexión, confirma los cambios si todo salió bien y la cierra."""
    con = sqlite3.connect(config.ruta_db())
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def _migrar(con) -> None:
    """Si tu base viene de la Fase 1, le agrega las columnas nuevas sin perder datos."""
    columnas = {f["name"] for f in con.execute("PRAGMA table_info(usuarios)")}
    if "totp_activo" not in columnas:
        con.execute("ALTER TABLE usuarios ADD COLUMN totp_activo INTEGER NOT NULL DEFAULT 0")
    if "totp_ultimo_paso" not in columnas:
        con.execute("ALTER TABLE usuarios ADD COLUMN totp_ultimo_paso INTEGER")


def inicializar() -> None:
    ruta = config.ruta_db()
    ruta.parent.mkdir(parents=True, exist_ok=True)
    with conexion() as con:
        con.execute("PRAGMA journal_mode = WAL")  # mejor concurrencia y recuperación
        con.executescript(ESQUEMA)
        _migrar(con)
    try:
        os.chmod(ruta, 0o600)  # solo el dueño del archivo puede leerlo (Linux/macOS)
    except OSError:
        pass


# ─────────────────────────────────────────────────────────────
# Usuarios
# ─────────────────────────────────────────────────────────────
def insertar_usuario(c: dict) -> None:
    sql = """
        INSERT INTO usuarios (
            id, username, password_hash,
            nombre_enc, email_enc, telefono_enc, dni_enc,
            tarjeta_enc, tarjeta_ult4_enc,
            email_idx, dni_idx, creado_en
        ) VALUES (
            :id, :username, :password_hash,
            :nombre_enc, :email_enc, :telefono_enc, :dni_enc,
            :tarjeta_enc, :tarjeta_ult4_enc,
            :email_idx, :dni_idx, :creado_en
        )
    """
    datos = {**c, "creado_en": datetime.now(timezone.utc).isoformat()}
    try:
        with conexion() as con:
            con.execute(sql, datos)
    except sqlite3.IntegrityError:
        # Mensaje genérico a propósito: no revelamos CUÁL dato ya existe
        # (eso permitiría a un atacante averiguar qué DNI o correos están registrados).
        raise UsuarioDuplicadoError("Ya existe una cuenta con esos datos")


def buscar_por_username(username: str):
    with conexion() as con:
        return con.execute(
            "SELECT * FROM usuarios WHERE username = :u", {"u": username}
        ).fetchone()


def buscar_por_id(user_id: str):
    with conexion() as con:
        return con.execute(
            "SELECT * FROM usuarios WHERE id = :id", {"id": user_id}
        ).fetchone()


def listar_ids() -> list[str]:
    with conexion() as con:
        filas = con.execute("SELECT id FROM usuarios ORDER BY creado_en").fetchall()
    return [f["id"] for f in filas]


def actualizar_usuario(user_id: str, **campos) -> None:
    if not campos or not set(campos) <= _CAMPOS_ACTUALIZABLES:
        raise ValueError("Campo no permitido")
    # Los nombres de columna salen de la lista blanca de arriba; los valores van parametrizados.
    asignaciones = ", ".join(f"{c} = :{c}" for c in campos)
    with conexion() as con:
        con.execute(
            f"UPDATE usuarios SET {asignaciones} WHERE id = :_id",  # nosec B608
            {**campos, "_id": user_id},
        )


def incrementar_intentos(user_id: str) -> int:
    """Suma un fallo de forma atómica y devuelve el total (evita carreras entre peticiones)."""
    with conexion() as con:
        con.execute(
            "UPDATE usuarios SET intentos_fallidos = intentos_fallidos + 1 WHERE id = :id",
            {"id": user_id},
        )
        return con.execute(
            "SELECT intentos_fallidos FROM usuarios WHERE id = :id", {"id": user_id}
        ).fetchone()[0]


def avanzar_ultimo_paso(user_id: str, paso: int) -> bool:
    """Marca un paso TOTP como usado. False si ya se había usado ese paso (o uno posterior).

    Es una sola sentencia con condición: aunque lleguen dos peticiones a la vez con
    el mismo código, solo una puede ganar (anti-replay a prueba de carreras).
    """
    with conexion() as con:
        cur = con.execute(
            "UPDATE usuarios SET totp_ultimo_paso = :p "
            "WHERE id = :id AND (totp_ultimo_paso IS NULL OR totp_ultimo_paso < :p)",
            {"p": paso, "id": user_id},
        )
        return cur.rowcount == 1


# ─────────────────────────────────────────────────────────────
# Sesiones y tokens
# ─────────────────────────────────────────────────────────────
def crear_sesion(token_hash: str, user_id: str, tipo: str,
                 creado_en: str, expira_en: str) -> None:
    with conexion() as con:
        con.execute(
            "INSERT INTO sesiones (token_hash, user_id, tipo, creado_en, expira_en, ultimo_uso) "
            "VALUES (:h, :u, :t, :c, :e, :c)",
            {"h": token_hash, "u": user_id, "t": tipo, "c": creado_en, "e": expira_en},
        )


def buscar_sesion(token_hash: str):
    with conexion() as con:
        return con.execute(
            "SELECT * FROM sesiones WHERE token_hash = :h", {"h": token_hash}
        ).fetchone()


def actualizar_sesion(token_hash: str, expira_en: str, ultimo_uso: str) -> None:
    with conexion() as con:
        con.execute(
            "UPDATE sesiones SET expira_en = :e, ultimo_uso = :u WHERE token_hash = :h",
            {"e": expira_en, "u": ultimo_uso, "h": token_hash},
        )


def borrar_sesion(token_hash: str) -> None:
    with conexion() as con:
        con.execute("DELETE FROM sesiones WHERE token_hash = :h", {"h": token_hash})


def borrar_sesiones_usuario(user_id: str, tipo: str | None = None) -> None:
    with conexion() as con:
        if tipo is None:
            con.execute("DELETE FROM sesiones WHERE user_id = :u", {"u": user_id})
        else:
            con.execute(
                "DELETE FROM sesiones WHERE user_id = :u AND tipo = :t",
                {"u": user_id, "t": tipo},
            )


def purgar_sesiones_expiradas(ahora_iso: str) -> None:
    with conexion() as con:
        con.execute("DELETE FROM sesiones WHERE expira_en < :a", {"a": ahora_iso})


# ─────────────────────────────────────────────────────────────
# Códigos de respaldo
# ─────────────────────────────────────────────────────────────
def reemplazar_codigos_respaldo(user_id: str, hashes: list[str]) -> None:
    """Borra los códigos anteriores y guarda los nuevos, todo en una sola transacción."""
    with conexion() as con:
        con.execute("DELETE FROM codigos_respaldo WHERE user_id = :u", {"u": user_id})
        con.executemany(
            "INSERT INTO codigos_respaldo (user_id, codigo_hash) VALUES (:u, :h)",
            [{"u": user_id, "h": h} for h in hashes],
        )


def codigos_pendientes(user_id: str):
    with conexion() as con:
        return con.execute(
            "SELECT id, codigo_hash FROM codigos_respaldo "
            "WHERE user_id = :u AND usado_en IS NULL ORDER BY id",
            {"u": user_id},
        ).fetchall()


def contar_codigos_pendientes(user_id: str) -> int:
    with conexion() as con:
        return con.execute(
            "SELECT COUNT(*) FROM codigos_respaldo WHERE user_id = :u AND usado_en IS NULL",
            {"u": user_id},
        ).fetchone()[0]


def marcar_codigo_usado(codigo_id: int, ahora_iso: str) -> bool:
    """Atómico: si dos peticiones intentan gastar el mismo código, solo una lo logra."""
    with conexion() as con:
        cur = con.execute(
            "UPDATE codigos_respaldo SET usado_en = :t WHERE id = :id AND usado_en IS NULL",
            {"t": ahora_iso, "id": codigo_id},
        )
        return cur.rowcount == 1


# ─────────────────────────────────────────────────────────────
# Passkeys y desafíos WebAuthn
# ─────────────────────────────────────────────────────────────
def crear_passkey(user_id: str, credential_id: str, public_key: str,
                  sign_count: int, nombre: str, creado_en: str) -> None:
    with conexion() as con:
        con.execute(
            "INSERT INTO passkeys (user_id, credential_id, public_key, sign_count, nombre, creado_en) "
            "VALUES (:u, :c, :k, :s, :n, :t)",
            {"u": user_id, "c": credential_id, "k": public_key, "s": sign_count, "n": nombre, "t": creado_en},
        )


def listar_passkeys(user_id: str):
    with conexion() as con:
        return con.execute(
            "SELECT * FROM passkeys WHERE user_id = :u ORDER BY id", {"u": user_id}
        ).fetchall()


def buscar_passkey(user_id: str, credential_id: str):
    with conexion() as con:
        return con.execute(
            "SELECT * FROM passkeys WHERE user_id = :u AND credential_id = :c",
            {"u": user_id, "c": credential_id},
        ).fetchone()


def actualizar_uso_passkey(passkey_id: int, sign_count: int, ahora_iso: str) -> None:
    with conexion() as con:
        con.execute(
            "UPDATE passkeys SET sign_count = :s, ultimo_uso = :t WHERE id = :id",
            {"s": sign_count, "t": ahora_iso, "id": passkey_id},
        )


def borrar_passkey(user_id: str, passkey_id: int) -> bool:
    with conexion() as con:
        cur = con.execute(
            "DELETE FROM passkeys WHERE id = :id AND user_id = :u",
            {"id": passkey_id, "u": user_id},
        )
        return cur.rowcount == 1


def guardar_desafio(user_id: str, tipo: str, challenge: str, expira_en: str) -> None:
    with conexion() as con:
        con.execute(
            "INSERT OR REPLACE INTO desafios_webauthn (user_id, tipo, challenge, expira_en) "
            "VALUES (:u, :t, :c, :e)",
            {"u": user_id, "t": tipo, "c": challenge, "e": expira_en},
        )


def tomar_desafio(user_id: str, tipo: str):
    """Lo lee Y lo borra en la misma transacción: un desafío sirve una sola vez."""
    with conexion() as con:
        fila = con.execute(
            "SELECT * FROM desafios_webauthn WHERE user_id = :u AND tipo = :t",
            {"u": user_id, "t": tipo},
        ).fetchone()
        con.execute(
            "DELETE FROM desafios_webauthn WHERE user_id = :u AND tipo = :t",
            {"u": user_id, "t": tipo},
        )
        return fila


def purgar_desafios_expirados(ahora_iso: str) -> None:
    with conexion() as con:
        con.execute("DELETE FROM desafios_webauthn WHERE expira_en < :a", {"a": ahora_iso})


# ─────────────────────────────────────────────────────────────
# Auditoría (cadena de hashes)
# ─────────────────────────────────────────────────────────────
def agregar_auditoria(calcular_hash, campos: dict) -> dict:
    """Agrega un evento al final de la cadena.

    BEGIN IMMEDIATE toma el candado de escritura ANTES de leer el último hash: así dos
    eventos simultáneos no pueden enlazarse al mismo "anterior" y partir la cadena.
    `calcular_hash(hash_prev, campos)` lo aporta audit.py (aquí no sabemos de criptografía).
    """
    with conexion() as con:
        con.execute("BEGIN IMMEDIATE")
        ultimo = con.execute("SELECT hash FROM auditoria ORDER BY id DESC LIMIT 1").fetchone()
        previo = ultimo["hash"] if ultimo else GENESIS
        nuevo = calcular_hash(previo, campos)
        con.execute(
            "INSERT INTO auditoria (ts, tipo, user_id, username, ip, detalle, hash_prev, hash) "
            "VALUES (:ts, :tipo, :user_id, :username, :ip, :detalle, :prev, :hash)",
            {**campos, "prev": previo, "hash": nuevo},
        )
        return {**campos, "hash_prev": previo, "hash": nuevo}


def todas_las_auditorias():
    with conexion() as con:
        return con.execute("SELECT * FROM auditoria ORDER BY id").fetchall()


def ultimas_auditorias(limite: int, tipo: str | None = None):
    with conexion() as con:
        if tipo:
            return con.execute(
                "SELECT * FROM auditoria WHERE tipo = :t ORDER BY id DESC LIMIT :l",
                {"t": tipo, "l": limite},
            ).fetchall()
        return con.execute(
            "SELECT * FROM auditoria ORDER BY id DESC LIMIT :l", {"l": limite}
        ).fetchall()


def auditoria_desde(desde_id: int, limite: int = 1000):
    """Filas con id > desde_id, en orden (para verificar la cadena por tramos)."""
    with conexion() as con:
        return con.execute(
            "SELECT * FROM auditoria WHERE id > :d ORDER BY id LIMIT :l",
            {"d": desde_id, "l": limite},
        ).fetchall()


def auditoria_por_id(auditoria_id: int):
    with conexion() as con:
        return con.execute("SELECT * FROM auditoria WHERE id = :i", {"i": auditoria_id}).fetchone()


def ultimo_hash_auditoria():
    with conexion() as con:
        return con.execute(
            "SELECT id, hash FROM auditoria ORDER BY id DESC LIMIT 1"
        ).fetchone()


def hash_de_auditoria(auditoria_id: int):
    with conexion() as con:
        fila = con.execute("SELECT hash FROM auditoria WHERE id = :i", {"i": auditoria_id}).fetchone()
        return fila["hash"] if fila else None


def contar_eventos(tipos: tuple[str, ...], desde: str, ip: str | None = None,
                   user_id: str | None = None) -> int:
    marcas = ", ".join(f":t{i}" for i in range(len(tipos)))
    sql = f"SELECT COUNT(*) FROM auditoria WHERE tipo IN ({marcas}) AND ts >= :d"  # nosec B608
    params = {f"t{i}": t for i, t in enumerate(tipos)} | {"d": desde}
    if ip is not None:
        sql += " AND ip = :ip"
        params["ip"] = ip
    if user_id is not None:
        sql += " AND user_id = :u"
        params["u"] = user_id
    with conexion() as con:
        return con.execute(sql, params).fetchone()[0]


def contar_usernames_distintos(tipos: tuple[str, ...], desde: str, ip: str) -> int:
    marcas = ", ".join(f":t{i}" for i in range(len(tipos)))
    sql = (f"SELECT COUNT(DISTINCT username) FROM auditoria "  # nosec B608
           f"WHERE tipo IN ({marcas}) AND ts >= :d AND ip = :ip")
    params = {f"t{i}": t for i, t in enumerate(tipos)} | {"d": desde, "ip": ip}
    with conexion() as con:
        return con.execute(sql, params).fetchone()[0]


def ips_de_logins_previos(user_id: str, antes_de_id: int, limite: int = 20) -> list[str]:
    with conexion() as con:
        filas = con.execute(
            "SELECT DISTINCT ip FROM (SELECT ip FROM auditoria WHERE tipo = 'LOGIN_COMPLETO' "
            "AND user_id = :u AND id < :i ORDER BY id DESC LIMIT :l)",
            {"u": user_id, "i": antes_de_id, "l": limite},
        ).fetchall()
    return [f["ip"] for f in filas]


def fallos_por_hora(desde: str):
    """Cuenta de intentos fallidos agrupados por hora (los 13 primeros caracteres del ISO)."""
    with conexion() as con:
        return con.execute(
            "SELECT substr(ts, 1, 13) AS hora, COUNT(*) AS n FROM auditoria "
            "WHERE tipo IN ('LOGIN_FALLO', 'USUARIO_INEXISTENTE', 'MFA_FALLO', 'PASSKEY_FALLO', "
            "'LOGIN_RECHAZADO') AND ts >= :d GROUP BY hora ORDER BY hora",
            {"d": desde},
        ).fetchall()


def eventos_por_tipo(desde: str):
    with conexion() as con:
        return con.execute(
            "SELECT tipo, COUNT(*) AS n FROM auditoria WHERE ts >= :d GROUP BY tipo ORDER BY n DESC",
            {"d": desde},
        ).fetchall()


# ─────────────────────────────────────────────────────────────
# Alertas
# ─────────────────────────────────────────────────────────────
def crear_alerta(ts: str, severidad: str, tipo: str, descripcion: str,
                 user_id: str | None, ip: str | None) -> int:
    with conexion() as con:
        cur = con.execute(
            "INSERT INTO alertas (ts, severidad, tipo, descripcion, user_id, ip) "
            "VALUES (:ts, :s, :t, :d, :u, :ip)",
            {"ts": ts, "s": severidad, "t": tipo, "d": descripcion, "u": user_id, "ip": ip},
        )
        return cur.lastrowid


def alerta_reciente(tipo: str, user_id: str | None, ip: str | None, desde: str) -> bool:
    """Para no inundar: ¿ya hay una alerta igual (mismo tipo, usuario e IP) en la ventana?"""
    with conexion() as con:
        fila = con.execute(
            "SELECT 1 FROM alertas WHERE tipo = :t AND ts >= :d "
            "AND COALESCE(user_id, '') = COALESCE(:u, '') AND COALESCE(ip, '') = COALESCE(:ip, '') LIMIT 1",
            {"t": tipo, "d": desde, "u": user_id, "ip": ip},
        ).fetchone()
        return fila is not None


def listar_alertas(limite: int = 100, solo_nuevas: bool = False):
    with conexion() as con:
        filtro = "WHERE estado = 'nueva'" if solo_nuevas else ""
        return con.execute(
            f"SELECT * FROM alertas {filtro} ORDER BY id DESC LIMIT :l",  # nosec B608
            {"l": limite},
        ).fetchall()


def marcar_alerta_vista(alerta_id: int) -> bool:
    with conexion() as con:
        cur = con.execute(
            "UPDATE alertas SET estado = 'vista' WHERE id = :i AND estado = 'nueva'", {"i": alerta_id}
        )
        return cur.rowcount == 1


def contar_alertas_nuevas() -> int:
    with conexion() as con:
        return con.execute("SELECT COUNT(*) FROM alertas WHERE estado = 'nueva'").fetchone()[0]


# ─────────────────────────────────────────────────────────────
# Estadísticas para el panel de administración
# ─────────────────────────────────────────────────────────────
def contar_usuarios() -> dict:
    with conexion() as con:
        fila = con.execute(
            "SELECT COUNT(*) AS total, "
            "COALESCE(SUM(totp_activo), 0) AS con_totp, "
            "COALESCE(SUM(CASE WHEN estado = 'bloqueado' THEN 1 ELSE 0 END), 0) AS bloqueados, "
            "COALESCE(SUM(CASE WHEN rol = 'admin' THEN 1 ELSE 0 END), 0) AS admins "
            "FROM usuarios"
        ).fetchone()
        con_passkey = con.execute("SELECT COUNT(DISTINCT user_id) FROM passkeys").fetchone()[0]
    return {**dict(fila), "con_passkey": con_passkey}


def cuentas_creadas_por_dia(desde: str):
    with conexion() as con:
        return con.execute(
            "SELECT substr(creado_en, 1, 10) AS dia, COUNT(*) AS n FROM usuarios "
            "WHERE creado_en >= :d GROUP BY dia ORDER BY dia",
            {"d": desde},
        ).fetchall()


def listar_usuarios(limite: int = 200):
    with conexion() as con:
        return con.execute(
            "SELECT * FROM usuarios ORDER BY creado_en DESC LIMIT :l", {"l": limite}
        ).fetchall()
