"""Acceso a la base de datos (SQLite).

Este módulo solo guarda y lee filas. NO sabe cifrar ni validar: recibe los
datos ya protegidos desde usuarios.py. Separar así las responsabilidades
hace el código más fácil de revisar y de probar.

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

    totp_secret_enc   TEXT,  -- se usará en la Fase 2 (segundo factor)

    rol               TEXT NOT NULL DEFAULT 'usuario'
                      CHECK (rol IN ('usuario', 'admin')),
    estado            TEXT NOT NULL DEFAULT 'activo'
                      CHECK (estado IN ('activo', 'bloqueado')),
    intentos_fallidos INTEGER NOT NULL DEFAULT 0,
    bloqueado_hasta   TEXT,
    creado_en         TEXT NOT NULL
);
"""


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


def inicializar() -> None:
    ruta = config.ruta_db()
    ruta.parent.mkdir(parents=True, exist_ok=True)
    with conexion() as con:
        con.execute("PRAGMA journal_mode = WAL")  # mejor concurrencia y recuperación
        con.executescript(ESQUEMA)
    try:
        os.chmod(ruta, 0o600)  # solo el dueño del archivo puede leerlo (Linux/macOS)
    except OSError:
        pass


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
