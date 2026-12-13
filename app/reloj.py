"""Una sola fuente de tiempo para todo el proyecto.

Todo lo que necesita "la hora" (sesiones, bloqueos, auditoría, alertas) la pide aquí.
Así, en las pruebas basta con cambiar UNA función para "viajar en el tiempo" y
comprobar, por ejemplo, que una sesión caduca a las 8 horas sin esperar 8 horas.
"""
import time
from datetime import datetime, timedelta, timezone


def epoch() -> float:
    return time.time()


def ahora() -> datetime:
    return datetime.fromtimestamp(epoch(), timezone.utc)


def iso(momento: datetime | None = None) -> str:
    """Formato fijo (UTC, segundos): se puede comparar como texto sin errores."""
    return (momento or ahora()).isoformat(timespec="seconds")


def hace(minutos: float = 0, segundos: float = 0) -> str:
    return iso(ahora() - timedelta(minutes=minutos, seconds=segundos))


def fecha(texto: str) -> datetime:
    return datetime.fromisoformat(texto)
