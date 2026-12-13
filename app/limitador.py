"""Limitador de peticiones por IP (ventana deslizante), hecho a mano.

Limitación conocida: vive en la memoria de UN solo proceso. Si reinicias el
servidor se borra, y con varios procesos cada uno cuenta aparte. Para esta fase
basta; en la Fase 6 lo movemos a algo compartido.
"""
import threading
import time
from collections import defaultdict, deque

from app import config


class LimitadorVentana:
    def __init__(self, maximo: int, ventana_seg: int):
        self.maximo = maximo
        self.ventana = ventana_seg
        self._eventos: dict[str, deque] = defaultdict(deque)
        self._cerrojo = threading.Lock()  # FastAPI ejecuta estas funciones en varios hilos

    def permitir(self, clave: str) -> tuple[bool, int]:
        """Devuelve (permitido, segundos_de_espera)."""
        ahora = time.monotonic()
        with self._cerrojo:
            cola = self._eventos[clave]
            while cola and ahora - cola[0] > self.ventana:
                cola.popleft()
            if len(cola) >= self.maximo:
                return False, int(self.ventana - (ahora - cola[0])) + 1
            cola.append(ahora)
            self._limpiar(ahora)
            return True, 0

    def _limpiar(self, ahora: float) -> None:
        """Evita que el diccionario crezca sin fin si llegan muchas IPs distintas."""
        if len(self._eventos) > 10_000:
            for k in [k for k, c in self._eventos.items() if not c or ahora - c[-1] > self.ventana]:
                del self._eventos[k]

    def reiniciar(self) -> None:
        with self._cerrojo:
            self._eventos.clear()


limitador_auth = LimitadorVentana(config.LIMITE_PETICIONES_AUTH, config.VENTANA_LIMITE_SEG)
