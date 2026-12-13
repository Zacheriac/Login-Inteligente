"""Monitoreo continuo: un hilo que, cada minuto, comprueba que la auditoría siga íntegra.

Arranca junto con el servidor (ver api.py) y se detiene con él.
`revisar_una_vez()` está separado del bucle para poder probarlo sin esperar un minuto.
"""
import logging
import threading

from app import audit, config, db, reloj

log = logging.getLogger("login_inteligente.vigilante")


class Vigilante:
    def __init__(self):
        self._parar = threading.Event()
        self._hilo: threading.Thread | None = None
        self._ancla: tuple[int, str] | None = None     # último (id, hash) ya verificado
        self._avisado = False                          # no repetir la alarma cada minuto

    def revisar_una_vez(self) -> dict:
        # Se verifica la cadena ENTERA (así se detecta cambiar un evento viejo) y además se
        # comprueba el "ancla" (así se detecta borrar los últimos). En una tabla enorme se
        # verificaría por tramos; para este proyecto la lectura completa es suficiente.
        resultado = audit.verificar_cadena(ancla=self._ancla)
        if resultado["ok"]:
            if resultado["ultimo"]:
                self._ancla = resultado["ultimo"]
            self._avisado = False
        elif not self._avisado:
            self._avisado = True
            log.critical("INTEGRIDAD de la auditoría rota: %s (evento %s)", resultado["motivo"], resultado["roto_en"])
            audit.registrar("INTEGRIDAD_ROTA", detalle_evento=resultado["roto_en"], motivo=resultado["motivo"])
        db.purgar_desafios_expirados(reloj.iso())
        db.purgar_sesiones_expiradas(reloj.iso())
        return resultado

    def _bucle(self):
        while not self._parar.wait(config.INTERVALO_VIGILANTE_SEG):
            try:
                self.revisar_una_vez()
            except Exception:
                log.exception("Falló una revisión del vigilante")

    def iniciar(self):
        if self._hilo is None:
            self._hilo = threading.Thread(target=self._bucle, name="vigilante", daemon=True)
            self._hilo.start()

    def detener(self):
        self._parar.set()
        if self._hilo:
            self._hilo.join(timeout=5)
            self._hilo = None


vigilante = Vigilante()
