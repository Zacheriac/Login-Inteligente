"""Aviso por correo cuando salta una alerta importante (opcional).

Si no configuras EMAIL_REMITENTE y APP_PASSWORD en .env, este módulo simplemente no hace
nada: la app funciona igual y las alertas siguen apareciendo en el panel.

Usa el SMTP de Gmail con una "contraseña de aplicación" (NO tu contraseña real).
El mensaje NO incluye datos personales: solo tipo, severidad e IP.
"""
import logging
import smtplib
import ssl
import threading
from email.message import EmailMessage

from app import config

log = logging.getLogger("login_inteligente.correo")


def _enviar(remitente: str, clave: str, destino: str, asunto: str, cuerpo: str) -> None:
    try:
        msg = EmailMessage()                      # EmailMessage rechaza saltos de línea en cabeceras
        msg["From"], msg["To"], msg["Subject"] = remitente, destino, asunto
        msg.set_content(cuerpo)
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=ssl.create_default_context(), timeout=15) as smtp:
            smtp.login(remitente, clave)
            smtp.send_message(msg)
    except Exception:
        log.exception("No se pudo enviar el correo de alerta")


def avisar(severidad: str, tipo: str, descripcion: str, ip: str | None) -> bool:
    """Devuelve True si se lanzó el envío. Se hace en otro hilo para no frenar la petición."""
    if severidad not in ("alta", "critica"):
        return False
    cfg = config.email_alertas()
    if cfg is None:
        return False
    remitente, clave, destino = cfg
    asunto = " ".join(f"[Login Inteligente] Alerta {severidad}: {tipo}".split())[:120]
    cuerpo = f"{descripcion}\nIP: {ip or 'desconocida'}\n\nRevisa el panel de administración."
    threading.Thread(target=_enviar, args=(remitente, clave, destino, asunto, cuerpo), daemon=True).start()
    return True
