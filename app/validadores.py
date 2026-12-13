"""Validaciones de formato reutilizables.

Regla de este proyecto: la tarjeta tiene EXACTAMENTE 16 dígitos (Visa y Mastercard,
las más comunes en Perú). Una Amex (15 dígitos) o una Diners (14) se rechazan a
propósito: es una decisión de negocio, no del algoritmo de Luhn.

Sobre "dígitos raros": en Python, isdigit() y \\d aceptan "²" y dígitos de otros
alfabetos (٣, ３...). Por eso aquí se usa [0-9] con fullmatch: solo 0 a 9 ASCII,
y fullmatch exige que TODO el texto cumpla (con "$" una cadena que termina en
salto de línea podría colarse).
"""
import re

LARGO_TARJETA = 16
_RE_TARJETA = re.compile(r"[0-9]{16}")


def validar_luhn(numero: str) -> bool:
    """True si son 16 dígitos ASCII y pasan el algoritmo de Luhn (chequeo de tipeo, no de seguridad)."""
    numero = numero.replace(" ", "").replace("-", "")
    if not _RE_TARJETA.fullmatch(numero):
        return False

    suma = 0
    for i, digito in enumerate(reversed(numero)):
        n = int(digito)
        if i % 2 == 1:      # el 2.º, 4.º, 6.º... desde la derecha
            n *= 2
            if n > 9:
                n -= 9
        suma += n
    return suma % 10 == 0
