"""SOLUCIÓN del ejercicio 1 (para comparar con la tuya). Regla del proyecto: 16 dígitos ASCII.

Tu versión ya tenía lo difícil (reversed + enumerate, duplicar y restar 9). Los dos
ajustes que faltaban eran:
  - el largo exacto (16) y
  - aceptar SOLO dígitos 0-9 ASCII. isdigit() deja pasar "²" (y int() explota) y
    dígitos de otros alfabetos. Con re.fullmatch(r"[0-9]{16}", ...) se resuelve todo
    en una sola comprobación (y fullmatch rechaza un salto de línea al final).
"""
import re


def validar_luhn(numero: str) -> bool:
    numero = numero.replace(" ", "").replace("-", "")
    if not re.fullmatch(r"[0-9]{16}", numero):
        return False

    suma = 0
    for i, digito in enumerate(reversed(numero)):
        n = int(digito)
        if i % 2 == 1:          # el 2.º, 4.º, 6.º... desde la derecha
            n *= 2
            if n > 9:
                n -= 9
        suma += n
    return suma % 10 == 0


def enmascarar_tarjeta(numero: str) -> str:
    ultimos4 = re.sub(r"[^0-9]", "", numero)[-4:]
    return "**** **** **** " + ultimos4
