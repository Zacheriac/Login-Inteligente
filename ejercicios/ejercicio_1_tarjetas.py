"""EJERCICIO 1 — Tarjetas: validación (Luhn) y enmascarado.

Escribe el cuerpo de las dos funciones. Cuando termines, ejecuta desde la
raíz del proyecto:

    python -m pytest ejercicios

Cuando todas las pruebas pasen, pásame tu solución y la revisamos juntos
(te diré qué mejoraría y por qué). No te doy la respuesta antes: lo valioso
es que lo intentes.
"""


def validar_luhn(numero: str) -> bool:
    """Devuelve True si el número de tarjeta pasa el algoritmo de Luhn.

    Luhn detecta errores de tipeo (no es seguridad, es un chequeo de formato).
    El algoritmo, en palabras:
      1. Recorre los dígitos de DERECHA a IZQUIERDA.
      2. Los que están en posiciones pares contando desde la derecha
         (el 2.º, el 4.º, ...) se DUPLICAN. El último dígito NO se duplica.
      3. Si al duplicar un dígito te pasa de 9, réstale 9.
      4. Suma todos los resultados.
      5. Si la suma es múltiplo de 10, el número es válido.

    Debe aceptar espacios y guiones ("4111 1111-1111 1111") y devolver False
    si hay cualquier otro carácter que no sea dígito, o si el largo no está
    entre 13 y 19 dígitos.
    """
    raise NotImplementedError("Escribe tu solución aquí")


def enmascarar_tarjeta(numero: str) -> str:
    """Devuelve la tarjeta mostrando solo los últimos 4 dígitos.

    Ejemplo: "4111 1111 1111 1111" -> "**** **** **** 1111"

    Piensa: ¿qué pasa con una tarjeta de 15 dígitos (American Express)?
    Para este ejercicio basta con que el formato sea siempre
    "**** **** **** " + los últimos 4 dígitos.
    """
    raise NotImplementedError("Escribe tu solución aquí")
