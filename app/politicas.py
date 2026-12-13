"""Política y medidor de contraseñas, siguiendo las ideas de NIST SP 800-63B.

Hay DOS cosas distintas aquí, y conviene no mezclarlas:

  1. validar_password()   -> REGLAS DURAS. Si no se cumplen, la cuenta no se crea.
                             (largo mínimo y máximo, lista de comunes, nombre de usuario...)
  2. evaluar_fortaleza()  -> MEDIDOR. Dice "débil / media / fuerte" y ayuda a mejorar.
                             Solo "débil" bloquea el registro; "media" se acepta con consejos.

NIST recomienda: priorizar la LONGITUD, bloquear contraseñas comunes o filtradas, y NO
obligar a reglas raras ("una mayúscula, un símbolo...") ni a cambiar la clave cada pocos
meses (eso empuja a la gente a poner Clave1!, Clave2!...). Por eso el medidor NO cuenta
"tiene mayúscula, número y símbolo": usa zxcvbn, que estima cuántos intentos necesitaría
un atacante real, detectando palabras, teclados, secuencias, fechas y reemplazos tipo
"p@ssw0rd". Con esa vara, "Password1!" sale DÉBIL y una frase larga sale FUERTE.

Sobre el largo mínimo: como aquí la contraseña SIEMPRE va acompañada de un segundo
factor (TOTP), 8 es defendible. Si la contraseña valiera sola, convendría mucho más
(las guías actuales de NIST hablan de 15). Para subirlo, cambia solo LARGO_MINIMO;
las pruebas se ajustan solas porque leen esta constante.

IMPORTANTE: con un mínimo de 8, la lista de contraseñas comunes tiene que incluir
las de 8 a 11 caracteres (123456789, password1...). Si no, "12345678" pasaría.

Limitación honesta: ningún medidor es perfecto. zxcvbn conoce sobre todo palabras en
inglés, por eso le sumamos PALABRAS_ES (español y Perú) y tus datos personales.
"""
from zxcvbn import zxcvbn

LARGO_MINIMO = 8
LARGO_MAXIMO = 128

# Lista mini, de demostración. En una fase posterior la reemplazamos por la
# consulta a "Have I Been Pwned" (k-anonymity), que conoce miles de millones.
# Se compara en minúsculas.
COMUNES = {
    # 8 a 11 caracteres
    "12345678", "123456789", "1234567890", "11111111", "00000000", "87654321",
    "12345678a", "a1234567", "abc12345", "abcd1234", "qwertyui", "qwertyuiop",
    "qwerty123", "1q2w3e4r", "password", "password1", "password12", "passw0rd",
    "admin123", "admin1234", "iloveyou", "contraseña", "contrasena", "contraseña1",
    "contrasena1", "bienvenido", "peru2026", "peru1234", "sanmarcos", "unmsm2026",
    # 12 caracteres o más
    "123456789012", "contraseña1234", "contrasena1234", "passwordpassword",
    "password1234", "qwertyuiopas", "administrador123", "iloveyou1234",
    "abcdefghijkl", "1234567890123", "peru123456789", "bienvenido123",
}

# Palabras en español y de Perú que la gente usa en sus claves. zxcvbn las trata como
# "palabras conocidas": una contraseña hecha con ellas se considera fácil de adivinar.
PALABRAS_ES = (
    "contraseña", "contrasena", "clave", "cumple", "cumpleaños", "amor", "teamo", "tequiero",
    "mi", "perro", "gato", "peru", "lima", "cusco", "arequipa", "trujillo", "sanmarcos",
    "unmsm", "universidad", "bienvenido", "usuario", "admin", "administrador", "hola",
    "casa", "familia", "princesa", "angel", "dios", "jesus", "futbol", "alianza",
    "universitario", "cristal", "melgar", "dragon", "pelota", "corazon", "mama", "papa",
    "hermano", "bonita", "sol", "luna", "estrella", "banco", "cuenta", "tarjeta", "secreto",
)

NIVELES = ("debil", "media", "fuerte")
_MAX_ZXCVBN = 72  # zxcvbn se niega a analizar más de 72 caracteres (y no hace falta)


# ─────────────────────────────────────────────────────────────
# 1. Reglas duras
# ─────────────────────────────────────────────────────────────
def validar_password(password: str, username: str = "") -> list[str]:
    """Devuelve la lista de problemas. Lista vacía = contraseña aceptable."""
    problemas = []

    if len(password) < LARGO_MINIMO:
        problemas.append(f"Debe tener al menos {LARGO_MINIMO} caracteres.")
    if len(password) > LARGO_MAXIMO:
        problemas.append(f"No puede superar {LARGO_MAXIMO} caracteres.")
    if password.lower() in COMUNES:
        problemas.append("Es una contraseña demasiado común.")
    if len(username) >= 3 and username.lower() in password.lower():
        problemas.append("No debe contener tu nombre de usuario.")
    if len(set(password)) < 5:
        problemas.append("Es demasiado repetitiva.")

    return problemas


# ─────────────────────────────────────────────────────────────
# 2. Medidor de fortaleza
# ─────────────────────────────────────────────────────────────
def _nivel_desde_puntaje(puntaje: int) -> str:
    """zxcvbn da 0 a 4. Lo resumimos en tres niveles: 0-1 débil, 2 media, 3-4 fuerte."""
    if puntaje <= 1:
        return "debil"
    if puntaje == 2:
        return "media"
    return "fuerte"


def _sugerencias(resultado: dict, nivel: str) -> list[str]:
    if nivel == "fuerte":
        return []
    patrones = {m["pattern"] for m in resultado["sequence"]}
    consejos = []
    if "dictionary" in patrones:
        consejos.append("Contiene palabras comunes o datos tuyos fáciles de adivinar.")
    if "spatial" in patrones:
        consejos.append("Evita patrones del teclado (qwerty, asdf).")
    if "repeat" in patrones:
        consejos.append("Evita repetir caracteres o grupos (aaa, abcabc).")
    if "sequence" in patrones:
        consejos.append("Evita secuencias (abc, 1234).")
    if "date" in patrones or "regex" in patrones:
        consejos.append("Evita años y fechas (2026, 1998).")
    consejos.append(
        "Hazla más larga: una frase de 4 o más palabras sin relación entre sí "
        "es más fuerte que agregar un símbolo."
    )
    return consejos


def evaluar_fortaleza(password: str, datos_personales: list[str] | tuple[str, ...] = ()) -> dict:
    """Devuelve {"nivel": "debil|media|fuerte", "puntaje": 0-4, "sugerencias": [...]}.

    `datos_personales` (usuario, nombre, correo, DNI...) se tratan como palabras conocidas:
    una contraseña armada con tus propios datos es mala aunque "parezca" aleatoria.
    """
    conocidas = list(PALABRAS_ES) + [d.lower() for d in datos_personales if len(d) >= 3]
    resultado = zxcvbn(password[:_MAX_ZXCVBN], user_inputs=conocidas)
    puntaje = resultado["score"]
    nivel = _nivel_desde_puntaje(puntaje)
    return {"nivel": nivel, "puntaje": puntaje, "sugerencias": _sugerencias(resultado, nivel)}
