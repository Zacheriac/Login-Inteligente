"""Política de contraseñas, siguiendo las ideas de NIST SP 800-63B.

NIST recomienda: priorizar la LONGITUD, bloquear contraseñas comunes o
filtradas, y NO obligar a reglas raras ("una mayúscula, un símbolo...") ni a
cambiar la clave cada pocos meses (eso empuja a la gente a poner Clave1!, Clave2!...).
"""

LARGO_MINIMO = 12
LARGO_MAXIMO = 128

# Lista mini, de demostración. En una fase posterior la reemplazamos por la
# consulta a "Have I Been Pwned" (k-anonymity), que conoce miles de millones.
COMUNES = {
    "123456789012", "contraseña1234", "contrasena1234", "passwordpassword",
    "password1234", "qwertyuiopas", "administrador123", "iloveyou1234",
    "abcdefghijkl", "1234567890123", "peru123456789", "bienvenido123",
}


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
