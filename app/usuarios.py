"""Lógica de usuarios: valida, protege los datos y los guarda.

Flujo al registrar:  validar -> hashear/cifrar -> guardar.
Flujo al consultar:  leer -> descifrar -> enmascarar (por defecto).

Principio de mínima exposición: lo normal es mostrar datos ENMASCARADOS.
Ver el dato completo debe ser una acción excepcional (en la Fase 4 exigirá
rol admin, reautenticación y quedará registrada en auditoría).

Lo que NUNCA guardamos: el CVV de la tarjeta. Esta función ni siquiera
tiene un parámetro para él.
"""
import re
import uuid

from app import crypto, db, politicas, validadores

RE_USERNAME = re.compile(r"^[A-Za-z0-9_]{3,30}$")
RE_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class ErrorValidacion(ValueError):
    """Un dato de entrada no es válido."""


class PasswordDebilError(ErrorValidacion):
    def __init__(self, problemas: list[str]):
        super().__init__(" ".join(problemas))
        self.problemas = problemas


def _solo_digitos(valor: str) -> str:
    """'4111 1111-1111 1111' -> '4111111111111111'"""
    return re.sub(r"[\s-]", "", valor)


def evaluar_password(password: str, username: str, nombre: str, email: str,
                     dni: str, telefono: str) -> dict:
    """Mide la contraseña teniendo en cuenta los datos personales del propio usuario."""
    personales = [username, *username.split("_"), *nombre.split(), email.split("@")[0], dni, telefono]
    return politicas.evaluar_fortaleza(password, personales)


def contexto_cifrado(campo: str, user_id: str) -> str:
    """Amarra cada dato cifrado a su campo y a su dueño (ver crypto.cifrar)."""
    return f"usuarios.{campo}:{user_id}"


# ─────────────────────────────────────────────────────────────
# Registro
# ─────────────────────────────────────────────────────────────
def registrar_usuario(
    username: str,
    password: str,
    nombre: str,
    email: str,
    telefono: str,
    dni: str,
    tarjeta: str,
) -> str:
    """Crea la cuenta y devuelve su id."""
    username = username.strip()
    nombre = nombre.strip()
    email = email.strip().lower()
    telefono = _solo_digitos(telefono)
    dni = _solo_digitos(dni)
    tarjeta = _solo_digitos(tarjeta)

    # 1) Validar todo ANTES de hacer trabajo caro (Argon2 es lento a propósito).
    #    Ojo: en Python, \d acepta dígitos de OTROS alfabetos (٣, ３...). Usamos
    #    [0-9] para aceptar solo dígitos ASCII.
    if not RE_USERNAME.match(username):
        raise ErrorValidacion("Usuario: 3 a 30 letras, números o guion bajo.")
    if not 2 <= len(nombre) <= 100:
        raise ErrorValidacion("Nombre: entre 2 y 100 caracteres.")
    if len(email) > 254 or not RE_EMAIL.match(email):
        raise ErrorValidacion("Correo electrónico no válido.")
    if not re.fullmatch(r"9[0-9]{8}", telefono):
        raise ErrorValidacion("Celular: 9 dígitos que empiezan con 9 (Perú).")
    if not re.fullmatch(r"[0-9]{8}", dni):
        raise ErrorValidacion("DNI: 8 dígitos.")
    if not re.fullmatch(r"[0-9]{16}", tarjeta) or not validadores.validar_luhn(tarjeta):
        raise ErrorValidacion("Tarjeta: 16 dígitos válidos.")

    problemas = politicas.validar_password(password, username)
    if problemas:
        raise PasswordDebilError(problemas)
    # Pasó las reglas duras; ahora el medidor. Solo el nivel "débil" bloquea el registro.
    fortaleza = evaluar_password(password, username, nombre, email, dni, telefono)
    if fortaleza["nivel"] == "debil":
        raise PasswordDebilError(
            ["Contraseña débil: es fácil de adivinar.", *fortaleza["sugerencias"]]
        )

    # 2) Proteger. El id se genera aquí para poder usarlo como contexto del cifrado.
    uid = str(uuid.uuid4())
    db.insertar_usuario({
        "id": uid,
        "username": username,
        "password_hash": crypto.hashear_password(password),
        "nombre_enc": crypto.cifrar(nombre, contexto_cifrado("nombre", uid)),
        "email_enc": crypto.cifrar(email, contexto_cifrado("email", uid)),
        "telefono_enc": crypto.cifrar(telefono, contexto_cifrado("telefono", uid)),
        "dni_enc": crypto.cifrar(dni, contexto_cifrado("dni", uid)),
        "tarjeta_enc": crypto.cifrar(tarjeta, contexto_cifrado("tarjeta", uid)),
        # Los últimos 4 dígitos van cifrados aparte: así el panel puede mostrar
        # "**** 1111" SIN tener que descifrar el número completo de la tarjeta.
        "tarjeta_ult4_enc": crypto.cifrar(tarjeta[-4:], contexto_cifrado("tarjeta_ult4", uid)),
        "email_idx": crypto.indice_ciego(email),
        "dni_idx": crypto.indice_ciego(dni),
    })
    return uid


# ─────────────────────────────────────────────────────────────
# Consulta
# ─────────────────────────────────────────────────────────────
def _enmascarar_email(email: str) -> str:
    usuario, _, dominio = email.partition("@")
    return f"{usuario[:1]}***@{dominio}"


def _enmascarar_digitos(valor: str, visibles: int = 2) -> str:
    return "*" * (len(valor) - visibles) + valor[-visibles:]


def ver_usuario(user_id: str, completo: bool = False) -> dict | None:
    """Devuelve los datos del usuario, enmascarados por defecto.

    Ni siquiera con completo=True se devuelve el número de tarjeta entero:
    ni un administrador necesita verlo. El número completo solo existe para
    un hipotético proceso de pagos, nunca para una pantalla.
    """
    fila = db.buscar_por_id(user_id)
    if fila is None:
        return None

    def leer(campo: str) -> str:
        return crypto.descifrar(fila[f"{campo}_enc"], contexto_cifrado(campo, user_id))

    nombre, email = leer("nombre"), leer("email")
    telefono, dni = leer("telefono"), leer("dni")
    ult4 = leer("tarjeta_ult4")

    return {
        "id": fila["id"],
        "username": fila["username"],
        "rol": fila["rol"],
        "estado": fila["estado"],
        "creado_en": fila["creado_en"],
        "nombre": nombre,
        "email": email if completo else _enmascarar_email(email),
        "telefono": telefono if completo else _enmascarar_digitos(telefono),
        "dni": dni if completo else _enmascarar_digitos(dni),
        "tarjeta": f"**** **** **** {ult4}",
    }


def listar_usuarios_enmascarados() -> list[dict]:
    """Vista para el panel de monitoreo: todas las cuentas, datos enmascarados."""
    return [ver_usuario(uid) for uid in db.listar_ids()]
