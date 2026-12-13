"""SOLUCIÓN del ejercicio 2: truncamiento dinámico (RFC 4226, sección 5.3).

Es la misma función que usa app/totp.py. Paso a paso:
"""
import struct


def truncar(digest: bytes, digitos: int = 6) -> str:
    # 1) Los 4 bits bajos del ÚLTIMO byte dicen dónde cortar (un número de 0 a 15).
    desplazamiento = digest[-1] & 0x0F
    # 2) Se toman 4 bytes seguidos desde esa posición y se leen como un entero de 32 bits
    #    "big-endian" (el primer byte es el más significativo).
    bloque = struct.unpack(">I", digest[desplazamiento:desplazamiento + 4])[0]
    # (equivalente: int.from_bytes(digest[desplazamiento:desplazamiento + 4], "big"))
    # 3) Se apaga el bit más alto para evitar problemas de signo entre lenguajes.
    bloque &= 0x7FFFFFFF
    # 4) Se queda con los últimos `digitos` dígitos decimales...
    codigo = bloque % 10 ** digitos
    # 5) ...y se rellena con ceros a la izquierda: 5924 debe verse "005924".
    return str(codigo).zfill(digitos)
