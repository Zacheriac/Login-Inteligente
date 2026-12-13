import hashlib
import hmac
import struct

import pytest

from ejercicio_2_totp import truncar

CLAVE = b"12345678901234567890"  # secreto de prueba del RFC 6238


def digest_en(segundos: int) -> bytes:
    paso = segundos // 30
    return hmac.new(CLAVE, struct.pack(">Q", paso), hashlib.sha1).digest()


@pytest.mark.parametrize("segundos,esperado", [
    (59, "287082"),
    (1111111109, "081804"),     # empieza en cero: ojo con los ceros a la izquierda
    (1111111111, "050471"),
    (1234567890, "005924"),     # dos ceros a la izquierda
    (2000000000, "279037"),
    (20000000000, "353130"),
])
def test_codigos_de_6_digitos_del_rfc(segundos, esperado):
    assert truncar(digest_en(segundos), 6) == esperado


def test_codigo_de_8_digitos_del_rfc():
    assert truncar(digest_en(59), 8) == "94287082"


def test_siempre_devuelve_texto_del_largo_pedido():
    for t in (59, 1111111109, 1234567890):
        r = truncar(digest_en(t), 6)
        assert isinstance(r, str) and len(r) == 6
