import pytest

from ejercicio_1_tarjetas import enmascarar_tarjeta, validar_luhn


@pytest.mark.parametrize("numero", [
    "4111111111111111",
    "4111 1111 1111 1111",
    "4111-1111-1111-1111",
    "5555555555554444",
    "378282246310005",
])
def test_luhn_valido(numero):
    assert validar_luhn(numero) is True


@pytest.mark.parametrize("numero", [
    "4111111111111112",   # último dígito cambiado
    "1234567812345678",
    "411111111111",       # muy corto (12)
    "41111111111111111111",  # muy largo (20)
    "4111a11111111111",   # letra
    "",
])
def test_luhn_invalido(numero):
    assert validar_luhn(numero) is False


def test_enmascarar():
    assert enmascarar_tarjeta("4111 1111 1111 1111") == "**** **** **** 1111"
    assert enmascarar_tarjeta("5555555555554444") == "**** **** **** 4444"
