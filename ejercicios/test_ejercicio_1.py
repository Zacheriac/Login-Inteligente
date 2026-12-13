import pytest

from ejercicio_1_tarjetas import enmascarar_tarjeta, validar_luhn

# Regla del proyecto (Perú): la tarjeta tiene EXACTAMENTE 16 dígitos ASCII.


@pytest.mark.parametrize("numero", [
    "4111111111111111",
    "4111 1111 1111 1111",
    "4111-1111-1111-1111",
    "5555555555554444",
    "5105105105105100",
])
def test_luhn_valido(numero):
    assert validar_luhn(numero) is True


@pytest.mark.parametrize("numero", [
    "4111111111111112",          # último dígito cambiado
    "1234567812345678",          # 16 dígitos, pero no pasa Luhn
    "378282246310005",           # 15 dígitos (Amex): fuera de la regla
    "411111111111",              # muy corto
    "41111111111111111",         # 17 dígitos
    "4111a11111111111",          # letra
    "411111111111111²",          # superíndice: int() explotaría con isdigit()
    "٤١١١١١١١١١١١١١١١",          # dígitos arábigos: isdigit() los acepta
    "",
])
def test_luhn_invalido(numero):
    assert validar_luhn(numero) is False


def test_enmascarar():
    assert enmascarar_tarjeta("4111 1111 1111 1111") == "**** **** **** 1111"
    assert enmascarar_tarjeta("5555555555554444") == "**** **** **** 4444"
