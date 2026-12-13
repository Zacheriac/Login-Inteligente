"""Validaciones pensadas para Perú: tarjeta de 16 dígitos, celular de 9 que empieza con 9,
y NUNCA dígitos de otros alfabetos ni caracteres raros."""
import pytest

from app import usuarios, validadores

BASE = dict(
    username="ana_pe", password="Una-clave-larga-y-unica-2026", nombre="Ana Prueba",
    email="ana@example.com", telefono="987654321", dni="12345678",
    tarjeta="4111 1111 1111 1111",
)


def registrar(**cambios):
    return usuarios.registrar_usuario(**{**BASE, **cambios})


@pytest.mark.parametrize("numero", ["4111111111111111", "4111 1111 1111 1111", "5105105105105100"])
def test_luhn_acepta_16_digitos_validos(numero):
    assert validadores.validar_luhn(numero) is True


@pytest.mark.parametrize("numero", [
    "4111111111111112",          # no pasa Luhn
    "378282246310005",           # Amex, 15 dígitos: fuera de la regla
    "41111111111111111",         # 17 dígitos
    "411111111111111",           # 15 dígitos
    "4111111111111111\n",        # salto de línea al final
    "411111111111111²",          # superíndice
    "٤١١١١١١١١١١١١١١١",          # dígitos arábigos
    "４１１１１１１１１１１１１１１１",  # dígitos de ancho completo
    "",
])
def test_luhn_rechaza_lo_demas(numero):
    assert validadores.validar_luhn(numero) is False


@pytest.mark.parametrize("tarjeta", ["378282246310005", "4111111111111112", "٤١١١١١١١١١١١١١١١", "4111-1111-1111-11a1"])
def test_registro_rechaza_tarjetas_invalidas(tarjeta):
    with pytest.raises(usuarios.ErrorValidacion):
        registrar(tarjeta=tarjeta)


@pytest.mark.parametrize("celular", ["887654321", "98765432", "9876543210", "98765432a", "٩٨٧٦٥٤٣٢١"])
def test_registro_rechaza_celulares_invalidos(celular):
    with pytest.raises(usuarios.ErrorValidacion):
        registrar(telefono=celular)


def test_registro_acepta_celular_con_espacios():
    assert registrar(telefono="987 654 321")
