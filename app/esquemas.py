"""Modelos de entrada de la API.

extra="forbid": si alguien envía un campo que no existe (por ejemplo "rol": "admin"),
se rechaza en vez de ignorarse (evita "mass assignment").
Los max_length evitan que alguien mande una contraseña de 10 MB para ahogar a Argon2.
"""
from pydantic import BaseModel, ConfigDict, Field


class _Entrada(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegistroIn(_Entrada):
    username: str = Field(max_length=30)
    password: str = Field(max_length=128)
    nombre: str = Field(max_length=100)
    email: str = Field(max_length=254)
    telefono: str = Field(max_length=20)
    dni: str = Field(max_length=20)
    tarjeta: str = Field(max_length=25)


class LoginIn(_Entrada):
    username: str = Field(max_length=30)
    password: str = Field(max_length=128)


class CodigoIn(_Entrada):
    token: str = Field(max_length=100)
    codigo: str = Field(max_length=20)


class TokenIn(_Entrada):
    token: str = Field(max_length=100)


class PasskeyRegistroIn(_Entrada):
    credencial: dict
    nombre: str = Field(default="Mi dispositivo", max_length=40)


class PasskeyEnrolarIn(PasskeyRegistroIn):
    token: str = Field(max_length=100)


class PasskeyLoginIn(_Entrada):
    token: str = Field(max_length=100)
    credencial: dict


class EvaluarPasswordIn(_Entrada):
    password: str = Field(max_length=128)
    username: str = Field(default="", max_length=30)
    nombre: str = Field(default="", max_length=100)
    email: str = Field(default="", max_length=254)
    dni: str = Field(default="", max_length=20)
    telefono: str = Field(default="", max_length=20)
