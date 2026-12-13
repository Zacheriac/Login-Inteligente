"""Un "dispositivo" de software que se comporta como Windows Hello / una llave USB.

Sirve para probar el servidor sin hardware: crea claves EC P-256, produce respuestas de
registro (attestation "none") y firma desafíos como lo haría un autenticador real.
Los tests pueden pedirle que se porte MAL (contador que retrocede, sin verificación de
usuario, origen equivocado) para comprobar que el servidor lo rechaza.
"""
import hashlib
import json
import os
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def b64u(datos: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(datos).rstrip(b"=").decode()


def deb64u(texto: str) -> bytes:
    import base64
    return base64.urlsafe_b64decode(texto + "=" * (-len(texto) % 4))


class AutenticadorFalso:
    def __init__(self, rp_id="localhost", origen="http://localhost:8000"):
        self.rp_id, self.origen = rp_id, origen
        self.clave = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.contador = 0

    def _cliente(self, tipo, challenge_b64u, origen=None):
        return json.dumps({"type": tipo, "challenge": challenge_b64u,
                           "origin": origen or self.origen, "crossOrigin": False}).encode()

    def _auth_data(self, flags, contador, con_credencial=False):
        datos = hashlib.sha256(self.rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", contador)
        if con_credencial:
            nums = self.clave.public_key().public_numbers()
            cose = cbor2.dumps({1: 2, 3: -7, -1: 1,
                                -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})
            datos += bytes(16) + struct.pack(">H", len(self.credential_id)) + self.credential_id + cose
        return datos

    def registrar(self, opciones: dict, origen=None, verifica_usuario=True) -> dict:
        flags = 0x01 | (0x04 if verifica_usuario else 0) | 0x40
        auth_data = self._auth_data(flags, self.contador, con_credencial=True)
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {
            "id": b64u(self.credential_id), "rawId": b64u(self.credential_id), "type": "public-key",
            "response": {
                "clientDataJSON": b64u(self._cliente("webauthn.create", opciones["challenge"], origen)),
                "attestationObject": b64u(attestation),
            },
            "clientExtensionResults": {},
        }

    def firmar(self, opciones: dict, origen=None, verifica_usuario=True, contador=None) -> dict:
        if contador is None:
            self.contador += 1
            contador = self.contador
        else:
            self.contador = contador
        flags = 0x01 | (0x04 if verifica_usuario else 0)
        auth_data = self._auth_data(flags, contador)
        client = self._cliente("webauthn.get", opciones["challenge"], origen)
        firma = self.clave.sign(auth_data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {
            "id": b64u(self.credential_id), "rawId": b64u(self.credential_id), "type": "public-key",
            "response": {
                "clientDataJSON": b64u(client), "authenticatorData": b64u(auth_data),
                "signature": b64u(firma), "userHandle": None,
            },
            "clientExtensionResults": {},
        }
