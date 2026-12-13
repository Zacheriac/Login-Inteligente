# Antes y después: las 12 vulnerabilidades del código original

Cada fila se puede comprobar: la columna "Prueba" dice qué archivo lo demuestra.
`python scripts/pruebas_ofensivas.py` ataca la app encendida y muestra PASS/FAIL.

| # | Antes (código original) | Riesgo | Ahora | Prueba |
|---|---|---|---|---|
| 1 | Contraseña en texto plano en un `.txt` | Quien lee el disco ve todo | Argon2id con sal única (no se puede descifrar, solo verificar) | `tests/test_fase1.py` |
| 2 | El usuario era el nombre de archivo (`open(nombre)`) | Path traversal (`../../x`) | SQLite con consultas parametrizadas; usuario validado a `[A-Za-z0-9_]{3,30}` | pentest 3 |
| 3 | Mensajes distintos: "no existe" vs "clave incorrecta" | Enumeración de usuarios | Un único mensaje genérico, y se iguala el tiempo con un hash falso | pentest 2 |
| 4 | Sin límite de intentos | Fuerza bruta ilimitada | Bloqueo progresivo (1, 2, 4… hasta 30 min) + límite por IP + alerta | pentest 1 y 10 |
| 5 | `random.randint` para códigos | Predecible | `secrets` para tokens; TOTP estándar RFC 6238 | `tests/test_fase2.py` |
| 6 | Código del correo que "expira" pero no expira, sin límite de intentos | 1 millón de combinaciones adivinables | Tokens con expiración real, un solo uso, y los fallos cuentan para el bloqueo | pentest 7 |
| 7 | Si falla el rostro, el código de correo da acceso total | Los "3 factores" eran en la práctica 2, y el más débil mandaba | Segundo factor obligatorio y de igual fortaleza: passkey, o TOTP, o código de respaldo | `tests/test_passkeys.py` |
| 8 | Liveness por parpadeo | Se vence con un video | La biometría la hace el dispositivo (Windows Hello / celular) con su hardware seguro; el servidor solo verifica una firma | `docs/ROSTRO_Y_BIOMETRIA.md` |
| 9 | Fotos del rostro sin cifrar + temporales en disco | El biométrico no se puede "cambiar" | El servidor ya no recibe ni guarda ningún rostro | `docs/ROSTRO_Y_BIOMETRIA.md` |
| 10 | `similitud = 1 - distancia` con umbral inventado | Decisión de seguridad sin base | Se eliminó: la verificación es criptográfica (firma ECDSA), no una puntuación | `app/passkeys.py` |
| 11 | Sin logs ni auditoría | No se detecta ni investiga nada | Auditoría con cadena de hashes (HMAC) + 10 reglas de alerta + vigilante en segundo plano | `tests/test_fase3.py` |
| 12 | Error en `acceso_por_codigo` (`showinfo` con 3 argumentos) | Fallaba al ejecutarse | Código reescrito y cubierto por 160+ pruebas automáticas | `pytest tests` |

Además (cosas que el original ni intentaba): cifrado AES-256-GCM de datos personales, claves fuera del repositorio,
cabeceras de seguridad y CSP estricta, sesiones del lado del servidor con cookie HttpOnly, roles (usuario/admin),
datos enmascarados, y la tarjeta nunca se muestra completa ni se guarda el CVV.
