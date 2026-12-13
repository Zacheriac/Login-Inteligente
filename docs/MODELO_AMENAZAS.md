# Modelo de amenazas (STRIDE) y mapeo a MITRE ATT&CK

Activos: cuentas, credenciales, datos personales cifrados, registro de auditoría, claves.
Actores: atacante anónimo en internet, usuario malicioso, phishing, insider con acceso a la BD, admin comprometido.

| STRIDE | Amenaza | Defensa | ATT&CK |
|---|---|---|---|
| **S**poofing | Adivinar o robar la contraseña | Argon2id, bloqueo progresivo, 2.º factor, passkey (ligada al dominio) | T1110 Brute Force, T1078 Valid Accounts |
| Spoofing | Phishing para robar el código TOTP | Passkey como método principal (no se puede usar en un sitio falso) | T1566 Phishing |
| Spoofing | Enumerar usuarios existentes | Mensaje genérico + tiempo igualado | T1087 Account Discovery |
| **T**ampering | Alterar datos cifrados en la BD | AES-GCM con AAD (si se cambia o se mueve, falla) + alerta `DATOS_ALTERADOS` | T1565 Data Manipulation |
| Tampering | Alterar o borrar la auditoría | Cadena HMAC + vigilante + ancla | T1070 Indicator Removal |
| Tampering | Inyección SQL, mass assignment, path traversal | Consultas parametrizadas, `extra="forbid"`, validación estricta | T1190 Exploit Public-Facing App |
| **R**epudiation | "Yo no hice eso" (usuario o admin) | Auditoría de cada acción sensible con usuario, IP y hora | — |
| **I**nformation disclosure | Leer la BD o un respaldo | Datos cifrados; claves fuera de la BD; contraseñas con hash | T1005, T1555 |
| Information disclosure | Admin curioso | Datos enmascarados; ver completos exige sesión reciente y queda auditado; tarjeta nunca completa | T1213 |
| Information disclosure | XSS / robo de cookie | CSP estricta, sin innerHTML con datos, cookie HttpOnly + SameSite=Strict | T1539 |
| **D**enial of service | Ráfaga de peticiones, contraseñas gigantes | Límite por IP, `max_length`, bloqueo **temporal** | T1499 Endpoint DoS |
| **E**levation of privilege | Hacerse admin | Rol solo en BD, sin ruta pública para ascender, rol leído en cada petición | T1068 |
| Elevation | CSRF | SameSite=Strict + verificación de `Origin` | — |

## Riesgos residuales (aceptados y documentados)
- Compromiso total del servidor (acceso a BD **y** claves): se pierde confidencialidad.
- Malware en el dispositivo del usuario.
- Código de respaldo robado junto con la contraseña: se detecta con la alerta `RESPALDO_USADO`, pero no se evita.
