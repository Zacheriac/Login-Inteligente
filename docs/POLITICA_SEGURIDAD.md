# Política de Seguridad de la Información (PSI) — Login Inteligente

Versión 1.0 · Alcance: la aplicación, su base de datos, sus claves y su despliegue.
Documento educativo, alineado a NIST CSF 2.0, NIST SP 800-63B, OWASP ASVS y la Ley N.° 29733 (Perú).

## 1. Objetivo
Proteger la **confidencialidad**, **integridad** y **disponibilidad** (tríada CIA) de las cuentas de los usuarios y de sus datos personales.

## 2. Principios
- **Defensa en profundidad:** ninguna barrera es la única (entrada → identidad → sesión → datos → detección → respuesta).
- **Mínimo privilegio:** cada rol ve solo lo necesario; el admin ve datos enmascarados salvo consulta justificada y auditada.
- **Seguro por defecto:** lo no permitido explícitamente se rechaza (campos extra, orígenes no listados, passkeys sin verificación de usuario).
- **Nada de secretos en el repositorio.**

## 3. Clasificación de datos
| Dato | Clase | Tratamiento |
|---|---|---|
| Contraseña | Crítico | Solo hash Argon2id; nunca se registra ni se muestra |
| Secreto TOTP, códigos de respaldo | Crítico | Cifrado (TOTP) / hash (respaldo); se muestran una sola vez |
| Número de tarjeta | Crítico | Cifrado AES-256-GCM; solo se muestran los últimos 4; **CVV: jamás se guarda** |
| DNI, teléfono, correo, nombre | Personal | Cifrados; enmascarados en listados |
| Biometría | Sensible | **No se recolecta**: la hace el dispositivo del usuario |
| Registro de auditoría | Integridad | Cadena HMAC; no contiene secretos |

## 4. Control de acceso
- Roles: `usuario` y `admin`. El rol se lee de la base de datos en cada petición.
- El primer admin se crea con `scripts/crear_admin.py` (acceso al servidor) o `ADMIN_INICIAL` (solo si no existe ninguno). No hay ninguna ruta pública para hacerse admin.
- Acciones delicadas (ver datos completos, bloquear, agregar/quitar passkeys, regenerar códigos) exigen haber iniciado sesión hace ≤ 10 minutos.
- Toda acción administrativa queda en la auditoría con el admin que la hizo.

## 5. Contraseñas (NIST SP 800-63B)
- Mínimo **8** caracteres porque siempre hay un segundo factor (NIST pide más si la contraseña fuera el único factor); máximo 128.
- Se rechazan contraseñas comunes, repetitivas, o que contienen el usuario o datos personales; medidor de fortaleza (zxcvbn).
- Sin reglas de composición absurdas y sin rotación obligatoria periódica.
- Se almacenan con Argon2id. Nunca se envían por correo.

## 6. Autenticación
1. Contraseña. 2. Segundo factor: **passkey** (preferido, resistente a phishing), **TOTP** (alternativa universal) o **código de respaldo** (emergencia).
Fallos acumulados → bloqueo temporal progresivo (máx. 30 min), nunca permanente, para que un atacante no deje fuera al usuario legítimo.

## 7. Criptografía y claves
- AES-256-GCM (con contexto autenticado), HMAC-SHA256, Argon2id, ECDSA P-256 (passkeys).
- `CLAVE_CIFRADO` y `CLAVE_INDICES` viven en variables de entorno, separadas de la BD. Se guarda copia en un gestor de contraseñas. **Perder `CLAVE_CIFRADO` implica perder los datos cifrados.**
- Rotación: ante sospecha de filtración, se generan claves nuevas y se re-cifran los datos (procedimiento en el plan de incidentes).

## 6b. Monitoreo y registro
Se audita: registro, logins (ok/fallo/inexistente), bloqueos, 2.º factor, códigos de respaldo, passkeys, acciones de admin, límites excedidos, integridad. Nunca se registran contraseñas, códigos, tarjetas ni claves. La cadena se verifica cada minuto.

## 8. Gestión de vulnerabilidades
`pip-audit` (dependencias), `bandit` (código), `pytest` (160+ pruebas) y `scripts/pruebas_ofensivas.py` antes de cada despliegue. Dependencias actualizadas al menos mensualmente.

## 9. Limitaciones conocidas (honestidad)
- No cumple PCI DSS completo (no hay segmentación de red, WAF, ni gestor de secretos dedicado).
- El límite de peticiones está en memoria de un solo proceso.
- Si alguien tiene la BD **y** la clave de auditoría, puede reescribir la cadena; por eso se recomienda exportar periódicamente el último hash a otro lugar.
- La auditoría prioriza disponibilidad: si falla el registro, el login continúa y el error queda en el log del servidor.

## 10. Datos personales (Ley N.° 29733)
Se recolecta lo mínimo necesario, con finalidad declarada. Los datos biométricos son datos sensibles; por eso este sistema **no los recolecta**. Cualquier uso real exigiría consentimiento informado, banco de datos registrado y medidas de seguridad conforme al reglamento.
