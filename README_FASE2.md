# Fase 2: segundo factor (TOTP), sesiones y API

Lo que tenías (contraseña + datos cifrados) ahora se convierte en un servidor de autenticación de verdad:
registro con QR, login en dos pasos, códigos de respaldo, bloqueo contra fuerza bruta y una API que es la única puerta a los datos.

## Archivos de este paquete

**Nuevos:** `app/totp.py`, `app/auth.py`, `app/api.py`, `app/limitador.py`, `app/validadores.py`, `scripts/cliente_consola.py`, `tests/test_fase2.py`, `ejercicios/ejercicio_2_totp.py`, `ejercicios/test_ejercicio_2.py`

**Reemplazan a los de la Fase 1:** `app/config.py`, `app/db.py`, `app/usuarios.py`, `tests/conftest.py`, `requirements.txt`, `.env.example`

**NO incluidos a propósito** (para no pisar lo tuyo): tu `.gitignore` y tu `ejercicios/ejercicio_1_tarjetas.py`.

## Cómo instalarlo (Windows, PowerShell)

1. Copia el contenido del zip encima de tu proyecto, aceptando reemplazar los archivos.
2. Con el entorno virtual activado (`(.venv)` al inicio de la línea):
   ```powershell
   pip install -r requirements.txt
   python -m pytest
   ```
   Debe decir `71 passed` (la Fase 1 más las pruebas nuevas de TOTP, sesiones y validaciones para Perú).
3. En `.env` agrega estas dos líneas (están en `.env.example`):
   ```
   ENTORNO=desarrollo
   COOKIE_SECURE=false
   ```
4. Si ya tenías una base `data\login.db` de la Fase 1, no la borres: se actualiza sola, sin perder datos.

## Cómo probarlo

Abre **dos** terminales PowerShell en la carpeta del proyecto (las dos con el entorno activado).

Terminal 1, el servidor:
```powershell
python -m uvicorn app.api:api --reload
```
Terminal 2, el cliente:
```powershell
python scripts\cliente_consola.py
```
Elige **1) Registrarme** con datos ficticios (DNI inventado, tarjeta `4111 1111 1111 1111`), escanea el QR con Google Authenticator, escribe el código y guarda los códigos de respaldo. Luego prueba **2) Iniciar sesión**. Si el QR se ve deformado, usa "ingresar clave manualmente" en la app con la clave que imprime debajo.

Documentación interactiva de la API: <http://127.0.0.1:8000/docs> (solo en desarrollo).

## El flujo completo

```
REGISTRO    POST /auth/registro      datos + contraseña      -> token "enrolar" + QR
            POST /auth/mfa/activar   token + 1.er código     -> 10 códigos de respaldo (se ven UNA vez)

LOGIN       POST /auth/login         usuario + contraseña    -> token "mfa" (vale 5 min)
            POST /auth/login/mfa     token + código          -> cookie de sesión (HttpOnly)

USO         GET  /me                 cookie                  -> tus datos, enmascarados
            POST /auth/logout                                -> sesión destruida en el servidor
```

## TOTP en cristiano

1. Tú y el servidor comparten un secreto una sola vez (el QR).
2. Los dos calculan `paso = segundos_unix // 30`.
3. Los dos calculan `HMAC-SHA1(secreto, paso)` y recortan el resultado a 6 dígitos.
4. Si coinciden, eres tú. El código cambia cada 30 s y no viaja por la red hasta que lo escribes.

Por eso funciona sin internet en tu celular. Lo implementé a mano en `app/totp.py` y lo verifiqué contra los vectores oficiales del estándar (RFC 6238) y contra una librería conocida con 500 casos aleatorios, sin discrepancias.

## Decisiones de diseño y por qué

| Decisión | Por qué |
|---|---|
| **Sesión en cookie `HttpOnly` + `SameSite=Strict`, guardada en el servidor** (en vez de JWT) | En mi plan inicial escribí "JWT"; al diseñarlo, esto es lo más recomendable para un banco. Se puede revocar al instante (logout, bloqueo) y JavaScript no puede leer la cookie, así un XSS no roba la sesión |
| **Solo se guarda el hash del token** | Si roban la base de datos, no pueden usar ninguna sesión |
| **3 tipos de token** (`enrolar`, `mfa`, `sesion`) | Un token de un paso no sirve para otro. Pasar la contraseña no te da sesión, solo el derecho a presentar el segundo factor |
| **Mensaje de error único + Argon2 aunque el usuario no exista** | El atacante no puede saber qué usuarios existen, ni por el texto ni por el tiempo de respuesta |
| **Bloqueo progresivo** (5 fallos: 1 min, luego 2, 4, 8... tope 30) | Frena la fuerza bruta sin dejar a un usuario legítimo fuera para siempre |
| **Anti-replay de TOTP** | Un código espiado no se puede reutilizar dentro de su ventana de 30 s |
| **Ventana de enrolamiento de 1 hora** | Si alguien roba la contraseña de una cuenta que nunca activó el TOTP, no puede registrar *su* celular y quedarse con ella |
| **Códigos de respaldo hasheados con Argon2id y de un solo uso** | Son solo 40 bits de entropía: hay que hacerlos caros de adivinar si filtran la base |
| **Sesión: 15 min de inactividad, 8 h máximo** | Limita el daño de una sesión abandonada o robada |
| **`extra="forbid"` y largos máximos en los modelos** | Evita enviar campos ocultos (`"rol": "admin"`) o contraseñas de 10 MB para ahogar a Argon2 |
| **Cabeceras de seguridad + límite de 30 peticiones/min por IP** | Capas extra de defensa en profundidad |

Un bug real que encontré mientras construía esto: en Python, `\d` en una expresión regular acepta dígitos de **otros alfabetos** (`٣`), y `isdigit()` acepta `²`. Es el mismo problema que viste en tu ejercicio 1. Ahora el DNI, el teléfono y la tarjeta solo aceptan `0-9`, y hay una prueba que lo comprueba.

## Reglas de validación para Perú

- **Tarjeta:** exactamente 16 dígitos y que pase Luhn (Visa y Mastercard). Una Amex de 15 dígitos se rechaza a propósito.
- **Celular:** 9 dígitos que empiezan con 9.
- **DNI:** 8 dígitos.
- **Solo dígitos ASCII `0-9`:** nada de `²`, dígitos arábigos ni de ancho completo.
- **Contraseña:** mínimo 8 (`LARGO_MINIMO` en `app/politicas.py`) y sin estar en la lista de comunes. Si la subes a 12, las pruebas se ajustan solas.

## Medidor de contraseñas: débil, media y fuerte

Son dos cosas distintas, y conviene no mezclarlas:

| | Qué hace | Dónde |
|---|---|---|
| **Reglas duras** | Si no se cumplen, la cuenta no se crea (largo, lista de comunes, tu usuario...) | `validar_password()` |
| **Medidor** | Estima qué tan fácil sería adivinarla y da consejos en español | `evaluar_fortaleza()` |

- **Débil** (zxcvbn 0 a 1): se rechaza el registro, con consejos.
- **Media** (2): se acepta, y el cliente muestra consejos para mejorarla.
- **Fuerte** (3 a 4): se acepta sin comentarios.

El medidor **no** cuenta "tiene mayúscula, número y símbolo", porque ese medidor clásico engaña: `Password1!` cumple todo y se adivina en segundos. En su lugar usa `zxcvbn`, que detecta palabras, teclados, secuencias, fechas y reemplazos tipo `p@ssw0rd`. Le sumé palabras en español y de Perú (`PALABRAS_ES`) y **tus propios datos** (usuario, nombre, correo, DNI, celular): una clave armada con tus datos sale débil.

Limitaciones: ningún medidor es perfecto. `MiCumple1998` sale "fuerte" aunque un atacante que te conozca la probaría pronto. Por eso el medidor es una **guía**, y las defensas reales siguen siendo el segundo factor, el bloqueo progresivo y Argon2.

En la futura interfaz web, el medidor se mostrará **mientras escribes** (zxcvbn existe también para JavaScript), y el servidor seguirá comprobándolo al registrar, porque nunca se confía solo en el cliente.

## Ejercicio 2: el corazón del TOTP

En `ejercicios\ejercicio_2_totp.py` escribe la función `truncar`, que convierte los 20 bytes del HMAC en el código de 6 dígitos. Los pasos están explicados en el archivo. Prueba con:

```powershell
python -m pytest ejercicios
```

Las pruebas usan los códigos oficiales del estándar: si pasan, tu función genera lo mismo que Google Authenticator. Cuando pasen, pásamela y la revisamos. Antes, corrige también tu ejercicio 1.

## Para subirlo a Git

```powershell
git status                 # no debe aparecer .env ni data\
git add .
git commit -m "Fase 2: TOTP, sesiones, codigos de respaldo y API"
git push -u origin refactor-seguro
```

## Límites conocidos (y cuándo se resuelven)

- Los **eventos de seguridad** (bloqueos, uso de códigos de respaldo, datos alterados) solo salen por el `logging` de Python. En la **Fase 3** pasan a un log de auditoría encadenado por hash, con alertas.
- El limitador de peticiones vive en memoria de un solo proceso. Se mejora al desplegar (**Fase 6**).
- Falta **HTTPS**: en producción `COOKIE_SECURE` debe ser `true`. También en la **Fase 6**.
- Un atacante que conozca un usuario puede bloquearlo 30 minutos a propósito (es el costo de tener bloqueo). La mitigación llegará con las alertas por correo al dueño de la cuenta.
- No hay recuperación de cuenta si pierdes el celular y los códigos de respaldo. Requiere verificación por correo (fase posterior).
- Probé todo con Python 3.13 y con el servidor real corriendo. Tú usas 3.14: si `pip install` falla en alguna librería, pásame el error.
