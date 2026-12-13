# Login Inteligente — versión segura estilo banco

Proyecto educativo de ciberseguridad: registro e inicio de sesión con **contraseña + passkey** (o app TOTP, o códigos de respaldo),
datos cifrados, **auditoría con cadena de hashes**, alertas, panel de administración y pruebas de ataque.
Usa **solo datos ficticios** (DNI inventados, tarjeta de prueba `4111 1111 1111 1111`).

## Cómo encenderlo (Windows PowerShell, desde la carpeta del proyecto)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # si da error de permisos: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -r requirements.txt
python scripts\generar_claves.py       # crea tu .env con las dos claves (solo la primera vez)
python -m uvicorn app.api:api --reload
```
Abre **http://localhost:8000** (escribe `localhost`, no `127.0.0.1`: las passkeys lo exigen).

1. **Crear cuenta** → elige *Passkey* (Windows Hello te pedirá rostro, huella o PIN) o *App autenticadora*.
2. Guarda los **códigos de respaldo** (se muestran una sola vez).
3. Para ser administradora: `python scripts\crear_admin.py tu_usuario`, cierra sesión y vuelve a entrar → aparece **Administración**.

## Comprobar que todo funciona
```powershell
python -m pytest tests                      # 160+ pruebas automáticas
python scripts\pruebas_ofensivas.py         # ataca TU app encendida (otra terminal): fuerza bruta, traversal, SQLi…
pip install -r requirements-dev.txt
bandit -r app ; pip-audit -r requirements.txt
```

## Qué hay en cada fase
| Fase | Qué es | Archivos | Qué aprendes |
|---|---|---|---|
| 0 | Higiene del repo | `.gitignore`, `.env.example` | Secretos fuera de Git |
| 1 | Base de datos y criptografía | `app/db.py`, `app/crypto.py` | Hash vs. cifrado, sales, nonces, claves |
| 2 | API, TOTP, sesiones | `app/api.py`, `auth.py`, `totp.py`, `rutas_auth.py` | MFA, sesiones, rate limiting |
| 2b | Passkeys (WebAuthn) | `app/passkeys.py` | Criptografía de clave pública, resistencia a phishing |
| 3 | Auditoría y alertas | `audit.py`, `alertas.py`, `vigilante.py`, `notificaciones.py` | Integridad, detección, monitoreo |
| 4 | Panel admin | `rutas_admin.py`, `web/` | Roles, mínimo privilegio, datos enmascarados |
| 5 | Ofensiva + marcos | `scripts/pruebas_ofensivas.py`, `docs/` | Pentesting básico, NIST CSF |
| 6 | Publicar gratis | `docs/DESPLIEGUE.md`, `render.yaml` | HTTPS, variables de entorno, hosting |
| 7 | Rostro | `docs/ROSTRO_Y_BIOMETRIA.md` | Biometría en el dispositivo y sus límites |

## Mapa del código
```
app/
  config.py        variables de entorno y constantes (tiempos, límites)
  crypto.py        Argon2id, AES-256-GCM, HMAC
  db.py            SQLite (consultas parametrizadas)
  usuarios.py      registro, validaciones (DNI, celular, tarjeta Luhn), datos enmascarados
  politicas.py     reglas y medidor de fortaleza de contraseñas
  auth.py          login en dos pasos, bloqueo progresivo, sesiones
  passkeys.py      WebAuthn
  audit.py         cadena de hashes
  alertas.py       reglas de detección
  vigilante.py     monitoreo en segundo plano
  rutas_*.py, deps.py, esquemas.py, api.py    la API
web/               cliente HTML/CSS/JS (sin instalar nada, CSP estricta)
tests/             pruebas automáticas (incluye un "dispositivo" falso para passkeys)
docs/              política de seguridad, NIST CSF, incidentes, amenazas, antes y después, despliegue
scripts/           generar_claves, crear_admin, pruebas_ofensivas, cliente_consola
soluciones/        ejercicios de práctica de las primeras fases (opcionales)
```

## Seguridad: reglas del proyecto
- `.env` y la base de datos **nunca** van a Git. Guarda una copia de tus claves en un gestor de contraseñas: **si pierdes `CLAVE_CIFRADO`, pierdes los datos cifrados**.
- Nunca uses datos reales. Nunca se guarda el CVV.
- Es un proyecto educativo: ver los límites en `docs/POLITICA_SEGURIDAD.md` §9.
