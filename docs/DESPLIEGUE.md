# Fase 6: publicar la app gratis con HTTPS (sin Docker)

## ¿Necesito Docker?
**No.** Las plataformas de hosting pueden construir la app directamente desde tu repositorio de GitHub (`pip install` + `uvicorn`). No hay que instalar nada en tu laptop.
Docker no se puede usar "solo desde VS Code": VS Code es solo el editor, el motor de Docker es un programa aparte que requiere instalación.
El `Dockerfile` incluido es **opcional**: sirve si un día lo usas (por ejemplo, en GitHub Codespaces, que es un entorno en la nube que normalmente ya trae Docker).

## Qué hosting usar (revisado el 3 de diciembre de 2026 en las fuentes de abajo; los planes gratuitos cambian seguido: confirma en la web oficial)
| Opción | Gratis | Se "duerme" | ¿La base de datos SQLite se conserva? | Notas |
|---|---|---|---|---|
| **Render** (web service gratuito) | Sí, sin tarjeta | Sí, tras 15 min sin tráfico (tarda ~1 min en despertar) | **No**: los archivos locales se pierden al reiniciar | HTTPS incluido. Bloquea puertos SMTP, así que el correo de alertas no funcionará: usa solo el panel. Ideal para **demo** |
| **PythonAnywhere** (cuenta gratuita) | Sí, sin tarjeta | No, pero hay que renovarlo cada mes | Sí (tiene disco) | Pensado para WSGI; FastAPI requiere su modo ASGI (beta): **verifica la documentación vigente antes de elegirlo** |
| **Fly.io** | Crédito pequeño; pide tarjeta | Configurable | Con volumen (de pago) | Más control, más complejidad |
| Railway / Koyeb / Cloud Run | Con límites o tarjeta | Varía | Varía | No los recomiendo para empezar |

**Recomendación para tu portafolio:** Render (gratis, HTTPS, deploy desde GitHub) como **demo pública**. Como su disco es temporal, las cuentas de la demo se borran al reiniciar: es normal en una demo y evita guardar datos de nadie. Para datos persistentes harían falta un disco de pago o una base externa (mejora futura).

## Pasos en Render
1. Sube el proyecto a GitHub (rama `refactor-seguro`, fusionada a `main` si quieres). **Verifica antes:** `git ls-files` no debe mostrar `.env`, `*.db`, `*.jpg`.
2. En local genera tus claves de producción: `python scripts/generar_claves.py` (o cópialas de otro `.env`; **usa claves distintas a las de desarrollo**).
3. En render.com: **New → Blueprint** y elige tu repo (usa `render.yaml`), o **New → Web Service** con:
   - Build command: `pip install -r requirements.txt`
   - Start command: `python -m uvicorn app.api:api --host 0.0.0.0 --port $PORT`
4. En **Environment** crea estas variables (los secretos se escriben en el panel, nunca en el repo):

| Variable | Valor |
|---|---|
| `CLAVE_CIFRADO`, `CLAVE_INDICES` | las generadas en el paso 2 |
| `ENTORNO` | `produccion` (oculta `/docs`) |
| `COOKIE_SECURE` | `true` (la cookie solo viaja por HTTPS) |
| `PROXIES_CONFIABLES` | `1` (Render pone 1 proxy delante: así se lee la IP real y no la del proxy) |
| `WEBAUTHN_RP_ID` | tu host, sin `https://`, p. ej. `mi-login.onrender.com` |
| `WEBAUTHN_ORIGIN` | `https://mi-login.onrender.com` |
| `PYTHON_VERSION` | `3.12.8` (o una versión compatible) |
| `ADMIN_INICIAL` | (después) tu usuario, para convertirte en admin |

5. Despliega. Abre `https://tu-app.onrender.com/salud` → `{"estado":"ok"}`.
6. **Crea tu cuenta de inmediato** (antes de compartir el enlace). Luego pon `ADMIN_INICIAL=tu_usuario` y reinicia el servicio: serás admin (solo ocurre si aún no hay ningún admin). Borra la variable después.
7. Prueba la passkey en la URL pública.

> Si cambias de dominio, cambia `WEBAUTHN_RP_ID` y `WEBAUTHN_ORIGIN`: **las passkeys creadas con el dominio anterior dejan de funcionar** (están atadas al dominio, justamente para resistir el phishing).

## Lista de verificación antes de publicar
- [ ] `python -m pytest tests` en verde, `bandit -r app` y `pip-audit -r requirements.txt` sin hallazgos.
- [ ] `python scripts/pruebas_ofensivas.py --url https://tu-app...` (33 defensas; mejor con `ENTORNO=produccion`, así `/docs` devuelve 404).
- [ ] `ENTORNO=produccion`, `COOKIE_SECURE=true`, claves nuevas, `.env` fuera de Git.
- [ ] Banner "datos ficticios" visible (ya viene en la web).
- [ ] Copia de tus claves en un gestor de contraseñas.

## Con Docker (opcional)
```
docker build -t login-inteligente .
docker run -p 8000:8000 --env-file .env -v ldata:/data login-inteligente
```

## Fuentes
- [Free Python Hosting (Fastero, dic. 2026)](https://fastero.com/blog/free-python-hosting)
- [State of Free Hosting 2026 (SnapDeploy)](https://snapdeploy.dev/state-of-free-hosting)
