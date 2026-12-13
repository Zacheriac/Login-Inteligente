# Plan de respuesta a incidentes (basado en NIST SP 800-61)

Fases: **1 Preparación → 2 Detección y análisis → 3 Contención → 4 Erradicación → 5 Recuperación → 6 Lecciones aprendidas.**

## 1. Preparación
- Alertas activas en el panel; correo configurado (`EMAIL_REMITENTE`, `APP_PASSWORD`, `EMAIL_ADMIN`).
- Copia de `.env` en un gestor de contraseñas, y copia de la BD (`data/login.db`) fuera del servidor.
- Al menos un administrador con passkey **y** códigos de respaldo guardados.

## 2. Detección y análisis
Matriz de alertas → qué significa → primera acción:

| Alerta | Severidad | Qué sugiere | Primera acción |
|---|---|---|---|
| `INTEGRIDAD_ROTA` | Crítica | La auditoría o un dato fue manipulado | Sección "Integridad" abajo |
| `DATOS_ALTERADOS` | Crítica | Un dato cifrado fue cambiado en la BD | Aislar el servidor; restaurar desde copia; revisar acceso a la BD |
| `PASSKEY_CLON` | Crítica | Una passkey pudo copiarse | Bloquear cuenta, eliminar passkey, contactar al titular |
| `ESCANEO_DE_USUARIOS` / `PASSWORD_SPRAYING` | Alta | Reconocimiento o credential stuffing | Revisar IP en auditoría; bloquear a nivel de plataforma si persiste |
| `SEGUNDO_FACTOR_FALLIDO` | Alta | Contraseña robada, el atacante no tiene el 2.º factor | Avisar al titular; forzar cambio de contraseña |
| `RESPALDO_USADO` | Media | Recuperación legítima… o toma de cuenta | Confirmar con el titular; regenerar códigos |
| `CUENTA_BLOQUEADA`, `RAFAGA_DE_PETICIONES` | Media | Fuerza bruta o automatización | Vigilar; los bloqueos son temporales |
| `IP_NUEVA`, `ADMIN_VER_DATOS` | Info | Contexto | Revisar si no es esperado |

Análisis: abrir **Auditoría**, filtrar por usuario/IP, reconstruir la línea de tiempo y pulsar **Verificar cadena**.

## 3. Contención
- Panel → Cuentas → **Bloquear** (cierra las sesiones al instante) o **Cerrar sesiones**.
- Si es un abuso por IP: bloquearla en el panel de la plataforma de hosting.
- Si hay sospecha de toma de servidor: apagar el servicio.

## 4. Erradicación
- Rotar secretos expuestos: generar claves nuevas con `scripts/generar_claves.py`, **antes de eliminar las viejas** re-cifrar los datos (este proyecto aún no incluye un script de rotación: es una mejora pendiente); cambiar `APP_PASSWORD` del correo.
- Revocar passkeys y códigos de respaldo de cuentas afectadas; obligar a restablecer contraseña.
- Corregir la causa (parche, configuración).

## 5. Recuperación
- Restaurar la BD desde la última copia buena y **probar el restablecimiento** (una copia no probada no es una copia).
- Desbloquear cuentas verificadas; vigilar alertas durante 72 h.

## 6. Integridad de la auditoría rota (caso especial)
1. No borrar nada. Copiar la BD tal como está (evidencia).
2. `GET /admin/auditoria/verificar` indica el primer evento roto: lo anterior es confiable, lo posterior no.
3. Comparar con la última copia de respaldo para ver qué cambió.
4. Asumir que el atacante tuvo acceso a la BD: rotar claves y revisar cómo entró.

## 7. Lecciones aprendidas
Reunión en 7 días: línea de tiempo, qué detectó y qué no, qué regla de alerta falta, qué se cambia. Registrar el incidente y actualizar esta política.

## 8. Notificación
Si hubo exposición de datos personales de usuarios reales, la Ley N.° 29733 y su reglamento exigen evaluar la notificación a la autoridad y a los afectados. En este proyecto educativo los datos son ficticios.
