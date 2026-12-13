# Proyecto Login Inteligente según NIST CSF 2.0

NIST CSF 2.0 organiza la ciberseguridad en seis funciones. Esta tabla dice, para cada una, **qué hace el proyecto** y **dónde está**.
Sirve como estructura del informe o de la defensa.

## 1. Gobernar (GV)
| Categoría | Qué hacemos | Dónde |
|---|---|---|
| Contexto de la organización (GV.OC) | Se define qué se protege (credenciales, DNI, tarjeta) y qué normas aplican (Ley 29733, PCI DSS como referencia) | `docs/POLITICA_SEGURIDAD.md` §1–2 |
| Estrategia de gestión de riesgos (GV.RM) | Modelo de amenazas STRIDE y priorización | `docs/MODELO_AMENAZAS.md` |
| Políticas y roles (GV.PO, GV.RR) | Política de seguridad con responsables y roles de acceso (usuario / admin) | `docs/POLITICA_SEGURIDAD.md` |

## 2. Identificar (ID)
| Categoría | Qué hacemos | Dónde |
|---|---|---|
| Inventario de activos (ID.AM) | Lista de datos y su clasificación | `docs/POLITICA_SEGURIDAD.md` §3 |
| Evaluación de riesgos (ID.RA) | Auditoría del código original: 12 vulnerabilidades | `docs/ANTES_Y_DESPUES.md` |
| Mejora (ID.IM) | Pruebas ofensivas repetibles + bandit + pip-audit | `scripts/pruebas_ofensivas.py` |

## 3. Proteger (PR)
| Categoría | Qué hacemos | Dónde |
|---|---|---|
| Identidad y autenticación (PR.AA) | Contraseña (Argon2id) + passkey/TOTP; bloqueo progresivo; roles; sesión reciente para acciones delicadas | `app/auth.py`, `app/passkeys.py`, `app/deps.py` |
| Seguridad de los datos (PR.DS) | AES-256-GCM con contexto (AAD), índices ciegos HMAC, claves separadas y fuera del repo | `app/crypto.py` |
| Seguridad de la plataforma (PR.PS) | Cabeceras, CSP, validación estricta, `pip-audit`, `bandit` | `app/api.py` |
| Resiliencia de la infraestructura (PR.IR) | Límite de peticiones, bloqueo temporal (no permanente), alternativas de acceso | `app/limitador.py` |

## 4. Detectar (DE)
| Categoría | Qué hacemos | Dónde |
|---|---|---|
| Monitoreo continuo (DE.CM) | Vigilante en segundo plano que verifica la cadena de auditoría cada minuto | `app/vigilante.py` |
| Análisis de eventos adversos (DE.AE) | Reglas: bloqueo, escaneo de usuarios, password spraying, 2.º factor fallido, código de respaldo usado, IP nueva, ráfagas, clonación de passkey, integridad rota | `app/alertas.py` |

## 5. Responder (RS)
| Categoría | Qué hacemos | Dónde |
|---|---|---|
| Gestión del incidente (RS.MA) | Plan con fases y pasos concretos | `docs/PLAN_RESPUESTA_INCIDENTES.md` |
| Análisis (RS.AN) | Auditoría inalterable para reconstruir qué pasó | `app/audit.py` |
| Comunicación (RS.CO) | Alertas en el panel y por correo (alta y crítica) | `app/notificaciones.py` |
| Mitigación (RS.MI) | El admin puede bloquear cuentas y cerrar sesiones al instante | `app/rutas_admin.py` |

## 6. Recuperar (RC)
| Categoría | Qué hacemos | Dónde |
|---|---|---|
| Ejecución del plan de recuperación (RC.RP) | Códigos de respaldo para el usuario; copias de la BD y de las claves para el servicio | `docs/PLAN_RESPUESTA_INCIDENTES.md` §6, `docs/DESPLIEGUE.md` |

**Límites honestos:** es un proyecto educativo; no está certificado ni cumple PCI DSS completo. Ver `docs/POLITICA_SEGURIDAD.md` §9.
