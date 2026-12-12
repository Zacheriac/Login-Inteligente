# Fase 0 y 1: base segura del Login Inteligente

## Cómo instalar este paquete en tu repo

1. Abre la terminal en tu proyecto y crea la rama de trabajo:
   ```bash
   cd ~/Proyectos/Login-Inteligente
   git switch -c refactor-seguro
   ```
2. Copia el contenido de este zip dentro de la carpeta del proyecto. Tu código original (`.py` con la interfaz) queda donde está; todavía no lo tocamos.
3. Crea el entorno virtual e instala las dependencias:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```
   Si `venv` falla en Ubuntu/Debian: `sudo apt install python3-venv`.
4. Genera tus claves (no copies `.env.example`, el script ya crea el `.env`):
   ```bash
   python scripts/generar_claves.py
   ```
5. Comprueba que todo funciona:
   ```bash
   python -m pytest        # debe decir: 15 passed
   python demo_fase1.py    # mira qué queda guardado de verdad
   ```
6. Antes del primer commit, verifica qué va a subir Git:
   ```bash
   git status
   ```
   No debe aparecer `.env` ni `data/`. Si aparece, el `.gitignore` no se copió bien.

## Git en 5 comandos (ramas)

Una **rama** es una copia paralela de tu código donde puedes experimentar sin romper `main`.

```bash
git switch -c refactor-seguro     # crear rama y entrar en ella
git add .                         # preparar los cambios
git commit -m "Fase 1: cifrado y base de datos"   # guardar un punto en la historia
git push -u origin refactor-seguro                # subir la rama a GitHub
git switch main                   # volver a main (cuando quieras comparar)
```

Cuando una fase esté lista, en GitHub abres un **Pull Request** de `refactor-seguro` hacia `main` y lo fusionas. En una laptop nueva configura antes tu identidad:
`git config --global user.name "Tu nombre"` y `git config --global user.email "tu@correo"`.

## Mapa del código

| Archivo | Responsabilidad |
|---|---|
| `app/config.py` | Lee las claves del entorno (nunca del código) |
| `app/crypto.py` | Argon2id (contraseñas), AES-256-GCM (datos), HMAC (índices ciegos) |
| `app/politicas.py` | Política de contraseñas estilo NIST 800-63B |
| `app/db.py` | SQLite con consultas parametrizadas |
| `app/usuarios.py` | Valida, protege y guarda; consulta con datos enmascarados |
| `tests/` | 15 pruebas, incluida una que busca datos en claro dentro del archivo de la base |

## Conceptos clave de esta fase

- **Hash vs. cifrado.** La contraseña se hashea (no hay vuelta atrás). El DNI se cifra (se puede leer con la clave).
- **Sal.** Dato aleatorio que se mezcla con cada contraseña para que dos usuarios con la misma clave tengan hashes distintos.
- **Nonce.** Número único por cada cifrado. Reutilizarlo con la misma clave rompe AES-GCM; por eso es aleatorio.
- **Contexto (AAD).** Amarra cada dato cifrado a su campo y a su dueño. Si alguien lo copia a otra fila, el descifrado falla.
- **Índice ciego.** HMAC del dato para buscar o evitar duplicados sin descifrar.
- **Separación de claves.** Una clave para cifrar y otra para índices.
- **Mensajes genéricos.** "Ya existe una cuenta con esos datos" no revela cuál dato existe.

## Pierdes la clave, pierdes los datos

Haz copia de tu `.env` en un lugar seguro y separado del repo (por ejemplo, un gestor de contraseñas). Sin `CLAVE_CIFRADO` no hay forma de recuperar lo cifrado.

## Ejercicio 1

En `ejercicios/ejercicio_1_tarjetas.py` escribe `validar_luhn` y `enmascarar_tarjeta`. Prueba con:

```bash
python -m pytest ejercicios
```

Cuando pasen todas, envíame tu solución y la revisamos.

## Límites que conviene conocer

- La lista de contraseñas comunes es mínima (demostración). Más adelante se reemplaza por Have I Been Pwned.
- Solo usa datos ficticios: DNI inventados y tarjetas de prueba (`4111 1111 1111 1111`).
- El CVV no se guarda nunca, y el número completo de tarjeta nunca se muestra en pantalla.
