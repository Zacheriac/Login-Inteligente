"""Convierte una cuenta existente en administradora.

Uso:  python scripts/crear_admin.py nombre_de_usuario

Por qué es un script local y NO un endpoint de la API: si existiera una ruta para
"hacerse admin", sería el primer lugar donde atacaría cualquiera. Solo quien tiene
acceso al servidor (y al .env) puede crear administradores.
Primero crea la cuenta normalmente desde la web, y luego ejecuta este script.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import audit, db  # noqa: E402


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    db.inicializar()
    fila = db.buscar_por_username(sys.argv[1])
    if fila is None:
        print("No existe esa cuenta. Créala primero desde la web.")
        return 1
    db.actualizar_usuario(fila["id"], rol="admin")
    audit.registrar("ADMIN_CREADO", user_id=fila["id"], username=fila["username"], via="script local")
    print(f"Listo: {fila['username']} ahora es administradora. Cierra sesión y vuelve a entrar.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
