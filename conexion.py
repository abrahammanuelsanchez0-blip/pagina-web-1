import subprocess
from getpass import getpass
from urllib.parse import quote_plus

usuario = "mmontessanchez40_db_user"
contrasena = getpass("Contraseña de MongoDB: ")

uri = (
    f"mongodb+srv://{usuario}:{quote_plus(contrasena)}"
    "@refind.ywx8z0q.mongodb.net/refind_db"
)

def consultar(comando):
    resultado = subprocess.run(
        ["mongosh", uri, "--quiet", "--eval", comando],
        capture_output=True,
        text=True,
        encoding="utf-8"
    )

    if resultado.returncode != 0:
        error = resultado.stderr.replace(uri, "[URI oculta]")

        if contrasena:
            error = error.replace(contrasena, "********")
            error = error.replace(quote_plus(contrasena), "********")

        print("\nDetalle del error de MongoDB:")
        print(error)

        raise RuntimeError("Error de conexión con MongoDB")

    return resultado.stdout

if __name__ == "__main__":
    print(consultar("db.objetos.find().toArray()"))