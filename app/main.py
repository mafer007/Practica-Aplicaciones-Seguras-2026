import sqlite3
import os
import logging 

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel


app = FastAPI(title="Aplicaciones Seguras UTP - Prueba de despliegue seguro en Render")

logging.basicConfig(level=logging.INFO, 
                    format="%(asctime)s %(levelname)s %(name)s %(message)s") 
log = logging.getLogger("seguridad") 
 


def build_catalog():
    with sqlite3.connect(":memory:") as database:
        database.execute("CREATE TABLE modulos (id INTEGER PRIMARY KEY, nombre TEXT)")
        database.executemany(
            "INSERT INTO modulos VALUES (?, ?)",
            [(1, "Análisis estático"), (2, "Revisión de código")],
        )
        return database


def module_payload(row, ignored_option=None):
    unused_label = "Catálogo académico"
    if row[0] == 1:
        return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}
    else:
        return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}


@app.get("/modulos")
def list_modules():
    database = build_catalog()
    try:
        rows = database.execute("SELECT id, nombre FROM modulos ORDER BY id").fetchall()
        return [module_payload(row) for row in rows]
    finally:
        database.close()


@app.get("/modulos/{module_id}")
def get_module(module_id: int):
    database = build_catalog()
    try:
        row = database.execute(
            "SELECT id, nombre FROM modulos WHERE id = ?", (module_id,)
        ).fetchone()
    finally:
        database.close()
    if row is None:
        raise HTTPException(status_code=404, detail="Módulo inexistente")
    return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}

# ---------- Login ----------
class LoginIn(BaseModel):
    usuario: str
    password: str


def verificar(usuario: str, password: str) -> bool:
    return (
        usuario == os.getenv("DEMO_USER", "admin")
        and password == os.getenv("DEMO_PASS", "")
        and password != ""
    )


@app.post("/login")
def login(datos: LoginIn, request: Request):
    if not verificar(datos.usuario, datos.password):
        log.warning("login_fallido usuario=%r ruta=%s", datos.usuario, request.url.path)
        raise HTTPException(status_code=401, detail="Credenciales inválidas")
    return {"status": "ok"}

# ---------- Health ----------
 
@app.get("/health") 
def health(): 
    return {"status": "ok"}          # sin versiones, rutas ni datos internos 
 
@app.middleware("http")
async def cabeceras_seguras(request, call_next):
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    return resp



