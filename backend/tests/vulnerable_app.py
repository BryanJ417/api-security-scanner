"""Deliberately vulnerable API for testing the scanner. Never expose it to a network.

Run from backend/:  uvicorn tests.vulnerable_app:app --host 127.0.0.1 --port 8001
"""
import sqlite3
import traceback

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse

app = FastAPI()
db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE users (id INTEGER, name TEXT)")
db.executemany("INSERT INTO users VALUES (?, ?)", [(1, "alice"), (2, "bob"), (3, "carol")])

profiles = {
    1: {"id": 1, "name": "alice", "role": "user"},
    2: {"id": 2, "name": "bob", "role": "user"},
}


@app.exception_handler(Exception)
async def show_traceback(request: Request, exc: Exception):
    return PlainTextResponse("".join(traceback.format_exception(exc)), status_code=500)


@app.get("/api/users")
async def list_users():
    return list(profiles.values())


@app.get("/api/users/{user_id}")
async def get_user(user_id: str):  # no authentication; int() raises on bad input
    if int(user_id) not in profiles:
        raise HTTPException(404, "User not found")
    return profiles[int(user_id)]


@app.patch("/api/users/{user_id}")
async def update_user(user_id: int, changes: dict):  # stores any field
    profiles[user_id].update(changes)
    return profiles[user_id]


@app.get("/api/search")
async def search(q: str = ""):  # SQL built by string concatenation
    try:
        rows = db.execute(f"SELECT id, name FROM users WHERE name = '{q}'").fetchall()
    except sqlite3.Error as exc:
        return JSONResponse({"detail": str(exc)}, status_code=500)
    return {"results": rows}


@app.get("/api/admin")
async def admin():  # open to everyone
    return {"users": 3, "secret_setting": "on"}


@app.get("/api/profile")
async def profile(authorization: str = Header(None)):  # any token is accepted
    if not authorization:
        raise HTTPException(401, "Not authenticated")
    return profiles[1]
