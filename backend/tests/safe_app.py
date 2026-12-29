"""The same kind of API done properly. The scanner should report nothing here."""
import sqlite3
from collections import Counter

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

TOKEN = "alice-test-token"


def create_app() -> FastAPI:
    app = FastAPI()
    hits = Counter()
    alice = {"id": 1, "name": "alice", "role": "user"}
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE items (name TEXT)")

    @app.middleware("http")
    async def rate_limit(request: Request, call_next):
        hits[request.url.path] += 1
        if hits[request.url.path] > 30:
            return JSONResponse({"detail": "Too many requests"}, status_code=429)
        return await call_next(request)

    def current_user(authorization: str = Header(None)):
        if authorization != f"Bearer {TOKEN}":
            raise HTTPException(401, "Not authenticated")
        return alice

    @app.get("/api/users/{user_id}")
    async def get_user(user_id: int, user=Depends(current_user)):
        if user_id != user["id"]:
            raise HTTPException(403, "Permission denied")
        return user

    @app.patch("/api/users/{user_id}")
    async def update_user(user_id: int, changes: dict, user=Depends(current_user)):
        if user_id != user["id"]:
            raise HTTPException(403, "Permission denied")
        if "name" in changes:
            user["name"] = changes["name"]
        # Echoes the request back, but stores only the name.
        return {**user, **changes}

    @app.get("/api/profile")
    async def profile(user=Depends(current_user)):
        return user

    @app.get("/api/admin")
    async def admin(user=Depends(current_user)):
        raise HTTPException(403, "Permission denied")

    @app.get("/api/search")
    async def search(q: str = ""):
        rows = db.execute("SELECT name FROM items WHERE name = ?", (q,)).fetchall()
        return {"query": q, "results": rows}

    return app
