import time
import uuid
from typing import Optional

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

app = FastAPI()

sessions: dict = {}

VALID_CREDENTIALS = {"username": "alice", "password": "secret123"}


def create_session() -> str:
    sid = str(uuid.uuid4())
    sessions[sid] = {"authenticated": False, "user": None, "created_at": time.time()}
    return sid


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/session")
def get_session(response: Response, request: Request):
    sid = request.cookies.get("session_id")
    if sid is None or sid not in sessions:
        sid = create_session()
        response.set_cookie("session_id", sid, httponly=True, samesite="lax")
    return {"session_id": sid}


@app.post("/login/vulnerable")
async def login_vulnerable(request: Request, response: Response):
    """Vulnerable: accepts an attacker-supplied session ID and does not regenerate it on login."""
    sid = request.cookies.get("session_id")
    if sid is None or sid not in sessions:
        sid = create_session()
        response.set_cookie("session_id", sid, httponly=True, samesite="lax")

    body = await request.json()
    if (
        body.get("username") == VALID_CREDENTIALS["username"]
        and body.get("password") == VALID_CREDENTIALS["password"]
    ):
        sessions[sid]["authenticated"] = True
        sessions[sid]["user"] = body["username"]
        # VULNERABLE: no new session ID — pre-auth ID is now a privileged session
        return {"success": True, "message": "Logged in", "session_id": sid}
    return JSONResponse(status_code=401, content={"success": False, "message": "Invalid credentials"})


@app.post("/login/safe")
async def login_safe(request: Request, response: Response):
    """Safe: always issues a fresh session ID after successful authentication."""
    old_sid = request.cookies.get("session_id")

    body = await request.json()
    if (
        body.get("username") == VALID_CREDENTIALS["username"]
        and body.get("password") == VALID_CREDENTIALS["password"]
    ):
        # Invalidate old session so it can no longer be used
        if old_sid and old_sid in sessions:
            del sessions[old_sid]

        new_sid = create_session()
        sessions[new_sid]["authenticated"] = True
        sessions[new_sid]["user"] = body["username"]

        response.set_cookie("session_id", new_sid, httponly=True, samesite="strict")
        return {"success": True, "message": "Logged in", "session_id": new_sid}
    return JSONResponse(status_code=401, content={"success": False, "message": "Invalid credentials"})


@app.get("/profile")
def profile(request: Request):
    sid = request.cookies.get("session_id")
    if sid and sid in sessions and sessions[sid]["authenticated"]:
        return {"user": sessions[sid]["user"], "authenticated": True}
    return JSONResponse(status_code=401, content={"authenticated": False})


def start(port: int = 3000):
    import threading
    import urllib.request

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    for _ in range(30):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health")
            return server
        except Exception:
            time.sleep(0.2)
    raise RuntimeError(f"Server did not start on port {port}")


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=3000)
