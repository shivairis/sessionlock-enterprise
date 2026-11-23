"""Independent reference app #2 for the Session Risk API.

No imports from sessionlock. Server-to-server only.
"""
from __future__ import annotations

import os, secrets
from pathlib import Path
import httpx
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

BASE = Path(__file__).resolve().parent
app = FastAPI(title="Reference Checkout")
tpl = Jinja2Templates(directory=str(BASE / "templates"))
SESSIONLOCK_URL = os.environ.get("SESSIONLOCK_URL", "http://127.0.0.1:8001")
SESSIONLOCK_KEY = os.environ.get("SESSIONLOCK_KEY", "")
SESSIONS: dict[str, dict] = {}
COOKIE = "rc_ref"


def ctx(request: Request, state: dict) -> dict:
    return {
        "ip": request.client.host if request.client else "127.0.0.1",
        "device": state["device"],
        "user_agent": request.headers.get("user-agent", ""),
        "typing_ms": 110,
        "requests_per_minute": 8,
        "failed_auth_attempts": 0,
    }


async def call(path: str, ref: str, payload: dict):
    if not SESSIONLOCK_KEY:
        return 503, {"error": "missing_key"}
    headers = {"Authorization": f"Bearer {SESSIONLOCK_KEY}", "X-Session-Reference": ref}
    try:
        async with httpx.AsyncClient(timeout=5.0) as c:
            r = await c.post(SESSIONLOCK_URL + path, json=payload, headers=headers)
        return r.status_code, (r.json() if r.headers.get("content-type", "").startswith("application/json") else {"error": "non_json"})
    except httpx.HTTPError as e:
        return 503, {"error": e.__class__.__name__}


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    ref = request.cookies.get(COOKIE)
    state = SESSIONS.get(ref) if ref else None
    return tpl.TemplateResponse(request, "home.html", {"state": state})


@app.post("/login")
async def login(request: Request, email: str = Form(...)):
    ref = secrets.token_hex(16)
    state = {"ref": ref, "email": email, "device": "checkout-" + secrets.token_hex(4)}
    status, _ = await call("/api/integrations/v1/baseline", ref, ctx(request, state))
    if status != 201:
        return tpl.TemplateResponse(request, "home.html", {"state": None, "error": "Security service unavailable. Sign-in failed closed."}, status_code=503)
    SESSIONS[ref] = state
    r = RedirectResponse("/account", 303)
    r.set_cookie(COOKIE, ref, httponly=True, samesite="lax")
    return r


@app.get("/account", response_class=HTMLResponse)
async def account(request: Request):
    ref = request.cookies.get(COOKIE)
    state = SESSIONS.get(ref) if ref else None
    if not state:
        return RedirectResponse("/", 303)
    status, body = await call("/api/integrations/v1/check", ref, ctx(request, state))
    decision = body.get("decision", {})
    st = decision.get("state") or {200: "active", 401: "revoked", 403: "restricted", 423: "paused"}.get(status, "unknown")
    if st == "active":
        return tpl.TemplateResponse(request, "account.html", {"state": state})
    if st in {"challenged", "restricted"}:
        return tpl.TemplateResponse(request, "verify.html", {"state": state})
    if st == "paused":
        return tpl.TemplateResponse(request, "paused.html", {"state": state})
    SESSIONS.pop(ref, None)
    r = RedirectResponse("/", 303)
    r.delete_cookie(COOKIE)
    return r


@app.post("/recover")
async def recover(request: Request):
    ref = request.cookies.get(COOKIE)
    state = SESSIONS.get(ref) if ref else None
    if not state:
        return RedirectResponse("/", 303)
    replacement = secrets.token_hex(16)
    status, _ = await call("/api/integrations/v1/recover", ref, {**ctx(request, state), "replacement": replacement})
    if status == 201:
        SESSIONS.pop(ref, None)
        state["ref"] = replacement
        SESSIONS[replacement] = state
        r = RedirectResponse("/account", 303)
        r.set_cookie(COOKIE, replacement, httponly=True, samesite="lax")
        return r
    SESSIONS.pop(ref, None)
    r = RedirectResponse("/", 303)
    r.delete_cookie(COOKIE)
    return r
