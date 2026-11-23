"""Local example of an organization website enforcing SessionLock server responses."""

import html
import os
import secrets
from time import monotonic

import httpx
import pyotp
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

PORTAL_ORIGIN = "http://localhost:8010"
ENGINE = os.getenv("SESSIONLOCK_URL", "http://localhost:8001")
KEY = os.environ["SESSIONLOCK_WEBSITE_KEY"]
PASSWORD = os.environ["SESSIONLOCK_PORTAL_PASSWORD"]
TOTP = pyotp.TOTP(os.environ["SESSIONLOCK_PORTAL_TOTP"])
COOKIE = "sessionlock_example_portal"
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

# This local example uses synthetic telemetry and in-memory sessions.
# In an organization application, derive signals after authenticating the request
# and store the opaque SessionLock reference in your own server-side session.
PROFILES = {
    "Office": {"ip": "8.8.8.8", "device": "portal-workstation", "typing_ms": 100},
    "IP change": {"ip": "8.8.4.4", "device": "portal-workstation", "typing_ms": 100},
    "Network relocation": {"ip": "81.2.69.142", "device": "portal-workstation", "typing_ms": 100},
    "Multiple changes": {"ip": "8.8.4.4", "device": "unfamiliar-device", "typing_ms": 200},
}
sessions = {}


def gate(operation, reference, signals):
    try:
        with httpx.Client(timeout=3, follow_redirects=False) as client:
            reply = client.post(ENGINE + "/api/integrations/v1/" + operation, json=signals,
                                headers={"Authorization": "Bearer " + KEY, "X-Session-Reference": reference})
            payload = reply.json()
    except (httpx.RequestError, ValueError):
        raise HTTPException(503, "SessionLock is unavailable. Protected access is closed.")
    if payload.get("state") is None:
        raise HTTPException(503, "SessionLock could not verify this request. Protected access is closed.")
    return reply.status_code, payload


def page(body, status=200):
    return HTMLResponse(f"""<!doctype html><html lang="en"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1"><title>Northstar Employee Portal</title>
    <style>*{{box-sizing:border-box}}body{{background:#f7f5ef;color:#242018;font:16px system-ui;margin:0;padding:8vh 18px}}
    main{{max-width:650px;margin:auto;background:#fffefa;border:1px solid #e3d9c6;border-radius:20px;padding:clamp(18px,5vw,48px)}}
    h1{{font-size:clamp(24px,6vw,42px);margin:10px 0}}p{{line-height:1.5}}label{{display:block;margin:18px 0}}
    input,select,button{{font:inherit;padding:10px;border-radius:8px;margin-top:5px;max-width:100%}}button{{cursor:pointer;background:#ddba63;border:1px solid #b88e34;color:#251900}}
    a{{color:#755007}}small{{color:#655d4e}}code{{overflow-wrap:anywhere}}section{{border-top:1px solid #e3d9c6;margin-top:20px}}</style>
    <main><small>NORTHSTAR GROUP · EMPLOYEE PORTAL</small><h1>Employee access</h1>{body}</main></html>""", status_code=status,
                        headers={"Cache-Control": "no-store"})


def portal_session(request):
    token = request.cookies.get(COOKIE, "")
    session = sessions.get(token)
    if not session or session["expires"] <= monotonic():
        sessions.pop(token, None)
        raise HTTPException(303, headers={"Location": "/"})
    return token, session


def verify_origin(request):
    if request.headers.get("origin") not in (None, PORTAL_ORIGIN):
        raise HTTPException(403, "Cross-site request blocked")


def set_portal_cookie(response, token, max_age):
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", max_age=max_age)
    return response


@app.get("/")
def home(request: Request):
    try:
        _, session = portal_session(request)
    except HTTPException:
        return page("""<p>Sign in to capture your SessionLock baseline.</p>
          <form method="post" action="/login"><label>Demo password<br><input name="password" type="password"
          autocomplete="current-password" required></label><button>Sign in</button></form>""")
    choices = "".join(
        f"<option{' selected' if profile == session['profile'] else ''}>{profile}</option>"
        for profile in PROFILES
    )
    return page(f"""<p>Choose a synthetic network condition to send a request to the employee resource.
        SessionLock evaluates the request and publishes evidence in the organization console.</p>
        <form method="post" action="/resource"><label>Network signal profile<br><select name="profile">{choices}</select></label>
        <button>Request protected resource</button></form><form method="post" action="/logout"><button>Sign out</button></form>
        <section><p><a href="{html.escape(ENGINE, quote=True)}/websites">Open organization console ↗</a></p></section>""")


@app.post("/login")
def sign_in(request: Request, password: str = Form(max_length=255)):
    verify_origin(request)
    if not secrets.compare_digest(password.encode(), PASSWORD.encode()):
        return page('<p>Invalid password. <a href="/">Try again</a></p>', 401)
    reference = secrets.token_urlsafe(32)
    status, _ = gate("baseline", reference, PROFILES["Office"])
    if status != 201:
        raise HTTPException(503, "Baseline capture failed")
    token = secrets.token_urlsafe(32)
    sessions.pop(request.cookies.get(COOKIE, ""), None)
    sessions[token] = {"reference": reference, "expires": monotonic() + 3600, "profile": "Office"}
    return set_portal_cookie(RedirectResponse("/", 303), token, 3600)


@app.post("/resource")
def resource(request: Request, profile: str = Form(...)):
    verify_origin(request)
    token, session = portal_session(request)
    if profile not in PROFILES:
        raise HTTPException(422, "Unknown profile")
    status, result = gate("check", session["reference"], PROFILES[profile])
    if status == 200 and result["state"] == "active":
        return page('<p>Access granted. Example protected resource: current employee benefits packet.</p><a href="/">Back to portal</a>')
    if status == 423 and result["state"] == "held":
        session.pop("pending", None)
        return page('<p>HTTP 423 · An administrator placed this session on hold. '
                    'Request the resource again after the hold is released.</p><a href="/">Back to portal</a>', 423)
    if status in {403, 423} and result["state"] in {"challenged", "paused", "restricted"}:
        if not result["decision"].get("restriction_retained") or not session.get("pending"):
            session["pending"] = profile
        return page(f"""<p>HTTP {status} · Verification required.</p><form method="post" action="/verify">
          <label>Current password<br><input name="password" type="password" required></label>
          <label>Authenticator code<br><input name="code" inputmode="numeric" maxlength="6" required></label>
          <button>Verify and start a new session</button></form><p><a href="/">Back to portal</a></p>""", status)
    sessions.pop(token, None)
    return page('<p>Protected access blocked. <a href="/">Return to sign-in</a></p>', status)


@app.post("/verify")
def verify(request: Request, password: str = Form(max_length=255), code: str = Form(max_length=6)):
    verify_origin(request)
    token, session = portal_session(request)
    if not session.get("pending") or not secrets.compare_digest(password.encode(), PASSWORD.encode()) or not TOTP.verify(code):
        raise HTTPException(403, "Verification failed")
    replacement = secrets.token_urlsafe(32)
    status, _ = gate("recover", session["reference"], {**PROFILES[session["pending"]], "replacement": replacement})
    if status != 201:
        raise HTTPException(403, "Recovery failed")
    sessions.pop(token, None)
    new_token = secrets.token_urlsafe(32)
    sessions[new_token] = {"reference": replacement, "expires": session["expires"], "profile": session["pending"]}
    return set_portal_cookie(RedirectResponse("/", 303), new_token, max(1, int(session["expires"] - monotonic())))


@app.post("/logout")
def sign_out(request: Request):
    verify_origin(request)
    sessions.pop(request.cookies.get(COOKIE, ""), None)
    response = RedirectResponse("/", 303)
    response.delete_cookie(COOKIE)
    return response
