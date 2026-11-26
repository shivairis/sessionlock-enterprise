"""Real HTTP/process restart proof using an isolated SQLite database and secrets."""

import os
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pyotp

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "demo_app"))


def test_connected_enforcement_survives_real_server_restart(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    database = tmp_path / "restart-proof.db"
    secret = secrets.token_urlsafe(32)
    monkeypatch.setenv("DEMO_APP_SECRET", secret)
    environment = {**os.environ, "DEMO_DB_URL": "sqlite:///" + str(database),
                   "DEMO_APP_SECRET": secret, "SESSIONLOCK_API_KEY": secrets.token_urlsafe(32),
                   "SESSIONLOCK_API_URL": "http://127.0.0.1:9",
                   "SESSIONLOCK_AUDIT_CHECKPOINT_DIR": str(tmp_path / "checkpoints"),
                   "SESSIONLOCK_REQUIRE_HTTPS": "0", "SESSIONLOCK_OTP_REPLAY_PROTECTION": "0",
                   "PYTHONPATH": os.pathsep.join((str(root / "demo_app"), str(root))),
                   "SESSIONLOCK_NETWORK_INVENTORY": '{"192.0.2.0/24":{"country":"IN","asn":"AS64496"}}'}
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    passkey_origin = f"http://localhost:{port}"
    environment.update(WEBAUTHN_ORIGIN=passkey_origin, WEBAUTHN_RP_ID="localhost")
    process = None
    log = (tmp_path / "server.log").open("w")

    def stop():
        nonlocal process
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            process = None

    def start():
        nonlocal process
        process = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
                                    "--port", str(port), "--no-proxy-headers"], cwd=root / "demo_app",
                                   env=environment, stdout=log, stderr=subprocess.STDOUT)
        for _ in range(100):
            if process.poll() is not None:
                raise AssertionError("Isolated server exited; inspect the temporary server log")
            try:
                if httpx.get(origin + "/login", timeout=.5).status_code == 200:
                    return
            except httpx.RequestError:
                pass
            time.sleep(.1)
        raise AssertionError("Isolated server did not start")

    try:
        start()
        from app.secret_storage import open_authenticator

        with sqlite3.connect(database) as db:
            sealed = db.execute("SELECT totp_secret FROM users WHERE email='admin@demo.com'").fetchone()[0]
        code = pyotp.TOTP(open_authenticator(sealed)).now()
        from tests.test_passkeys import Authenticator

        authenticator = Authenticator()
        with sqlite3.connect(database) as db:
            user_id = db.execute("SELECT id FROM users WHERE email='admin@demo.com'").fetchone()[0]
        with httpx.Client(base_url=passkey_origin, timeout=5, trust_env=False) as passkey_client:
            assert passkey_client.post('/login', data={'email': 'admin@demo.com', 'password': 'admin123',
                                                       'totp_code': code}).status_code == 302
            options = passkey_client.post('/api/passkeys/register/options',
                                          json={'code': code, 'name': 'Restart verification'})
            assert options.status_code == 200, options.text
            assert passkey_client.post('/api/passkeys/register/verify', json=authenticator.register(
                options.json(), origin=passkey_origin)).status_code == 200
            passkey_client.get('/logout')
        with httpx.Client(base_url=origin, timeout=5) as client:
            assert client.post("/login", data={"email": "admin@demo.com", "password": "admin123",
                                               "totp_code": code}).status_code == 302
            registered = client.post("/websites", data={"name": "Restart verification", "origin": "https://review.example.test"})
            assert registered.status_code == 200
            key = re.search(r'value="(slw_[A-Za-z0-9_-]+)"', registered.text)[1]
            reference = secrets.token_urlsafe(32)
            headers = {"Authorization": "Bearer " + key, "X-Session-Reference": reference}
            baseline = {"ip": "192.0.2.10", "device": "restart-test-device", "user_agent": "Original browser"}
            api = "/api/integrations/v1/"
            assert client.post(api + "baseline", headers=headers, json=baseline).status_code == 201
            changed = {**baseline, "ip": "192.0.2.80"}
            assert client.post(api + "check", headers=headers, json=changed).json()["state"] == "challenged"
            stop()
            start()
            retained = client.post(api + "check", headers=headers, json=baseline)
            assert retained.status_code == 403 and retained.json()["state"] == "challenged"
            # The integration server represents completed upstream verification at this boundary.
            replacement = secrets.token_urlsafe(32)
            assert client.post(api + "recover", headers=headers,
                               json={**changed, "replacement": replacement}).status_code == 201
            assert client.post(api + "check", headers=headers, json=baseline).status_code == 401
            successor = {**headers, "X-Session-Reference": replacement}
            assert client.post(api + "check", headers=successor, json=changed).status_code == 200
            assert "VALID" in client.get("/audit").text
        with httpx.Client(base_url=passkey_origin, timeout=5, trust_env=False) as passkey_client:
            options = passkey_client.post('/api/passkeys/authenticate/options', json={'email': 'admin@demo.com'})
            assert options.status_code == 200, options.text
            verified = passkey_client.post('/api/passkeys/authenticate/verify', json=authenticator.authenticate(
                options.json(), user_id, origin=passkey_origin))
            assert verified.status_code == 200, verified.text
            assert passkey_client.get('/dashboard').status_code == 200
            passkey_client.get('/logout')
            fresh_code = pyotp.TOTP(open_authenticator(sealed)).now()
            assert passkey_client.post('/login', data={'email': 'admin@demo.com', 'password': 'admin123',
                                                       'totp_code': fresh_code}).status_code == 302
        with sqlite3.connect(database) as db:
            assert db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
    finally:
        stop()
        log.close()
