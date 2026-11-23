"""Storage format for authenticator seeds and bearer session lookups."""

import os
from base64 import urlsafe_b64encode
from hashlib import sha256
from pathlib import Path

from cryptography.fernet import Fernet
from dotenv import dotenv_values
from sqlalchemy import Text
from sqlalchemy.types import TypeDecorator

SEALED = "sealed:v1:"
HASHED = "sha256:"
ENV_FILE = Path(__file__).resolve().parents[1] / ".env"


def storage_key(purpose):
    secret = os.environ.get("DEMO_APP_SECRET") or dotenv_values(ENV_FILE).get("DEMO_APP_SECRET")
    if not secret:
        raise RuntimeError("Set a stable DEMO_APP_SECRET before storing protected records")
    return sha256(("sessionlock:" + purpose + ":v1:" + secret).encode()).digest()


def authenticator_cipher():
    return Fernet(urlsafe_b64encode(storage_key("totp")))


def seal_authenticator(value: str) -> str:
    return SEALED + authenticator_cipher().encrypt(value.encode()).decode()


def open_authenticator(value: str | None) -> str | None:
    if value and value.startswith(SEALED):
        return authenticator_cipher().decrypt(value[len(SEALED):].encode()).decode()
    return value


def session_digest(token: str) -> str:
    return HASHED + sha256(token.encode()).hexdigest()


class AuthenticatorSecret(TypeDecorator):
    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return seal_authenticator(value) if value else value

    def process_result_value(self, value, dialect):
        return open_authenticator(value)
