import os
import secrets
import pyotp
import qrcode
import io
import base64
from datetime import datetime, timedelta
from typing import Optional
from passlib.context import CryptContext
from jose import jwt, JWTError
from sqlalchemy.orm import Session

from app.models import User, Session as UserSession

SECRET_KEY = os.getenv("DEMO_APP_SECRET", secrets.token_urlsafe(32))
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24 * 7  # 7 days

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return pwd_context.verify(plain_password, hashed_password)
    except (ValueError, TypeError):
        return False


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> Optional[dict]:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError:
        return None


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def get_totp_uri(secret: str, email: str, issuer: str = "SessionLock Demo") -> str:
    return pyotp.totp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def generate_qr_code(uri: str) -> str:
    qr = qrcode.QRCode(version=1, box_size=10, border=4)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode()


def verify_totp(secret: str, code: str, valid_window: int = 1) -> bool:
    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=valid_window)


def create_session_token() -> str:
    return secrets.token_urlsafe(32)


def create_device_fingerprint(ip: str, user_agent: str) -> str:
    import hashlib
    data = f"{ip}:{user_agent}"
    return hashlib.sha256(data.encode()).hexdigest()[:64]

def allow_signin_attempt(db: Session, account: str, address: str) -> bool:
    """Limit submissions per normalized account and source across worker processes."""
    from hashlib import sha256
    from time import time

    from sqlalchemy.dialects.postgresql import insert as postgres_insert
    from sqlalchemy.dialects.sqlite import insert as sqlite_insert

    from app.models import SignInWindow

    window = int(time()) // 300
    insert = postgres_insert if db.bind.dialect.name == "postgresql" else sqlite_insert
    keys = sorted((("account:" + account, 12), ("address:" + address, 45)))
    permitted = True
    for value, maximum in keys:
        key = sha256(value.encode()).hexdigest()
        statement = insert(SignInWindow).values(scope=key, window=window, attempts=1)
        update = statement.on_conflict_do_update(
            index_elements=[SignInWindow.scope, SignInWindow.window],
            set_={"attempts": SignInWindow.attempts + 1},
            where=SignInWindow.attempts < maximum,
        )
        if db.execute(update).rowcount != 1:
            permitted = False
    db.query(SignInWindow).filter(SignInWindow.window < window - 288).delete(synchronize_session=False)
    db.commit()
    return permitted


def claim_totp(db: Session, user: User, code: str) -> bool:
    """Verify an authenticator code and reserve its time step when replay protection is enabled."""
    from hmac import compare_digest
    from time import time

    from sqlalchemy.dialects.postgresql import insert as postgres_insert
    from sqlalchemy.dialects.sqlite import insert as sqlite_insert

    from app.models import AuthenticatorUse

    secret = user.totp_secret
    if not secret or not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
        return False
    totp = pyotp.TOTP(secret)
    current = int(time()) // totp.interval
    accepted = next((step for step in (current, current - 1, current + 1)
                     if compare_digest(totp.generate_otp(step), code)), None)
    if accepted is None:
        return False
    if os.getenv("SESSIONLOCK_OTP_REPLAY_PROTECTION") != "1" and os.getenv("SESSIONLOCK_REQUIRE_HTTPS") != "1":
        return True
    insert = postgres_insert if db.bind.dialect.name == "postgresql" else sqlite_insert
    statement = insert(AuthenticatorUse).values(user_id=user.id, counter=accepted)
    update = statement.on_conflict_do_update(
        index_elements=[AuthenticatorUse.user_id], set_={"counter": accepted},
        where=AuthenticatorUse.counter < accepted,
    )
    return db.execute(update).rowcount == 1
