"""Show a local demo user's authenticator setup without changing their account."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo_app'))
from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / "demo_app" / ".env")
from app.database import SessionLocal
from app.models import User
from app.security import get_totp_uri
import pyotp
if len(sys.argv) != 2:
    raise SystemExit('Usage: python scripts/demo_totp.py admin@demo.com')
with SessionLocal() as db:
    user = db.query(User).filter(User.email == sys.argv[1]).first()
    if not user or not user.totp_secret:
        raise SystemExit('No configured authenticator for this account.')
    print('Current code:', pyotp.TOTP(user.totp_secret).now())
    print('Authenticator setup (keep private):', get_totp_uri(user.totp_secret, user.email))
