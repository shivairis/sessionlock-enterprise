"""Explicit local credential reset. Backs up SQLite before rotating seeded demo accounts."""
from pathlib import Path
import sys,sqlite3,secrets,html,datetime
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'demo_app'))
from dotenv import load_dotenv
load_dotenv(ROOT/'demo_app/.env')
from app.database import SessionLocal,init_db,engine
from app.models import AuthenticatorUse, User,Session as UserSession
from app.security import get_password_hash,generate_totp_secret,get_totp_uri,generate_qr_code
from sqlalchemy.engine import make_url
if len(sys.argv)!=2:raise SystemExit('Usage: python scripts/reset_demo_access.py OUTPUT_DIRECTORY')
output=Path(sys.argv[1]);output.mkdir(parents=True,exist_ok=True)
url=make_url(str(engine.url));path=url.database
if url.get_backend_name()!='sqlite':raise SystemExit('This reset helper requires the local SQLite database')
backup=ROOT/'work'/('access-backup-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S')+'.db')
with sqlite3.connect(path) as source,sqlite3.connect(backup) as target:source.backup(target)
init_db();cards=[]
with SessionLocal() as db:
 for role in ['admin','analyst','auditor','operator']:
  user=db.query(User).filter(User.email==role+'@demo.com').one()
  password='SL!'+secrets.token_urlsafe(13)
  db.query(AuthenticatorUse).filter_by(user_id=user.id).delete()
  user.hashed_password=get_password_hash(password);user.totp_secret=generate_totp_secret();user.totp_enabled=True;user.is_active=True
  db.query(UserSession).filter(UserSession.user_id==user.id,UserSession.status=='active').update({'status':'revoked','revoked_reason':'credential_rotation','revoked_at':datetime.datetime.utcnow()})
  uri=get_totp_uri(user.totp_secret,user.email)
  cards.append(f'<section><h2>{role.title()}</h2><p>{user.email}</p><p>Password: <code>{html.escape(password)}</code></p><img alt="Authenticator enrollment" src="data:image/png;base64,{generate_qr_code(uri)}"><p>Manual setup key: <code>{user.totp_secret}</code></p><a href="{html.escape(uri)}">Open authenticator enrollment</a></section>')
 db.commit()
file=output/'private-access-pack.html'
file.write_text('<!doctype html><html><meta name="viewport" content="width=device-width,initial-scale=1"><title>Private SessionLock enrollment</title><style>body{font:15px system-ui;background:#edf5f5;color:#163449;margin:40px auto;max-width:1000px;padding:20px}main{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:20px}section{padding:25px;background:white;border:1px solid #ccdede;border-radius:12px}img{width:230px;max-width:100%}code{overflow-wrap:anywhere}h1{font-size:28px}</style><h1>Private SessionLock access pack</h1><p>Passwords and authenticator keys were rotated. Old codes and sessions no longer work. Import each QR code into your authenticator, then sign in using the current six-digit code. Keep this file private.</p><main>'+''.join(cards)+'</main><p>Current-code helper: run .venv/bin/python scripts/demo_totp.py admin@demo.com from the project directory.</p></html>')
file.chmod(0o600)
print('Rotated four seeded demo accounts. Enrollment saved to',file)
print('Database backup:',backup)
