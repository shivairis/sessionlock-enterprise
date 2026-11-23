"""Idempotent, explicitly synthetic showcase records. Never deletes user records."""
from pathlib import Path
import sys,uuid,secrets
from datetime import datetime,timedelta
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'demo_app'))
from dotenv import load_dotenv
load_dotenv(ROOT/'demo_app/.env')
from app.secret_storage import session_digest
from app.database import SessionLocal,init_db
from app.models import User,Session,Incident
init_db()
with SessionLocal() as db:
 admin=db.query(User).filter(User.email=='admin@demo.com').one()
 if db.query(Session).filter(Session.user_agent.like('SIMULATED%')).first():raise SystemExit('Showcase already exists')
 for index,score in enumerate([8,12,19,36,49,67,82,93]):
  db.add(Session(id=str(uuid.uuid4()),user_id=admin.id,tenant_id=admin.tenant_id,session_token=session_digest(secrets.token_urlsafe(40)),ip_address=f'192.0.2.{index+10}',user_agent=f'SIMULATED / Security training scenario {index+1}',risk_score=score,status='active',created_at=datetime.utcnow()-timedelta(hours=index+1),last_activity=datetime.utcnow()-timedelta(minutes=index*7),expires_at=datetime.utcnow()+timedelta(days=1)))
 for title,severity,status in [('SIMULATED · Unusual network and device change','high','investigating'),('SIMULATED · Repeated authentication failures','critical','open'),('SIMULATED · Behavioral deviation review','medium','contained')]:
  db.add(Incident(id=str(uuid.uuid4()),tenant_id=admin.tenant_id,title=title,severity=severity,status=status,assignee='Security operations',notes='Synthetic showcase case. No real attack or detection is claimed.'))
 db.commit()
print('Added 8 simulated sessions and 3 simulated incident cases.')
