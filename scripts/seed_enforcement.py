"""Precompute presentation evidence in the local demo tenant."""
import sys
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "demo_app"))
load_dotenv(ROOT / "demo_app/.env")

from app.database import SessionLocal, init_db
from app.main import app
from app.enforcement_routes import record_probe, record_replay, create_replay_incident
from app.enforcement import SCENARIOS
from app.models import EnforcementReplay, Incident, User

init_db()
with SessionLocal() as db:
    owner = db.query(User).filter_by(email="admin@demo.com").one()
    for scenario in SCENARIOS:
        run = db.query(EnforcementReplay).filter_by(tenant_id=owner.tenant_id, scenario=scenario).order_by(EnforcementReplay.created_at.desc()).first()
        if run is None or (run.evidence or {}).get("engine") != 2:
            run = record_replay(db, owner, scenario)
            outcome = record_probe(db, owner, run)
            print(f"{scenario:10} {run.status:10} HTTP {outcome['http_status']}")
        if scenario == "hijack" and not db.query(Incident).filter_by(tenant_id=owner.tenant_id, notes="Synthetic replay " + run.id).first():
            create_replay_incident(run.id, owner, db)
