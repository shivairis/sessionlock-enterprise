import os
import uuid
from datetime import datetime, timedelta
from contextlib import contextmanager
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.pool import StaticPool

from app.models import Base, User, Tenant, Session as UserSession, Role

from app.deployment import database_url

url = database_url()
DATABASE_URL = url.render_as_string(hide_password=False)
is_sqlite = url.get_backend_name() == "sqlite"
engine = create_engine(
    url,
    connect_args={"check_same_thread": False} if is_sqlite else {},
    poolclass=StaticPool if is_sqlite and url.database in {None, "", ":memory:"} else None,
    pool_pre_ping=not is_sqlite,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db():
    Base.metadata.create_all(bind=engine)
    migrate_private_credentials()
    migrate_connected_websites()
    seed_demo_data()
    bootstrap_integration_site()


def bootstrap_integration_site():
    """Provision the server-to-server integration site from the environment.

    Render's free plan has an ephemeral filesystem, so the demo database (and
    the one-time integration key registered through the console UI) disappears
    on every deploy or restart. This keeps the configured application usable by
    recreating its registration from environment variables on each startup.
    """
    key = os.getenv("SESSIONLOCK_INTEGRATION_KEY", "").strip()
    origin = os.getenv("SESSIONLOCK_INTEGRATION_ORIGIN", "").strip()
    if not key.startswith("slw_") or not origin:
        return

    from app.models import ConnectedWebsite
    from app.website_security import digest

    name = (os.getenv("SESSIONLOCK_INTEGRATION_NAME", "Meridian Portal").strip() or "Meridian Portal")[:100]
    hint = key[:12] + "…" + key[-4:]
    db = SessionLocal()
    try:
        site = db.query(ConnectedWebsite).filter_by(key_digest=digest(key)).first()
        if site is not None:
            # An existing key may belong to a user-created workspace. Startup
            # must not move that website (and its sessions) into the demo tenant.
            if site.origin != origin:
                raise ValueError("Configured integration origin differs from the registered website")
            return
        slug = os.getenv("SESSIONLOCK_INTEGRATION_TENANT", "demo-corp").strip()
        tenant = db.query(Tenant).filter(Tenant.slug == slug).first()
        if tenant is None:
            return
        site = db.query(ConnectedWebsite).filter_by(tenant_id=tenant.id, origin=origin).first()
        if site is None:
            site = ConnectedWebsite(id=str(uuid.uuid4()), tenant_id=tenant.id, name=name,
                                    origin=origin, key_digest=digest(key), key_hint=hint,
                                    sandbox=False)
            db.add(site)
        else:
            site.tenant_id = tenant.id
            site.name = name
            site.origin = origin
            site.key_digest = digest(key)
            site.key_hint = hint
            site.sandbox = False
        db.commit()
    except Exception as error:
        db.rollback()
        print(f"Integration site bootstrap skipped: {error}")
    finally:
        db.close()


def migrate_connected_websites():
    """Add display-only integration hints to pre-existing website tables."""
    with engine.begin() as connection:
        columns = {column["name"] for column in inspect(connection).get_columns("connected_websites")}
        if "key_hint" not in columns:
            connection.execute(text("ALTER TABLE connected_websites ADD COLUMN key_hint VARCHAR(24)"))


def migrate_private_credentials():
    from app.secret_storage import HASHED, SEALED, seal_authenticator, session_digest

    with engine.begin() as connection:
        if url.get_backend_name() == "postgresql":
            secret_column = next(column for column in inspect(connection).get_columns("users")
                                 if column["name"] == "totp_secret")
            if getattr(secret_column["type"], "length", None) == 32:
                connection.execute(text("ALTER TABLE users ALTER COLUMN totp_secret TYPE TEXT"))
        seeds = connection.execute(text(
            "SELECT id, totp_secret FROM users WHERE totp_secret IS NOT NULL AND totp_secret NOT LIKE :prefix"
        ), {"prefix": SEALED + "%"}).all()
        for account, secret in seeds:
            connection.execute(text("UPDATE users SET totp_secret = :value WHERE id = :id AND totp_secret = :previous"),
                               {"value": seal_authenticator(secret), "id": account, "previous": secret})
        tokens = connection.execute(text(
            "SELECT id, session_token FROM sessions WHERE session_token NOT LIKE :prefix"
        ), {"prefix": HASHED + "%"}).all()
        for session, token in tokens:
            connection.execute(text("UPDATE sessions SET session_token = :value WHERE id = :id AND session_token = :previous"),
                               {"value": session_digest(token), "id": session, "previous": token})


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def seed_demo_data():
    db = SessionLocal()
    try:
        if db.query(Tenant).first():
            return
        
        tenant_id = str(uuid.uuid4())
        tenant = Tenant(
            id=tenant_id,
            name="Demo Corporation",
            slug="demo-corp",
            settings={"max_sessions": 10, "require_totp_for_transfers": True}
        )
        db.add(tenant)
        
        users_data = [
            ("admin@demo.com", "admin123", "Admin User", Role.ADMIN, True),
            ("analyst@demo.com", "analyst123", "Security Analyst", Role.ANALYST, True),
            ("auditor@demo.com", "auditor123", "Compliance Auditor", Role.AUDITOR, True),
            ("operator@demo.com", "operator123", "SOC Operator", Role.OPERATOR, True),
        ]
        
        seed_totp = os.getenv("DEMO_SEED_TOTP_SECRET", "").strip()
        seed_password = os.getenv("DEMO_SEED_PASSWORD", "").strip()
        for email, pwd, name, role, totp_enabled in users_data:
            from app.security import get_password_hash, generate_totp_secret
            user = User(
                id=str(uuid.uuid4()),
                email=email,
                hashed_password=get_password_hash(seed_password or pwd),
                full_name=name,
                role=role,
                tenant_id=tenant_id,
                totp_secret=(seed_totp or generate_totp_secret()) if totp_enabled else None,
                totp_enabled=totp_enabled,
                is_active=True
            )
            db.add(user)
        
        db.commit()
        print("Demo data seeded successfully")
    except Exception as e:
        db.rollback()
        raise RuntimeError("Demo database seeding failed") from e
    finally:
        db.close()
