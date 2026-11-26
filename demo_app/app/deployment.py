"""Database configuration shared by startup and non-secret deployment diagnostics."""

import os
from pathlib import Path

from sqlalchemy.engine import make_url


def database_url(environment=None):
    env = os.environ if environment is None else environment
    value = (env.get("DEMO_DB_URL") or env.get("DATABASE_URL") or
             "sqlite:///" + str(Path(__file__).resolve().parents[1] / "demo.db"))
    # Render supplies postgres:// URLs; SQLAlchemy uses postgresql://.
    if value.startswith("postgres://"):
        value = "postgresql://" + value[len("postgres://"):]
    url = make_url(value)
    hosted = env.get("RENDER") == "true"
    if hosted and url.get_backend_name() == "postgresql" and "sslmode" not in url.query:
        url = url.update_query_dict({"sslmode": "require"})
    if env.get("SESSIONLOCK_REQUIRE_DURABLE_AUTH") == "1" and url.get_backend_name() == "sqlite":
        raise RuntimeError("Durable account storage is required: configure a persistent PostgreSQL database")
    return url


def storage_status(url, environment=None):
    env = os.environ if environment is None else environment
    backend = url.get_backend_name()
    return {
        "backend": backend,
        "hosted_local_file": env.get("RENDER") == "true" and backend == "sqlite",
        "credential_key_configured": bool(env.get("DEMO_APP_SECRET")),
    }
