import secrets
from uuid import uuid4

import pytest

from demo_app.app.deployment import database_url, storage_status
from tests.test_demo import demo_client
from app import database
from app.models import ConnectedWebsite, Tenant
from app.website_security import digest


def test_render_database_url_and_tls_are_used():
    url = database_url({"RENDER": "true", "DATABASE_URL": "postgres://account:private-value@db.example.test/accounts"})
    assert url.get_backend_name() == "postgresql"
    assert url.database == "accounts"
    assert url.query["sslmode"] == "require"
    status = storage_status(url, {"RENDER": "true", "DEMO_APP_SECRET": "stable-private-key"})
    assert status == {"backend": "postgresql", "hosted_local_file": False,
                      "credential_key_configured": True}
    assert "private-value" not in str(status) and "db.example.test" not in str(status)


def test_explicit_database_setting_keeps_precedence():
    url = database_url({"DEMO_DB_URL": "sqlite:////tmp/explicit.db",
                        "DATABASE_URL": "postgres://unused:unused@unused.test/unused"})
    assert url.database == "/tmp/explicit.db"
    assert storage_status(url, {"RENDER": "true"})["hosted_local_file"]


def test_durable_auth_guard_refuses_silent_sqlite_fallback():
    with pytest.raises(RuntimeError, match="Durable account storage"):
        database_url({"RENDER": "true", "SESSIONLOCK_REQUIRE_DURABLE_AUTH": "1"})
    assert database_url({"DATABASE_URL": "postgresql://db.example.test/auth",
                         "SESSIONLOCK_REQUIRE_DURABLE_AUTH": "1"}).database == "auth"


@pytest.mark.asyncio
async def test_startup_never_moves_existing_integration_to_demo_workspace(demo_client, monkeypatch):
    _, factory = demo_client
    key = "slw_" + secrets.token_urlsafe(32)
    tenant_id, site_id = str(uuid4()), str(uuid4())
    with factory() as db:
        db.add(Tenant(id=tenant_id, name="Real registered workspace", slug="real-workspace", settings={}))
        db.add(ConnectedWebsite(id=site_id, tenant_id=tenant_id, name="Registered Meridian",
                               origin="https://meridian.example.test", key_digest=digest(key)))
        db.commit()
    monkeypatch.setenv("SESSIONLOCK_INTEGRATION_KEY", key)
    monkeypatch.setenv("SESSIONLOCK_INTEGRATION_ORIGIN", "https://meridian.example.test")
    database.bootstrap_integration_site()
    with factory() as db:
        site = db.get(ConnectedWebsite, site_id)
        assert site.tenant_id == tenant_id and site.name == "Registered Meridian"
