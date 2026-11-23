"""Provenance-aware observations used by the live console and policy engine."""

from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def activity_window(tenant, now=None):
    """Evaluate the documented 06:00–23:00 window in the workspace timezone."""
    name = (tenant.settings or {}).get("timezone", "Asia/Kolkata")
    try:
        zone = ZoneInfo(name)
    except (ZoneInfoNotFoundError, TypeError, ValueError):
        name, zone = "Asia/Kolkata", ZoneInfo("Asia/Kolkata")
    instant = now or datetime.now(timezone.utc)
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=timezone.utc)
    local = instant.astimezone(zone)
    return {"timezone": name, "local_time": local.strftime("%H:%M"),
            "outside": local.hour < 6 or local.hour >= 23, "window": "06:00–23:00"}
