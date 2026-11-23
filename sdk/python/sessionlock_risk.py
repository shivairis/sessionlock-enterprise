"""Minimal Session Risk API client (reference SDK).

Dependency: httpx. Server-to-server only — never expose the integration key to browsers.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

import httpx


@dataclass
class RiskDecision:
    status: int
    body: dict[str, Any]

    @property
    def state(self) -> str:
        decision = self.body.get("decision") or {}
        return decision.get("state") or {200: "active", 401: "revoked", 403: "restricted", 423: "paused", 404: "unknown"}.get(self.status, "unknown")

    @property
    def allow(self) -> bool:
        return self.status == 200

    @property
    def needs_verification(self) -> bool:
        return self.status == 403

    @property
    def paused(self) -> bool:
        return self.status == 423

    @property
    def revoked(self) -> bool:
        return self.status == 401


class SessionRiskClient:
    def __init__(self, base_url: str, integration_key: str, timeout: float = 5.0):
        self.base_url = base_url.rstrip("/")
        self.integration_key = integration_key
        self.timeout = timeout

    def _headers(self, session_reference: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.integration_key}", "X-Session-Reference": session_reference}

    async def _post(self, path: str, session_reference: str, payload: Mapping[str, Any]) -> RiskDecision:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            r = await client.post(self.base_url + path, headers=self._headers(session_reference), json=dict(payload))
        try:
            body = r.json()
        except ValueError:
            body = {"error": "non_json_response"}
        return RiskDecision(r.status_code, body)

    async def baseline(self, session_reference: str, context: Mapping[str, Any]) -> RiskDecision:
        return await self._post("/api/integrations/v1/baseline", session_reference, context)

    async def check(self, session_reference: str, context: Mapping[str, Any]) -> RiskDecision:
        return await self._post("/api/integrations/v1/check", session_reference, context)

    async def recover(self, session_reference: str, replacement: str, context: Mapping[str, Any]) -> RiskDecision:
        return await self._post("/api/integrations/v1/recover", session_reference, {**dict(context), "replacement": replacement})
