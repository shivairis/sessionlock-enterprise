"""Reference FastAPI guard for Session Risk API.

Usage:
    guard = SessionRiskGuard(client, context_from_request)
    @app.get("/protected")
    async def protected(request: Request, _=Depends(guard)):
        ...
"""
from __future__ import annotations

from typing import Awaitable, Callable

from fastapi import HTTPException, Request

from .sessionlock_risk import SessionRiskClient


ContextBuilder = Callable[[Request], Awaitable[dict]]


class SessionRiskGuard:
    def __init__(self, client: SessionRiskClient, context_builder: ContextBuilder, reference_cookie: str = "app_session"):
        self.client = client
        self.context_builder = context_builder
        self.reference_cookie = reference_cookie

    async def __call__(self, request: Request):
        ref = request.cookies.get(self.reference_cookie)
        if not ref:
            raise HTTPException(status_code=401, detail="sign_in_required")
        context = await self.context_builder(request)
        decision = await self.client.check(ref, context)
        if decision.allow:
            return decision
        if decision.needs_verification:
            raise HTTPException(status_code=403, detail="verification_required")
        if decision.paused:
            raise HTTPException(status_code=423, detail="access_paused")
        raise HTTPException(status_code=401, detail="sign_in_required")
