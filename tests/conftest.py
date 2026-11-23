"""Pytest configuration and fixtures."""

import pytest
import asyncio
from typing import AsyncGenerator


@pytest.fixture(scope="session")
def event_loop():
    """Create event loop for async tests."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


@pytest.fixture(scope="function")
async def async_client():
    """Async HTTP client for API tests."""
    from httpx import AsyncClient, ASGITransport
    from sessionlock.api.main import app
    
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac


# Configure asyncio mode
def pytest_configure(config):
    config.option.asyncio_mode = "auto"