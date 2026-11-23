"""Demo app configuration."""

import os
from dataclasses import dataclass


@dataclass
class Config:
    SESSIONLOCK_API_URL: str = os.getenv("SESSIONLOCK_API_URL", "http://localhost:8000")
    SECRET_KEY: str = os.getenv("SECRET_KEY", "demo-secret-key-change-in-production")
    DATABASE_PATH: str = os.getenv("DATABASE_PATH", "./demo_app.db")
    TENANT_ID: str = os.getenv("TENANT_ID", "demo_tenant")


config = Config()