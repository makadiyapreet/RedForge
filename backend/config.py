"""
RedForge Configuration
Centralized settings loaded from environment variables and .env file.
"""

import os
from pathlib import Path
from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    """Application settings with environment variable overrides."""

    # ── Paths ──────────────────────────────────────────────────────────
    base_dir: Path = Field(default_factory=lambda: Path(__file__).resolve().parent.parent)

    # ── Database ───────────────────────────────────────────────────────
    database_url: str = "sqlite+aiosqlite:///./redforge.db"

    # ── Server ─────────────────────────────────────────────────────────
    backend_host: str = "0.0.0.0"
    backend_port: int = 8000
    frontend_url: str = "http://localhost:5173"

    # ── Rate Limiting ──────────────────────────────────────────────────
    max_requests_per_second: int = 10
    max_concurrent_scans: int = 3
    request_timeout: int = 30

    # ── Proxy ──────────────────────────────────────────────────────────
    http_proxy: str | None = None
    https_proxy: str | None = None

    # ── API Keys ───────────────────────────────────────────────────────
    shodan_api_key: str | None = None
    groq_api_key: str | None = None

    # ── Reporting ──────────────────────────────────────────────────────
    report_output_dir: str = "./reports/output"
    evidence_storage_dir: str = "./evidence"

    # ── Security ───────────────────────────────────────────────────────
    authorized_targets_path: str = "./authorized_targets.json"
    require_scan_confirmation: bool = True
    audit_log_enabled: bool = True

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "case_sensitive": False,
    }


# Singleton settings instance
settings = Settings()
