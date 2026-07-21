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

    # ── Notifications ─────────────────────────────────────────────────
    slack_webhook_url: str | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None
    discord_webhook_url: str | None = None
    notification_webhook_url: str | None = None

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


def validate_config():
    """Validate configuration and fail fast with clear errors."""
    import sys
    errors = []

    # Check database URL
    if not settings.database_url:
        errors.append("DATABASE_URL is not set")

    # Check authorized targets file
    targets_path = Path(settings.authorized_targets_path)
    if not targets_path.exists():
        print(f"⚠️  Warning: {settings.authorized_targets_path} not found. Creating empty file.")
        targets_path.parent.mkdir(parents=True, exist_ok=True)
        targets_path.write_text('{"authorized_targets": []}')

    # Create output dirs
    for dir_path in [settings.report_output_dir, settings.evidence_storage_dir]:
        Path(dir_path).mkdir(parents=True, exist_ok=True)

    # Warn on missing optional config
    if not settings.shodan_api_key:
        print("ℹ️  Shodan API key not set — Shodan recon module will be limited")

    if errors:
        print("\n❌ Configuration errors:")
        for e in errors:
            print(f"   • {e}")
        sys.exit(1)
