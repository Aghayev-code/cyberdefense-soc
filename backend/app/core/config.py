"""Application configuration loaded from environment variables / .env."""
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "CYBERDEFENSE SECURITY SOC Simulation Platform"
    app_env: Literal["development", "test", "production"] = "development"
    database_url: str = "sqlite:///./data/soc_platform.db"

    session_cookie_name: str = "cds_session"
    session_cookie_secure: bool = False
    session_absolute_ttl_minutes: int = Field(default=480, ge=5, le=24 * 60)
    session_idle_timeout_minutes: int = Field(default=60, ge=5, le=24 * 60)

    max_failed_login_attempts: int = Field(default=5, ge=3, le=20)
    account_lockout_minutes: int = Field(default=15, ge=1, le=24 * 60)

    cors_origins: list[str] = ["http://localhost:5173"]
    log_level: str = "INFO"

    # Number of reverse proxies in front of the app that APPEND to X-Forwarded-For. 0 = use the TCP
    # peer address (no proxy). The client IP is taken that many entries from the RIGHT, the part a
    # client cannot forge; entries further left are client-supplied and are ignored.
    trusted_proxy_hops: int = Field(default=0, ge=0, le=5)
    # A single header that the edge proxy always OVERWRITES with the real client address (for example
    # Cloudflare's "cf-connecting-ip", used by Render). Takes precedence over TRUSTED_PROXY_HOPS when
    # present. Only set this when every request reaches the app through that proxy.
    client_ip_header: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9-]+$")

    # Built frontend (frontend/dist) to serve from the same origin, as in the Docker image.
    static_dir: str | None = None
    # Production bootstrap (`python -m app.manage bootstrap`): temporary passwords for the first
    # analyst and shift-lead accounts, supplied as deployment secrets. Never committed.
    bootstrap_analyst_password: str | None = None
    bootstrap_lead_password: str | None = None
    # Optional first administrator (`admin`), who manages accounts on the Users page.
    bootstrap_admin_password: str | None = None
    # Self-service sign-up on the login page. Disabled unless this invite code is set (8+ characters);
    # only people given the code can register, always as Junior SOC Analysts.
    signup_invite_code: str | None = None

    demo_initial_password: str | None = None
    demo_lead_initial_password: str | None = None

    # Log ingestion limits
    max_upload_bytes: int = Field(default=10 * 1024 * 1024, ge=1024, le=200 * 1024 * 1024)
    max_records_per_upload: int = Field(default=50_000, ge=10, le=1_000_000)
    max_generated_events: int = Field(default=50_000, ge=100, le=1_000_000)

    @field_validator("database_url", mode="after")
    @classmethod
    def _normalise_database_url(cls, v: str) -> str:
        # Hosted Postgres providers (Neon, Render, Heroku) hand out postgres:// or postgresql:// URLs;
        # use the psycopg 3 driver for both.
        for prefix in ("postgres://", "postgresql://"):
            if v.startswith(prefix):
                return "postgresql+psycopg://" + v[len(prefix):]
        return v

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _split_origins(cls, v):
        if isinstance(v, str):
            return [o.strip() for o in v.split(",") if o.strip()]
        return v

    @model_validator(mode="after")
    def _production_guards(self):
        if self.app_env == "production" and not self.session_cookie_secure:
            raise ValueError("SESSION_COOKIE_SECURE must be true when APP_ENV=production")
        return self

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
