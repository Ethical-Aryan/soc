"""Centralized environment-driven configuration for VAULTGUARD."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_ROOT_ENV = Path(__file__).resolve().parents[3] / ".env"
_BACKEND_ENV = Path(__file__).resolve().parents[2] / ".env"

_WEAK_SECRET_MARKERS = {
    "",
    "changeme",
    "change-me",
    "secret",
    "your-secret-key",
    "default",
    "password",
}


class Settings(BaseSettings):
    """Typed application settings loaded strictly from environment variables."""

    model_config = SettingsConfigDict(
        env_file=(_ROOT_ENV, _BACKEND_ENV),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "VAULTGUARD"
    app_env: Literal["development", "staging", "production", "test"] = "development"
    app_debug: bool = False
    enable_api_docs: bool = True
    log_level: str = "INFO"
    api_prefix: str = "/api"

    # Database (PostgreSQL required outside isolated test runs)
    database_url: str = Field(..., min_length=10)
    db_pool_size: int = 10
    db_max_overflow: int = 20
    db_echo: bool = False
    allow_non_postgres_db: bool = False

    # JWT & Auth Security
    jwt_secret_key: str = Field(..., min_length=32)
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    jwt_issuer: str = "vaultguard"
    jwt_audience: str = "vaultguard-api"
    access_token_expire_minutes: int = Field(default=30, ge=5, le=1440)
    allow_self_registration: bool = True
    max_failed_login_attempts: int = Field(default=5, ge=3, le=20)
    account_lockout_minutes: int = Field(default=15, ge=1, le=240)
    bootstrap_admin_email: str = ""
    bootstrap_admin_password: str = ""
    bootstrap_admin_workspace: str = "default"
    forwarded_allow_ips: str = "127.0.0.1"
    trusted_proxy_cidrs: str = "127.0.0.1,::1"

    # CORS
    cors_allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Evidence Vault & Upload Validation
    evidence_storage_dir: str = str(Path(__file__).resolve().parents[2] / "storage" / "evidence")
    reports_storage_dir: str = str(Path(__file__).resolve().parents[2] / "storage" / "reports")
    max_upload_size_bytes: int = Field(default=52_428_800, ge=1024)
    max_log_line_length: int = Field(default=16_384, ge=256)
    allowed_upload_extensions: str = ".log,.txt,.csv,.json,.jsonl,.ndjson"

    # Detection & ML Anomaly Defaults
    default_correlation_window_seconds: int = Field(default=3600, ge=60)
    max_analysis_events_per_run: int = Field(default=250_000, ge=100, le=2_000_000)
    ml_anomaly_contamination: float = Field(default=0.08, ge=0.01, le=0.4)
    ml_model_dir: str = str(Path(__file__).resolve().parents[1] / "engine" / "ml" / "artifacts")

    # Rate Limiting (per-client sliding 60s window; use Redis/gateway for multi-worker prod)
    rate_limit_enabled: bool = True
    rate_limit_login_per_minute: int = Field(default=10, ge=1, le=1000)
    rate_limit_upload_per_minute: int = Field(default=20, ge=1, le=1000)
    rate_limit_default_per_minute: int = Field(default=120, ge=1, le=10000)
    rate_limit_max_buckets: int = Field(default=10_000, ge=100, le=500_000)

    # AI Investigation Assistant (optional — core platform works fully without it)
    ai_provider: Literal["none", "gemini", "openai_compatible"] = "none"
    ai_api_key: str = ""
    ai_model: str = ""
    ai_base_url: str = ""
    ai_timeout_seconds: int = Field(default=20, ge=3, le=120)

    # Error Monitoring (optional Sentry DSN — never hardcoded)
    sentry_dsn: str = ""
    sentry_traces_sample_rate: float = Field(default=0.1, ge=0.0, le=1.0)

    @field_validator("jwt_secret_key")
    @classmethod
    def reject_weak_secret(cls, value: str, info) -> str:
        stripped = value.strip()
        if stripped.lower() in _WEAK_SECRET_MARKERS or len(stripped) < 32:
            raise ValueError(
                "JWT_SECRET_KEY must be a strong random value of at least 32 characters."
            )
        if info.data.get("app_env") != "test" and len(set(stripped)) < 10:
            raise ValueError(
                "JWT_SECRET_KEY has insufficient character entropy outside test mode."
            )
        return stripped

    @field_validator("bootstrap_admin_password")
    @classmethod
    def validate_bootstrap_password(cls, value: str, info) -> str:
        stripped = value.strip()
        if not stripped or info.data.get("app_env") == "test":
            return stripped
        has_upper = any(c.isupper() for c in stripped)
        has_lower = any(c.islower() for c in stripped)
        has_digit = any(c.isdigit() for c in stripped)
        has_sym = any(not c.isalnum() for c in stripped)
        if (
            stripped.lower() in _WEAK_SECRET_MARKERS
            or len(stripped) < 12
            or not (has_upper and has_lower and has_digit and has_sym)
        ):
            raise ValueError(
                "BOOTSTRAP_ADMIN_PASSWORD must be >= 12 chars with upper, lower, digit, and symbol outside test mode."
            )
        return stripped

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: str, info) -> str:
        stripped = value.strip()
        # Normalize managed-host schemes (Render/Railway/Heroku) to SQLAlchemy psycopg v3 driver.
        if stripped.startswith("postgres://"):
            stripped = "postgresql+psycopg://" + stripped[len("postgres://") :]
        elif stripped.startswith("postgresql://"):
            stripped = "postgresql+psycopg://" + stripped[len("postgresql://") :]

        allow_non_pg = bool(info.data.get("allow_non_postgres_db")) or (
            info.data.get("app_env") == "test"
        )
        if not allow_non_pg and not stripped.startswith("postgresql+psycopg://"):
            raise ValueError(
                "DATABASE_URL must use PostgreSQL (postgresql+psycopg://...)."
            )
        return stripped

    @field_validator("cors_allowed_origins")
    @classmethod
    def validate_prod_cors(cls, value: str, info) -> str:
        origins = [o.strip() for o in value.split(",") if o.strip()]
        if info.data.get("app_env") == "production":
            if not origins or "*" in origins:
                raise ValueError(
                    "Production CORS_ALLOWED_ORIGINS must specify explicit origins (no '*')."
                )
            for origin in origins:
                if not origin.startswith("https://"):
                    raise ValueError(
                        f"Production CORS origin must use HTTPS: '{origin}'."
                    )
        return value

    @property
    def cors_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_allowed_origins.split(",") if origin.strip()]

    @property
    def allowed_extensions_set(self) -> set[str]:
        return {
            ext.strip().lower()
            for ext in self.allowed_upload_extensions.split(",")
            if ext.strip()
        }


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance loaded from environment."""
    return Settings()  # type: ignore[call-arg]
