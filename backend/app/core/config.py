"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed runtime settings for CloudSentinel API and workers."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: Literal["development", "test", "staging", "production"] = "development"
    app_name: str = "CloudSentinel"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"

    # Database (SQLite primary with WAL mode)
    sqlite_database_path: str = "./data/cloudsentinel.db"
    database_url: str = ""
    database_sync_url: str = ""
    db_echo: bool = False

    # Built-in Async Background Tasks & Periodic Scheduler
    background_scheduler_enabled: bool = True
    background_scheduler_interval_seconds: int = 300
    background_scan_max_retries: int = 2

    # Cryptography & Tokens
    jwt_secret_key: str = Field(
        default="dev-only-jwt-secret-key-do-not-use-in-production-32chars",
        min_length=32,
    )
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 7
    credential_encryption_key: str = Field(
        default="dev-only-master-encryption-key-change-in-production-32b",
        min_length=32,
    )
    credential_key_version: str = "v1"
    previous_credential_encryption_key: str | None = None

    # Security & HTTP
    cors_origins: str = "http://localhost:3000"
    max_request_bytes: int = 2 * 1024 * 1024  # 2 MiB
    rate_limit_requests_per_minute: int = 120
    auth_rate_limit_per_minute: int = 20
    enable_hsts: bool = False
    allow_private_webhook_urls: bool = False

    # Object Storage
    object_storage_backend: Literal["local", "s3"] = "local"
    object_storage_local_dir: str = "/tmp/cloudsentinel_objects"
    object_storage_bucket: str = "cloudsentinel-artifacts"
    object_storage_endpoint_url: str | None = None
    object_storage_access_key: str | None = None
    object_storage_secret_key: str | None = None
    object_storage_region: str = "us-east-1"

    # Policy Engine (OPA)
    opa_url: str = "http://localhost:8181"
    opa_timeout_seconds: float = 5.0

    # AI Investigation
    ai_default_provider: Literal["deterministic", "openai", "anthropic", "ollama"] = (
        "deterministic"
    )
    ai_api_key: str | None = None
    ai_model: str = "gpt-4o-mini"
    ai_base_url: str | None = None
    ai_timeout_seconds: float = 20.0

    # Email / SMTP
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_from_email: str = "security@cloudsentinel.local"
    smtp_use_tls: bool = True

    # Observability
    otel_enabled: bool = False
    otel_exporter_otlp_endpoint: str = "http://localhost:4317"
    log_level: str = "INFO"
    log_format: Literal["json", "text"] = "json"

    # OIDC (optional org fallback / global defaults)
    oidc_issuer_url: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None
    oidc_redirect_uri: str | None = None

    @field_validator("cors_origins")
    @classmethod
    def _clean_cors(cls, value: str) -> str:
        return ",".join(origin.strip() for origin in value.split(",") if origin.strip())

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def sqlite_database_url(self) -> str:
        resolved = Path(self.sqlite_database_path).expanduser().resolve()
        return f"sqlite+aiosqlite:///{resolved}"

    @property
    def sqlite_database_sync_url(self) -> str:
        resolved = Path(self.sqlite_database_path).expanduser().resolve()
        return f"sqlite:///{resolved}"

    @property
    def resolved_database_url(self) -> str:
        url = (self.database_url or "").strip()
        if not url:
            return self.sqlite_database_url
        if not url.startswith("sqlite"):
            raise ValueError(
                "Only SQLite database URLs are supported (e.g. sqlite+aiosqlite:///./data/cloudsentinel.db)."
            )
        if url.startswith("sqlite:///"):
            return "sqlite+aiosqlite:///" + url.removeprefix("sqlite:///")
        return url

    @property
    def resolved_database_sync_url(self) -> str:
        sync_url = (self.database_sync_url or "").strip()
        if sync_url:
            if not sync_url.startswith("sqlite"):
                raise ValueError("Only SQLite sync database URLs are supported.")
            return sync_url
        async_url = self.resolved_database_url
        if async_url.startswith("sqlite+aiosqlite:///"):
            return "sqlite:///" + async_url.removeprefix("sqlite+aiosqlite:///")
        return self.sqlite_database_sync_url

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    def validate_production_safety(self) -> None:
        """Fail fast on insecure default secrets in production."""
        if not self.is_production:
            return
        if "dev-only" in self.jwt_secret_key or "replace" in self.jwt_secret_key.lower():
            raise RuntimeError("Production deployment requires a secure JWT_SECRET_KEY.")
        if (
            "dev-only" in self.credential_encryption_key
            or "replace" in self.credential_encryption_key.lower()
        ):
            raise RuntimeError(
                "Production deployment requires a secure CREDENTIAL_ENCRYPTION_KEY."
            )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings."""
    return Settings()
