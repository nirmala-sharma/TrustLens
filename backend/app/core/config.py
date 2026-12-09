"""
Centralised settings — all secrets and config come from environment variables.
Never hardcode API keys here. Load values from the .env file at startup.
"""

import os
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import field_validator


class Settings(BaseSettings):
    # --- LLM ---
    llm_provider: str = "groq"          # groq | openai
    llm_api_key: str = ""               # required at runtime (not at test time)
    llm_model: str = "qwen/qwen3.8-27b"

    # Not used yet (IBM watsonx support is planned)
    watsonx_project_id: str = ""

    # --- Threat intelligence ---
    google_safe_browsing_api_key: str = ""   # optional
    virustotal_api_key: str = ""             # optional

    # --- App limits ---
    max_upload_mb: int = 5
    rate_limit_per_minute: int = 20

    # --- CORS ---
    cors_origins: str = "http://localhost:5173,http://localhost:3000"

    # --- Environment ---
    app_env: str = "development"
    debug: bool = True

    @field_validator("max_upload_mb")
    @classmethod
    def check_upload_mb(cls, v: int) -> int:
        if not (1 <= v <= 50):
            raise ValueError("MAX_UPLOAD_MB must be between 1 and 50")
        return v

    @property
    def cors_origins_list(self) -> list[str]:
        """Return CORS origins as a list (split on comma)."""
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


# Single shared instance — import this everywhere
settings = Settings()
