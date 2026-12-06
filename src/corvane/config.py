"""Configuration from ``CORVANE_*`` environment variables. Secrets are never logged."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CORVANE_", env_file=".env", extra="ignore")

    # Each process gets only the database login it needs.
    api_database_url: SecretStr = SecretStr("")
    mcp_database_url: SecretStr = SecretStr("")
    admin_database_url: SecretStr = SecretStr("")  # setup only

    # Separate keys: a user token can never be replayed against the tool server, or vice versa.
    user_token_secret: SecretStr = SecretStr("")
    delegation_secret: SecretStr = SecretStr("")
    user_token_ttl_s: int = Field(900, ge=60, le=86400)
    delegation_ttl_s: int = Field(60, ge=10, le=600)

    mcp_url: str = "http://127.0.0.1:8001/mcp"
    api_db_password: SecretStr = SecretStr("")
    mcp_db_password: SecretStr = SecretStr("")
    demo_password: SecretStr = SecretStr("")

    llm_provider: Literal["openai-compatible", "anthropic", "mock"] = "mock"
    llm_model: str = ""
    llm_base_url: str = "http://127.0.0.1:8080/v1"
    llm_api_key: SecretStr = SecretStr("")
    max_tokens: int = Field(400, ge=64)
    request_timeout_s: float = Field(120, gt=0)
    max_retries: int = Field(2, ge=0, le=5)
    max_tool_calls: int = Field(3, ge=1, le=10, description="per question")
    max_result_rows: int = Field(20, ge=1, le=200)
    cache_ttl_s: float = Field(300, ge=0)
