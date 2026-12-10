from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Network Intrusion Detection System API"
    api_v1_prefix: str = "/api/v1"
    database_url: str = "sqlite:///./nids.db"
    alert_confidence_threshold: float = Field(default=0.8, ge=0.0, le=1.0)

    model_config = SettingsConfigDict(env_prefix="NIDS_", env_file=".env", extra="ignore")


@lru_cache
def get_settings() -> Settings:
    return Settings()
