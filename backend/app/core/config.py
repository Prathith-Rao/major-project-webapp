"""Configuration for the initial backend."""

from pathlib import Path

from pydantic import BaseModel, ConfigDict


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True)

    model_artifacts_dir: Path = Path(__file__).resolve().parents[2] / "model_artifacts"
    cors_origins: tuple[str, ...] = (
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    )


settings = Settings()
