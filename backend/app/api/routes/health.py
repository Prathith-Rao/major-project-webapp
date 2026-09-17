"""Health metadata from the registry, without inference or disk reads."""

from typing import Literal

from fastapi import APIRouter, Request, Response, status
from pydantic import BaseModel, Field

from ...core.model_registry import ModelArtifact, ModelRegistry


class ModelHealth(BaseModel):
    loaded: bool
    threshold: float | None = None
    thresholds: dict[str, float] = Field(default_factory=dict)
    feature_count: int | None = None


class ModelsHealth(BaseModel):
    email: ModelHealth
    url: ModelHealth
    network: ModelHealth


class HealthResponse(BaseModel):
    status: Literal["ok", "unavailable"]
    models: ModelsHealth


router = APIRouter()


def _model_health(artifact: ModelArtifact | None) -> ModelHealth:
    if artifact is None:
        return ModelHealth(loaded=False)
    features = getattr(artifact, "feature_names", None)
    return ModelHealth(
        loaded=True,
        threshold=artifact.default_research_threshold,
        thresholds=artifact.thresholds,
        feature_count=len(features) if features is not None else None,
    )


@router.get("/health", response_model=HealthResponse, tags=["health"])
async def health(request: Request, response: Response) -> HealthResponse:
    registry: ModelRegistry | None = getattr(request.app.state, "model_registry", None)
    if registry is None:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return HealthResponse(
        status="ok" if registry is not None else "unavailable",
        models=ModelsHealth(
            email=_model_health(registry.email if registry else None),
            url=_model_health(registry.url if registry else None),
            network=_model_health(registry.network if registry else None),
        ),
    )
