"""Read and validate the frozen artifacts once per application lifespan."""
import json
from app.services.email_detector import (
    EmailDetector,
)

from app.services.url_detector import (
    URLDetector,
)

from app.services.domain_reputation import (
    DomainReputationService,
)

from app.services.network_detector import (
    NetworkDetector,
)

from pathlib import Path
from typing import Annotated, Any, Self

import joblib
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


type Threshold = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
type FeatureNames = Annotated[list[str], Field(min_length=1)]


class ModelArtifact(BaseModel):
    # Preserve training metadata without requiring every descriptive field.
    model_config = ConfigDict(extra="allow")

    classifier: Any
    thresholds: dict[str, Threshold] = Field(min_length=1)
    default_research_threshold: Threshold

    @field_validator("classifier")
    @classmethod
    def classifier_must_exist(cls, value: Any) -> Any:
        if value is None:
            raise ValueError("classifier must not be null")
        return value


class EmailArtifact(ModelArtifact):
    model_type: str
    feature_mode: str
    vectorizer: Any

    @field_validator("vectorizer")
    @classmethod
    def vectorizer_must_exist(cls, value: Any) -> Any:
        if value is None:
            raise ValueError("vectorizer must not be null")
        return value


class URLArtifact(ModelArtifact):
    model_name: str
    threshold: Threshold
    feature_names: FeatureNames


class NetworkArtifact(ModelArtifact):
    model_name: str
    feature_names: FeatureNames
    n_features: int = Field(gt=0, strict=True)

    @model_validator(mode="after")
    def feature_count_must_match(self) -> Self:
        if self.n_features != len(self.feature_names):
            raise ValueError("n_features must match the number of feature_names")
        return self


def _load_artifact[T: ModelArtifact](path: Path, schema: type[T]) -> T:
    try:
        artifact = joblib.load(path)
        if not isinstance(artifact, dict):
            raise ValueError("artifact must be a dictionary")
        # All schema fields without defaults are required dictionary keys.
        return schema.model_validate(artifact)
    except Exception as exc:
        raise RuntimeError(f"Failed to load or validate {path.name}: {exc}") from exc


class ModelRegistry:
    """Construct only at startup; each file is read once in this process."""

    def __init__(self, artifacts_dir: Path) -> None:

        self.email = _load_artifact(
            artifacts_dir / "email_model.joblib",
            EmailArtifact,
        )

        self.url = _load_artifact(
            artifacts_dir / "url_model.joblib",
            URLArtifact,
        )

        self.network = _load_artifact(
            artifacts_dir / "network_model.joblib",
            NetworkArtifact,
        )

        # Create inference service from the already-loaded
        # frozen Email artifact.
        self.email_detector = EmailDetector(
            self.email
        )
        self.url_detector = URLDetector(
            self.url,
            artifacts_dir / "url_feature_extractor.py",
        )
        self.domain_reputation = (
            DomainReputationService(
                artifacts_dir.parent
                / "data"
                / "tranco_top_10000.csv"
            )
        )
        self.network_detector = NetworkDetector(
            self.network
        )