from typing import Literal

from pydantic import BaseModel, Field


class NetworkAnalysisRequest(BaseModel):
    features: dict[str, float] = Field(
        ...,
        description=(
            "Exactly 77 CICIDS2017 numerical features "
            "using the frozen model feature names."
        ),
    )


class NetworkFeatureContribution(BaseModel):
    feature: str
    value: float
    contribution: float
    direction: Literal[
        "attack",
        "benign",
    ]


class NetworkExplanation(BaseModel):
    method: str
    top_features: list[NetworkFeatureContribution]


class NetworkAnalysisResponse(BaseModel):
    detector: Literal["network"]

    prediction: Literal[
        "benign",
        "attack",
    ]

    malicious: bool

    attack_probability: float = Field(
        ge=0,
        le=1,
    )

    threshold: float = Field(
        ge=0,
        le=1,
    )

    model: str

    feature_count: int

    explanation: NetworkExplanation

    warning: str
class NetworkBatchRowResult(BaseModel):
    row_number: int

    prediction: Literal[
        "benign",
        "attack",
    ]

    malicious: bool

    attack_probability: float = Field(
        ge=0,
        le=1,
    )


class NetworkBatchResponse(BaseModel):
    detector: Literal["network"]

    rows_received: int
    benign_count: int
    attack_count: int

    attack_rate: float = Field(
        ge=0,
        le=1,
    )

    threshold: float = Field(
        ge=0,
        le=1,
    )

    model: str

    ignored_columns: list[str]

    results: list[
        NetworkBatchRowResult
    ]


class NetworkDemoExpectedOutput(BaseModel):
    probability: float

    prediction: Literal[
        "benign",
        "attack",
    ]

    xai_reconstructed_probability: float
    xai_reconstruction_error: float


class NetworkDemoSample(BaseModel):
    expected_label: Literal[
        "benign",
        "attack",
    ]

    source_part: str
    source_index: str
    original_label: str

    expected_model_output: (
        NetworkDemoExpectedOutput
    )

    features: dict[str, float]


class NetworkDemoSamplesResponse(BaseModel):
    known_benign: NetworkDemoSample
    known_attack: NetworkDemoSample