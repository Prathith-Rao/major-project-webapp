from typing import Literal

from pydantic import (
    BaseModel,
    Field,
)


class URLAnalysisRequest(
    BaseModel
):

    url: str = Field(
        ...,
        min_length=1,
        max_length=8192,
        description="Raw URL to analyze",
    )


class URLMLAssessment(
    BaseModel
):

    prediction: Literal[
        "benign",
        "malicious",
    ]

    malicious: bool

    malicious_probability: float = Field(
        ge=0,
        le=1,
    )

    threshold: float = Field(
        ge=0,
        le=1,
    )

    model: str


class URLReputationAssessment(
    BaseModel
):

    domain: str

    listed: bool

    rank: int | None

    tier: Literal[
        "very_high_reputation",
        "high_reputation",
        "unlisted",
    ]

    source: str


class URLStructuralFlags(
    BaseModel
):

    hostname_is_ip: bool

    hostname_has_punycode: bool

    has_userinfo: bool

    nonstandard_port: bool

    encoded_separator: bool

    at_symbol: bool


class URLFinalAssessment(
    BaseModel
):

    risk_level: Literal[
        "low",
        "medium",
        "high",
    ]

    verdict: Literal[
        "low_risk",
        "benign",
        "review",
        "malicious",
    ]

    decision_basis: str

    model_disagreement: bool

    explanation: str


class URLAnalysisResponse(
    BaseModel
):

    detector: Literal[
        "url"
    ]

    feature_count: int

    registrable_domain: str

    ml: URLMLAssessment

    reputation: URLReputationAssessment

    structural_flags: URLStructuralFlags

    final_assessment: URLFinalAssessment

    warning: str