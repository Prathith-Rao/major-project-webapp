from pydantic import BaseModel, Field


class EmailAnalysisRequest(BaseModel):
    subject: str = Field(
        default="",
        max_length=1000,
        description="Email subject line",
    )

    body: str = Field(
        ...,
        min_length=1,
        max_length=200_000,
        description="Email body text",
    )


class EmailFeatureContribution(BaseModel):
    feature: str
    source: str
    value: float
    contribution: float


class EmailExplanation(BaseModel):
    method: str
    top_features: list[EmailFeatureContribution]


class EmailAnalysisResponse(BaseModel):
    detector: str
    prediction: str
    malicious: bool
    phishing_probability: float
    threshold: float
    model: str
    feature_mode: str
    explanation: EmailExplanation
    warning: str