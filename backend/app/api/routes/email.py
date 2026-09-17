from fastapi import (
    APIRouter,
    HTTPException,
    Request,
)

from app.schemas.email import (
    EmailAnalysisRequest,
    EmailAnalysisResponse,
)


router = APIRouter()


@router.post(
    "/analyze/email",
    response_model=EmailAnalysisResponse,
    summary="Analyze an email for phishing",
    description=(
        "Runs the frozen Email phishing detector using the "
        "saved TF-IDF ColumnTransformer and Logistic Regression model, "
        "then returns the prediction, probability, threshold, "
        "and exact linear feature contributions."
    ),
)
def analyze_email(
    payload: EmailAnalysisRequest,
    request: Request,
) -> EmailAnalysisResponse:

    # --------------------------------------------------------
    # The model registry is created once during FastAPI
    # application lifespan in main.py.
    # --------------------------------------------------------

    registry = (
        request.app.state.model_registry
    )


    if registry is None:

        raise HTTPException(
            status_code=503,
            detail="Model registry is not available.",
        )


    detector = getattr(
        registry,
        "email_detector",
        None,
    )


    if detector is None:

        raise HTTPException(
            status_code=503,
            detail="Email detector is not available.",
        )


    try:

        result = detector.analyze(
            subject=payload.subject,
            body=payload.body,
        )


        return EmailAnalysisResponse(
            **result
        )


    except ValueError as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc


    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail="Email analysis failed.",
        ) from exc