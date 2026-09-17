from fastapi import (
    APIRouter,
    HTTPException,
    Request,
)

from app.schemas.url import (
    URLAnalysisRequest,
    URLAnalysisResponse,
)


router = APIRouter()


def _has_critical_flags(
    flags: dict[str, bool],
) -> bool:

    return any(
        flags.values()
    )


def _build_final_assessment(
    *,
    ml_result: dict,
    reputation: dict,
) -> dict:

    ml_malicious = bool(
        ml_result[
            "malicious"
        ]
    )

    flags = (
        ml_result[
            "structural_flags"
        ]
    )

    critical_flags = (
        _has_critical_flags(
            flags
        )
    )

    rank = reputation[
        "rank"
    ]


    # ========================================================
    # CASE 1
    #
    # Extremely high-popularity domain (top 1,000)
    # without critical structural anomalies.
    #
    # Reputation context may downgrade an ML false positive,
    # but the ML disagreement remains visible.
    # ========================================================

    if (
        rank is not None
        and rank <= 1_000
        and not critical_flags
    ):

        return {

            "risk_level":
                "low",

            "verdict":
                "low_risk",

            "decision_basis":
                (
                    "very_high_reputation_context"
                ),

            "model_disagreement":
                ml_malicious,

            "explanation":
                (
                    "The registrable domain appears in "
                    "the top 1,000 of the frozen Tranco "
                    "ranking and no critical structural "
                    "URL flags were detected. The raw ML "
                    "result is retained separately because "
                    "domain popularity does not guarantee "
                    "that every URL on the domain is safe."
                ),
        }


    # ========================================================
    # CASE 2
    #
    # Top 10,000 domain.
    #
    # Strong context, but not enough for an automatic
    # low-risk override when ML says malicious.
    # ========================================================

    if (
        rank is not None
        and rank <= 10_000
    ):

        if ml_malicious:

            return {

                "risk_level":
                    "medium",

                "verdict":
                    "review",

                "decision_basis":
                    (
                        "reputation_ml_conflict"
                    ),

                "model_disagreement":
                    True,

                "explanation":
                    (
                        "The ML detector marked the URL "
                        "as malicious, while the domain is "
                        "highly ranked in the frozen Tranco "
                        "list. The system therefore surfaces "
                        "the disagreement for review rather "
                        "than silently overriding either "
                        "signal."
                    ),
            }


        return {

            "risk_level":
                "low",

            "verdict":
                "benign",

            "decision_basis":
                (
                    "ml_and_reputation_agree"
                ),

            "model_disagreement":
                False,

            "explanation":
                (
                    "The ML detector classified the URL "
                    "as benign and the registrable domain "
                    "has strong reputation context."
                ),
        }


    # ========================================================
    # CASE 3
    #
    # No strong reputation context.
    # Use the frozen research model.
    # ========================================================

    if ml_malicious:

        return {

            "risk_level":
                "high",

            "verdict":
                "malicious",

            "decision_basis":
                "ml_detector",

            "model_disagreement":
                False,

            "explanation":
                (
                    "No strong reputation context was "
                    "available, and the frozen URL detector "
                    "classified the URL as malicious."
                ),
        }


    return {

        "risk_level":
            "low",

        "verdict":
            "benign",

        "decision_basis":
            "ml_detector",

        "model_disagreement":
            False,

        "explanation":
            (
                "No strong reputation context was "
                "available, and the frozen URL detector "
                "classified the URL as benign."
            ),
    }


@router.post(
    "/analyze/url",
    response_model=URLAnalysisResponse,
    summary="Analyze a URL",
    description=(
        "Runs the frozen URL Random Forest detector and "
        "combines its result with an independent offline "
        "domain-reputation context layer."
    ),
)
def analyze_url(
    payload: URLAnalysisRequest,
    request: Request,
) -> URLAnalysisResponse:

    registry = (
        request.app.state.model_registry
    )


    if registry is None:

        raise HTTPException(
            status_code=503,
            detail=(
                "Model registry "
                "is not available."
            ),
        )


    detector = getattr(
        registry,
        "url_detector",
        None,
    )

    reputation_service = getattr(
        registry,
        "domain_reputation",
        None,
    )


    if detector is None:

        raise HTTPException(
            status_code=503,
            detail=(
                "URL detector "
                "is not available."
            ),
        )


    if reputation_service is None:

        raise HTTPException(
            status_code=503,
            detail=(
                "Domain reputation service "
                "is not available."
            ),
        )


    try:

        ml_result = detector.analyze(
            url=payload.url,
        )


        reputation = (
            reputation_service.lookup(
                ml_result[
                    "registrable_domain"
                ]
            )
        )


        final_assessment = (
            _build_final_assessment(
                ml_result=ml_result,
                reputation=reputation,
            )
        )


        result = {

            "detector":
                "url",

            "feature_count":
                ml_result[
                    "feature_count"
                ],

            "registrable_domain":
                ml_result[
                    "registrable_domain"
                ],

            "ml": {

                "prediction":
                    ml_result[
                        "prediction"
                    ],

                "malicious":
                    ml_result[
                        "malicious"
                    ],

                "malicious_probability":
                    ml_result[
                        "malicious_probability"
                    ],

                "threshold":
                    ml_result[
                        "threshold"
                    ],

                "model":
                    ml_result[
                        "model"
                    ],
            },

            "reputation":
                reputation,

            "structural_flags":
                ml_result[
                    "structural_flags"
                ],

            "final_assessment":
                final_assessment,

            "warning":
                (
                    "The ML probability and domain "
                    "reputation are independent signals. "
                    "Popularity does not prove safety, "
                    "and reputable domains can still host "
                    "compromised pages, redirects, or "
                    "malicious user-generated content."
                ),
        }


        return URLAnalysisResponse(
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
            detail=(
                "URL analysis failed."
            ),
        ) from exc