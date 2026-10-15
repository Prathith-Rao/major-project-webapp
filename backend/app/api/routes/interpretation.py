
import json

from typing import Any, Literal

import httpx

from fastapi import (
    APIRouter,
    HTTPException,
    Request,
)

from starlette.concurrency import run_in_threadpool

from app.services.gemini_interpreter import (
    generate_explanation,
)

from app.services.cwe_classifier import (
    predict_cwe,
)


router = APIRouter()


DETECTOR_PATHS = {
    "email": "/api/v1/analyze/email",
    "url": "/api/v1/analyze/url",
    "network": "/api/v1/analyze/network",
}


@router.post("/{source}")
async def interpret_detection(
    source: Literal["email", "url", "network"],
    payload: dict[str, Any],
    request: Request,
):

    # We only support the original single-input JSON APIs.
    # Network CSV batch interpretation is excluded.

    payload_size = len(
        json.dumps(payload, default=str)
    )

    if payload_size > 200_000:
        raise HTTPException(
            status_code=413,
            detail="Input is too large for interpretation",
        )

    detector_path = DETECTOR_PATHS[source]

    # Call the existing FastAPI application in memory.
    # This avoids modifying the existing detector code.
    transport = httpx.ASGITransport(
        app=request.app,
    )

    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://internal",
        timeout=120.0,
    ) as client:

        response = await client.post(
            detector_path,
            json=payload,
        )

    if response.status_code == 422:
        raise HTTPException(
            status_code=422,
            detail=response.json(),
        )

    if response.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail=(
                "The original detector failed. "
                "Test the existing analysis endpoint first."
            ),
        )

    try:
        detector_result = response.json()
    except ValueError as exc:
        raise HTTPException(
            status_code=502,
            detail="Detector returned invalid JSON",
        ) from exc

    if not isinstance(detector_result, dict):
        raise HTTPException(
            status_code=502,
            detail="Unexpected detector response format",
        )

    # Gemini runs in a worker thread so that a blocking
    # external API request does not block the event loop.
    try:
        explanation = await run_in_threadpool(
            generate_explanation,
            source,
            detector_result,
        )

    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=(
                "Gemini interpretation failed. "
                "Check API key, quota, model access "
                "and backend terminal logs."
            ),
        ) from exc

    output = {
        "source": source,
        "detector_result": detector_result,
        "ai_explanation": explanation.model_dump(),
        "cwe_analysis": None,
    }

    # Only Network invokes DistilBERT.
    if source == "network":

        description = (
            explanation.cwe_input_description.strip()
            or explanation.plain_language_explanation.strip()
        )

        if not description:
            output["cwe_analysis"] = {
                "classification_status": "highly_uncertain",
                "display_classification": "Highly uncertain",
                "reason": (
                    "Gemini produced no usable description."
                ),
            }
            return output

        try:
            cwe_result = await run_in_threadpool(
                predict_cwe,
                description,
                30,
            )

        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail=(
                    "DistilBERT inference failed. "
                    "Check model files and backend logs."
                ),
            ) from exc

        if cwe_result["statistically_highly_uncertain"]:
            status = "highly_uncertain"
            display = "Highly uncertain"
        else:
            status = "experimental_candidate"
            display = cwe_result["candidate_cwe"]

        cwe_result["classification_status"] = status
        cwe_result["display_classification"] = display

        cwe_result["evidence_sufficiency"] = (
            "Insufficient to confirm an underlying "
            "software weakness from network-flow "
            "features alone."
        )

        cwe_result["validated_for_network_summaries"] = False

        cwe_result["interpretation_warning"] = (
            "DistilBERT was trained on NVD CVE "
            "descriptions, not on generated summaries "
            "of CICIDS-style network flows. "
            "Candidate CWE predictions are exploratory."
        )

        cwe_result["model_input_description"] = description

        output["cwe_analysis"] = cwe_result

    return output
