from __future__ import annotations

import io
import json
from pathlib import Path

import pandas as pd

from fastapi import (
    APIRouter,
    File,
    HTTPException,
    Query,
    Request,
    UploadFile,
)

from app.schemas.network import (
    NetworkAnalysisRequest,
    NetworkAnalysisResponse,
    NetworkBatchResponse,
    NetworkDemoSamplesResponse,
)
from app.services.network_detector import NetworkDetector


router = APIRouter()


# ============================================================
# Deployment limits
# ============================================================

MAX_CSV_ROWS = 5_000

MAX_CSV_BYTES = (
    10
    * 1024
    * 1024
)


# network.py:
# backend/app/api/routes/network.py
#
# parents[3]:
# backend/
BACKEND_ROOT = (
    Path(__file__)
    .resolve()
    .parents[3]
)

DEMO_SAMPLES_PATH = (
    BACKEND_ROOT
    / "data"
    / "network_demo_samples.json"
)


# ============================================================
# Shared detector lookup
# ============================================================

def _get_detector(
    request: Request,
) -> NetworkDetector:

    registry = getattr(
        request.app.state,
        "model_registry",
        None,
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
        "network_detector",
        None,
    )


    if detector is None:

        raise HTTPException(
            status_code=503,
            detail=(
                "Network detector "
                "is not available."
            ),
        )


    return detector


# ============================================================
# Frozen schema
# ============================================================

@router.get(
    "/network/schema",
    summary="Get frozen Network feature schema",
)
def get_network_schema(
    request: Request,
):

    detector = (
        _get_detector(
            request
        )
    )


    return {
        "feature_count":
            detector.n_features,

        "features":
            detector.feature_names,
    }


# ============================================================
# Genuine frozen benchmark demo samples
# ============================================================

@router.get(
    "/network/demo-samples",
    response_model=
        NetworkDemoSamplesResponse,
    summary="Get benchmark Network demo samples",
    description=(
        "Returns one genuine BENIGN and one genuine "
        "ATTACK sample selected from the frozen "
        "CICIDS benchmark test split."
    ),
)
def get_network_demo_samples():

    if not DEMO_SAMPLES_PATH.exists():

        raise HTTPException(
            status_code=404,
            detail=(
                "Network demo samples "
                "are not installed."
            ),
        )


    try:

        with DEMO_SAMPLES_PATH.open(
            "r",
            encoding="utf-8",
        ) as file:

            data = json.load(
                file
            )


        return (
            NetworkDemoSamplesResponse(
                known_benign=
                    data[
                        "known_benign"
                    ],

                known_attack=
                    data[
                        "known_attack"
                    ],
            )
        )


    except (
        KeyError,
        TypeError,
        ValueError,
        json.JSONDecodeError,
    ) as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Network demo sample file "
                "is invalid."
            ),
        ) from exc


# ============================================================
# Single-flow analysis + local XAI
# ============================================================

@router.post(
    "/analyze/network",
    response_model=
        NetworkAnalysisResponse,
    summary="Analyze a network flow",
    description=(
        "Runs the frozen LightGBM network intrusion "
        "detector on exactly 77 CICIDS-style numerical "
        "features and returns native additive local "
        "feature contributions."
    ),
)
def analyze_network(
    payload: NetworkAnalysisRequest,
    request: Request,
) -> NetworkAnalysisResponse:

    detector = (
        _get_detector(
            request
        )
    )


    try:

        result = detector.analyze(
            features=payload.features,
        )


        return (
            NetworkAnalysisResponse(
                **result
            )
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
                "Network analysis failed."
            ),
        ) from exc


# ============================================================
# CSV batch analysis
# ============================================================

async def _read_network_csv(file: UploadFile) -> pd.DataFrame:
    filename = (
        file.filename
        or ""
    )


    if (
        filename
        and
        not filename.lower()
        .endswith(".csv")
    ):

        raise HTTPException(
            status_code=400,
            detail=(
                "Uploaded file must "
                "have a .csv extension."
            ),
        )


    # Read one byte beyond the limit so we
    # can detect oversized uploads.
    content = await file.read(
        MAX_CSV_BYTES + 1
    )


    if not content:

        raise HTTPException(
            status_code=400,
            detail=(
                "Uploaded CSV is empty."
            ),
        )


    if len(content) > MAX_CSV_BYTES:

        raise HTTPException(
            status_code=413,
            detail=(
                "CSV exceeds the "
                "10 MB upload limit."
            ),
        )


    try:

        frame = pd.read_csv(
            io.BytesIO(
                content
            ),
            encoding="utf-8-sig",
        )

    except Exception as exc:

        raise HTTPException(
            status_code=400,
            detail=(
                "Could not parse CSV file."
            ),
        ) from exc


    if frame.empty:

        raise HTTPException(
            status_code=400,
            detail=(
                "CSV contains no data rows."
            ),
        )


    if len(frame) > MAX_CSV_ROWS:

        raise HTTPException(
            status_code=413,
            detail=(
                "CSV contains too many rows. "
                f"Maximum is {MAX_CSV_ROWS}."
            ),
        )


    if frame.columns.duplicated().any():

        duplicates = (
            frame.columns[
                frame.columns.duplicated()
            ]
            .tolist()
        )


        raise HTTPException(
            status_code=400,
            detail=(
                "CSV contains duplicate "
                "column names: "
                + ", ".join(
                    map(
                        str,
                        duplicates,
                    )
                )
            ),
        )


    return frame


def _check_network_columns(frame: pd.DataFrame, feature_names: list[str]) -> None:
    missing = [
        feature
        for feature
        in feature_names
        if feature not in frame.columns
    ]


    if missing:

        preview = ", ".join(
            missing[:10]
        )

        suffix = (
            "..."
            if len(missing) > 10
            else ""
        )


        raise HTTPException(
            status_code=400,
            detail=(
                "CSV is missing frozen "
                "Network features: "
                f"{preview}{suffix}"
            ),
        )


@router.post(
    "/analyze/network/csv",
    response_model=
        NetworkBatchResponse,
    summary="Analyze a Network CSV",
    description=(
        "Uploads a CSV containing the 77 frozen "
        "CICIDS-style numerical features and performs "
        "vectorized LightGBM inference. Additional "
        "metadata columns are ignored."
    ),
)
async def analyze_network_csv(
    request: Request,

    file: UploadFile = File(
        ...,
        description=(
            "CSV containing all 77 frozen "
            "Network feature columns."
        ),
    ),
) -> NetworkBatchResponse:

    detector = (
        _get_detector(
            request
        )
    )
    frame = await _read_network_csv(file)
    _check_network_columns(frame, detector.feature_names)

    ignored_columns = [
        str(column)
        for column
        in frame.columns
        if column
        not in detector.feature_names
    ]


    try:

        results = (
            detector.analyze_batch(
                frame
            )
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
                "Network CSV analysis "
                "failed."
            ),
        ) from exc


    attack_count = sum(
        result[
            "malicious"
        ]
        for result
        in results
    )


    benign_count = (
        len(results)
        -
        attack_count
    )


    attack_rate = float(
        attack_count
        /
        len(results)
    )


    return NetworkBatchResponse(
        detector="network",

        rows_received=
            len(results),

        benign_count=
            benign_count,

        attack_count=
            attack_count,

        attack_rate=
            attack_rate,

        threshold=
            detector.threshold,

        model=
            detector.model_name,

        ignored_columns=
            ignored_columns,

        results=
            results,
    )


@router.post(
    "/network/csv/row",
    response_model=NetworkAnalysisRequest,
    summary="Get the model features for one Network CSV row",
)
async def get_network_csv_row(
    request: Request,
    row_number: int = Query(ge=1, le=MAX_CSV_ROWS),
    file: UploadFile = File(...),
) -> NetworkAnalysisRequest:
    detector = _get_detector(request)
    frame = await _read_network_csv(file)
    _check_network_columns(frame, detector.feature_names)

    if row_number > len(frame):
        raise HTTPException(status_code=404, detail="CSV flow row was not found.")

    try:
        model_frame = detector.prepare_batch_frame(frame)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    row = model_frame.iloc[row_number - 1]
    return NetworkAnalysisRequest(
        features={name: float(value) for name, value in row.items()},
    )
