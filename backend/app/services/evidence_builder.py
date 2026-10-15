
import json
import math
import re
from typing import Any


# Raw content and identifiers must not be sent
# to the external Gemini API.
PRIVATE_FIELDS = {
    "subject",
    "body",
    "message",
    "content",
    "raw_text",
    "raw_email",
    "raw_message",
    "raw_url",
    "url",
    "original_input",
    "original_text",
    "input",
    "input_data",
    "input_features",
    "feature_vector",
    "request",
    "request_body",
    "payload",
    "source_ip",
    "destination_ip",
    "src_ip",
    "dst_ip",
    "flow_id",
    "ip_address",
    "headers",
    "authorization",
    "password",
    "token",
    "api_key",
}

# Recognize fields describing the model's decision
# and its explanation. These are not raw inputs.
EVIDENCE_HINTS = (
    "prediction",
    "classification",
    "label",
    "probability",
    "confidence",
    "threshold",
    "score",
    "risk",
    "reputation",
    "tranco",
    "disagreement",
    "explanation",
    "contribution",
    "attribution",
    "importance",
    "top_",
    "indicator",
    "flag",
    "signal",
    "suspicious",
    "structural",
)

EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
URL_PATTERN = re.compile(
    r"https?://[^\s\"']+",
    flags=re.IGNORECASE,
)
IP_PATTERN = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)


def safe_string(value: str) -> str:
    text = value[:300]
    text = EMAIL_PATTERN.sub("[email redacted]", text)
    text = URL_PATTERN.sub("[URL redacted]", text)
    text = IP_PATTERN.sub("[IP redacted]", text)
    return text[:160]


def sanitize(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return None

    if isinstance(value, dict):
        cleaned = {}

        for key, item in list(value.items())[:60]:
            name = str(key)

            if name.lower() in PRIVATE_FIELDS:
                continue

            cleaned[name[:80]] = sanitize(
                item, depth + 1
            )

        return cleaned

    if isinstance(value, list):
        return [
            sanitize(item, depth + 1)
            for item in value[:15]
        ]

    if isinstance(value, str):
        return safe_string(value)

    if isinstance(value, bool) or value is None:
        return value

    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return None
        return value

    return None


def build_evidence(
    source: str,
    detector_result: dict,
) -> dict:
    extracted = {}

    def visit(node: Any, path: str = "", depth: int = 0):
        if depth > 6 or len(extracted) >= 45:
            return

        if isinstance(node, dict):
            for key, value in node.items():
                key = str(key)
                lower_key = key.lower()

                if lower_key in PRIVATE_FIELDS:
                    continue

                full_path = f"{path}.{key}" if path else key

                relevant = any(
                    hint in lower_key
                    for hint in EVIDENCE_HINTS
                )

                if relevant:
                    extracted[full_path[:120]] = sanitize(value)
                elif isinstance(value, (dict, list)):
                    visit(value, full_path, depth + 1)

        elif isinstance(node, list):
            for index, item in enumerate(node[:15]):
                visit(item, f"{path}[{index}]", depth + 1)

    visit(detector_result)

    if not extracted:
        extracted = {
            "notice": (
                "The detector returned no recognized "
                "explanation fields."
            )
        }

    # Final size limit for requests sent to Gemini.
    serialized = json.dumps(
        extracted,
        ensure_ascii=True,
        default=str,
    )

    if len(serialized) > 12000:
        # Preserve complete selected fields rather than
        # cutting JSON in the middle.
        limited = {}
        for key, value in extracted.items():
            candidate = {**limited, key: value}
            if len(json.dumps(candidate, default=str)) > 11000:
                break
            limited[key] = value
        extracted = limited

    return {
        "source": source,
        "evidence": extracted,
    }
