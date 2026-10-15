
import json
import threading

from functools import lru_cache
from pathlib import Path

import torch

from transformers import (
    AutoTokenizer,
    AutoModelForSequenceClassification,
)


MODEL_DIR = (
    Path(__file__).resolve().parents[2]
    / "model_artifacts"
    / "distilbert_cwe"
)

MODEL_LOCK = threading.Lock()

EXPECTED_CLASSES = [
    "CWE-79",
    "CWE-89",
    "CWE-20",
    "CWE-200",
    "CWE-284",
]


@lru_cache(maxsize=1)
def load_cwe_model():

    required = [
        "model.safetensors",
        "config.json",
        "tokenizer.json",
        "class_mapping.json",
    ]

    for name in required:
        path = MODEL_DIR / name
        if not path.is_file():
            raise FileNotFoundError(
                f"Missing DistilBERT file: {path}"
            )

    with open(
        MODEL_DIR / "class_mapping.json",
        "r",
        encoding="utf-8",
    ) as file:
        class_mapping = {
            int(key): value
            for key, value in json.load(file).items()
        }

    actual_classes = [
        class_mapping[i]
        for i in range(5)
    ]

    if actual_classes != EXPECTED_CLASSES:
        raise ValueError(
            "DistilBERT class mapping mismatch"
        )

    tokenizer = AutoTokenizer.from_pretrained(
        str(MODEL_DIR),
        local_files_only=True,
    )

    model = AutoModelForSequenceClassification.from_pretrained(
        str(MODEL_DIR),
        local_files_only=True,
    )

    if model.config.num_labels != 5:
        raise ValueError(
            "Expected a five-class DistilBERT model"
        )

    model.config.id2label = class_mapping
    model.config.label2id = {
        value: key
        for key, value in class_mapping.items()
    }

    device = torch.device(
        "cuda" if torch.cuda.is_available() else "cpu"
    )

    model.to(device)
    model.eval()

    return tokenizer, model, class_mapping, device


def predict_cwe(
    description: str,
    passes: int = 30,
):

    if not isinstance(description, str) or not description.strip():
        raise ValueError(
            "CWE description cannot be empty"
        )

    if passes < 2 or passes > 100:
        raise ValueError(
            "MC Dropout passes must be between 2 and 100"
        )

    # Lock protects shared model inference mode.
    with MODEL_LOCK:

        tokenizer, model, labels, device = load_cwe_model()

        inputs = tokenizer(
            description,
            return_tensors="pt",
            truncation=True,
            max_length=256,
        ).to(device)

        model.eval()

        # Enable only Dropout layers for stochastic inference.
        for module in model.modules():
            if isinstance(module, torch.nn.Dropout):
                module.train()

        results = []

        try:
            with torch.inference_mode():

                for _ in range(passes):

                    outputs = model(**inputs)

                    probabilities = torch.softmax(
                        outputs.logits,
                        dim=-1,
                    )[0]

                    results.append(
                        probabilities.cpu()
                    )

        finally:
            model.eval()

    predictions = torch.stack(results)

    mean_probs = predictions.mean(dim=0)

    variances = predictions.var(
        dim=0,
        unbiased=False,
    )

    predicted_index = int(
        torch.argmax(mean_probs).item()
    )

    predicted_class = labels[predicted_index]

    confidence = float(
        mean_probs[predicted_index].item()
    )

    variance = float(
        variances[predicted_index].item()
    )

    # Original experimental thresholds.
    # These have not been calibrated on large-scale OOD data.
    low_confidence = confidence < 0.70
    high_variance = variance > 0.001

    highly_uncertain = (
        low_confidence or high_variance
    )

    class_probabilities = {
        labels[i]: float(mean_probs[i].item())
        for i in range(5)
    }

    return {
        "candidate_cwe": predicted_class,
        "confidence": confidence,
        "prediction_variance": variance,
        "class_probabilities": class_probabilities,
        "monte_carlo_passes": passes,
        "low_confidence": low_confidence,
        "high_variance": high_variance,
        "statistically_highly_uncertain": highly_uncertain,
        "uncertainty_thresholds": {
            "confidence_below": 0.70,
            "variance_above": 0.001,
        },
    }
