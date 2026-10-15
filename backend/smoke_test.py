
from app.services.cwe_classifier import predict_cwe
from app.services.gemini_interpreter import generate_explanation


def test_distilbert():
    print("\n=== DISTILBERT TEST ===")

    description = (
        "An SQL injection vulnerability allows an "
        "attacker to execute arbitrary database queries "
        "through an unsanitized input parameter."
    )

    result = predict_cwe(description, passes=30)

    print("Candidate CWE:", result["candidate_cwe"])
    print("Confidence:", result["confidence"])
    print("Variance:", result["prediction_variance"])
    print(
        "Statistically uncertain:",
        result["statistically_highly_uncertain"],
    )


def test_gemini():
    print("\n=== GEMINI TEST ===")

    # Synthetic model output for an isolated API test.
    # This is not a real detector prediction.
    detector_output = {
        "prediction": "attack",
        "attack_probability": 0.91,
        "top_attack_features": [
            {
                "feature": "Flow Duration",
                "contribution": 0.82,
            },
            {
                "feature": "Total Fwd Packets",
                "contribution": 0.43,
            },
        ],
        "top_benign_features": [
            {
                "feature": "Flow IAT Mean",
                "contribution": -0.19,
            }
        ],
    }

    result = generate_explanation(
        "network",
        detector_output,
    )

    print(result.model_dump_json(indent=2))


if __name__ == "__main__":
    test_distilbert()
    test_gemini()
