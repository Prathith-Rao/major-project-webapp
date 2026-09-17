from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd


class EmailDetector:
    """
    Inference service for the frozen Email phishing model.

    The fitted ColumnTransformer performs all TF-IDF
    preprocessing exactly as it did during research training.
    """

    def __init__(
        self,
        artifact: Any,
    ) -> None:

        self.vectorizer = artifact.vectorizer
        self.classifier = artifact.classifier

        self.threshold = float(
            artifact.default_research_threshold
        )

        self.feature_mode = str(
            artifact.feature_mode
        )

        self.model_type = str(
            artifact.model_type
        )

        # ----------------------------------------------------
        # Build the exact 145,000 feature-name ordering
        # corresponding to the trained classifier.
        # ----------------------------------------------------

        self.feature_names = (
            self._build_feature_names()
        )


    def _build_feature_names(
        self,
    ) -> np.ndarray:

        names: list[str] = []

        for (
            transformer_name,
            transformer,
            _columns,
        ) in self.vectorizer.transformers_:

            # ColumnTransformer includes a synthetic
            # "remainder" entry. It was not used by the model.
            if transformer_name == "remainder":
                continue

            if transformer == "drop":
                continue

            if not hasattr(
                transformer,
                "get_feature_names_out",
            ):
                raise RuntimeError(
                    "Email transformer "
                    f"{transformer_name!r} "
                    "does not expose feature names."
                )

            transformer_features = (
                transformer.get_feature_names_out()
            )

            names.extend(
                [
                    f"{transformer_name}__{feature}"
                    for feature in transformer_features
                ]
            )


        feature_names = np.asarray(
            names,
            dtype=object,
        )


        expected_features = int(
            self.classifier.coef_.shape[1]
        )


        if (
            len(feature_names)
            != expected_features
        ):
            raise RuntimeError(
                "Email feature-name count "
                "does not match classifier dimension: "
                f"{len(feature_names)} "
                f"!= {expected_features}"
            )


        return feature_names


    @staticmethod
    def _source_from_feature(
        feature_name: str,
    ) -> str:

        if feature_name.startswith(
            "body_word__"
        ):
            return "body_word"

        if feature_name.startswith(
            "body_char__"
        ):
            return "body_character"

        if feature_name.startswith(
            "subject_word__"
        ):
            return "subject_word"

        return "unknown"


    @staticmethod
    def _display_feature(
        feature_name: str,
    ) -> str:

        if "__" in feature_name:

            return feature_name.split(
                "__",
                1,
            )[1]

        return feature_name


    def analyze(
        self,
        *,
        subject: str,
        body: str,
        top_k: int = 10,
    ) -> dict[str, Any]:

        # ----------------------------------------------------
        # IMPORTANT:
        # These column names must remain exactly "subject"
        # and "body" because the fitted ColumnTransformer
        # expects those names.
        # ----------------------------------------------------

        frame = pd.DataFrame(
            [
                {
                    "subject":
                        subject or "",

                    "body":
                        body or "",
                }
            ]
        )


        # Existing fitted TF-IDF preprocessing.
        transformed = (
            self.vectorizer.transform(
                frame
            )
        )


        # Project convention:
        # classifier class 1 = phishing
        phishing_probability = float(
            self.classifier.predict_proba(
                transformed
            )[0, 1]
        )


        malicious = bool(
            phishing_probability
            >=
            self.threshold
        )


        prediction = (
            "phishing"
            if malicious
            else "legitimate"
        )


        # ====================================================
        # EXACT EMAIL EXPLAINABILITY
        #
        # contribution_j = x_j * beta_j
        #
        # This is the same attribution method used in the
        # research notebook.
        # ====================================================

        row = transformed.getrow(0)

        active_indices = row.indices
        active_values = row.data

        coefficients = (
            self.classifier.coef_[0]
        )


        contributions = (
            active_values
            *
            coefficients[
                active_indices
            ]
        )


        if len(contributions) > 0:

            ranked_positions = np.argsort(
                np.abs(
                    contributions
                )
            )[::-1][:top_k]

        else:

            ranked_positions = np.asarray(
                [],
                dtype=int,
            )


        top_features: list[
            dict[str, Any]
        ] = []


        for position in ranked_positions:

            feature_index = int(
                active_indices[position]
            )

            full_feature_name = str(
                self.feature_names[
                    feature_index
                ]
            )


            top_features.append(
                {
                    "feature":
                        self._display_feature(
                            full_feature_name
                        ),

                    "source":
                        self._source_from_feature(
                            full_feature_name
                        ),

                    "value":
                        float(
                            active_values[
                                position
                            ]
                        ),

                    "contribution":
                        float(
                            contributions[
                                position
                            ]
                        ),
                }
            )


        return {
            "detector":
                "email",

            "prediction":
                prediction,

            "malicious":
                malicious,

            "phishing_probability":
                phishing_probability,

            "threshold":
                self.threshold,

            "model":
                self.model_type,

            "feature_mode":
                self.feature_mode,

            "explanation": {
                "method":
                    (
                        "Exact linear contribution "
                        "(TF-IDF × Logistic Regression "
                        "coefficient)"
                    ),

                "top_features":
                    top_features,
            },

            "warning":
                (
                    "This result is a model prediction "
                    "and does not establish that the "
                    "message represents a literal "
                    "zero-day attack."
                ),
        }