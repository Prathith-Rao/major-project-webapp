from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd


class NetworkDetector:
    """
    Inference service for the frozen LightGBM
    CICIDS2017 network intrusion detector.

    Feature names and ordering come directly from
    the frozen model artifact.
    """

    def __init__(
        self,
        artifact: Any,
    ) -> None:

        self.artifact = artifact

        self.classifier = (
            artifact.classifier
        )

        self.feature_names = list(
            artifact.feature_names
        )

        self.n_features = int(
            artifact.n_features
        )

        self.threshold = float(
            artifact.default_research_threshold
        )

        self.model_name = str(
            artifact.model_name
        )

        self._validate_contract()


    def _validate_contract(
        self,
    ) -> None:

        if (
            len(self.feature_names)
            != self.n_features
        ):
            raise RuntimeError(
                "Network feature count mismatch: "
                f"{len(self.feature_names)} "
                f"!= {self.n_features}"
            )


        if self.n_features != 77:

            raise RuntimeError(
                "Frozen Network detector "
                "expected 77 features, "
                f"but found {self.n_features}."
            )


        classes = np.asarray(
            self.classifier.classes_
        )


        matches = np.where(
            classes == 1
        )[0]


        if len(matches) != 1:

            raise RuntimeError(
                "Network classifier does not "
                "contain exactly one attack "
                "class labelled 1."
            )


        self.positive_class_index = int(
            matches[0]
        )


    def _build_frame(
        self,
        features: dict[str, float],
    ) -> pd.DataFrame:

        supplied = set(
            features.keys()
        )

        expected = set(
            self.feature_names
        )


        missing = sorted(
            expected - supplied
        )

        extra = sorted(
            supplied - expected
        )


        if missing:

            preview = ", ".join(
                missing[:10]
            )

            suffix = (
                "..."
                if len(missing) > 10
                else ""
            )

            raise ValueError(
                "Missing Network features: "
                f"{preview}{suffix}"
            )


        if extra:

            preview = ", ".join(
                extra[:10]
            )

            suffix = (
                "..."
                if len(extra) > 10
                else ""
            )

            raise ValueError(
                "Unexpected Network features: "
                f"{preview}{suffix}"
            )


        # ----------------------------------------------------
        # Critical:
        # Always rebuild values in the exact frozen ordering.
        # Never trust JSON dictionary order.
        # ----------------------------------------------------

        values = []

        for feature_name in self.feature_names:

            try:

                value = float(
                    features[
                        feature_name
                    ]
                )

            except (
                TypeError,
                ValueError,
            ) as exc:

                raise ValueError(
                    "Feature "
                    f"{feature_name!r} "
                    "must be numeric."
                ) from exc


            if not np.isfinite(
                value
            ):

                raise ValueError(
                    "Feature "
                    f"{feature_name!r} "
                    "must be finite."
                )


            values.append(
                value
            )


        return pd.DataFrame(
            [values],
            columns=self.feature_names,
        )


    def analyze(
        self,
        *,
        features: dict[str, float],
        top_k: int = 10,
    ) -> dict[str, Any]:

        frame = self._build_frame(
            features
        )


        # ====================================================
        # Prediction
        # ====================================================

        probabilities = (
            self.classifier
            .predict_proba(
                frame
            )[0]
        )


        attack_probability = float(
            probabilities[
                self.positive_class_index
            ]
        )


        malicious = bool(
            attack_probability
            >=
            self.threshold
        )


        prediction = (
            "attack"
            if malicious
            else "benign"
        )


        # ====================================================
        # Native LightGBM local additive contributions
        #
        # For binary classification:
        #
        # sum(feature contributions + bias)
        # = raw model score / logit
        #
        # Positive contribution -> pushes toward attack.
        # Negative contribution -> pushes toward benign.
        # ====================================================

        contribution_matrix = (
            self.classifier.predict(
                frame,
                pred_contrib=True,
            )
        )


        contribution_matrix = np.asarray(
            contribution_matrix,
            dtype=np.float64,
        )


        if (
            contribution_matrix.ndim != 2
            or
            contribution_matrix.shape[0] != 1
            or
            contribution_matrix.shape[1]
            != self.n_features + 1
        ):

            raise RuntimeError(
                "Unexpected LightGBM "
                "contribution output shape: "
                f"{contribution_matrix.shape}"
            )


        feature_contributions = (
            contribution_matrix[
                0,
                :-1
            ]
        )

        bias = float(
            contribution_matrix[
                0,
                -1
            ]
        )


        # ----------------------------------------------------
        # Verify additive reconstruction.
        # ----------------------------------------------------

        raw_score = float(
            np.sum(
                feature_contributions
            )
            + bias
        )


        reconstructed_probability = float(
            1.0
            /
            (
                1.0
                +
                np.exp(
                    -np.clip(
                        raw_score,
                        -709,
                        709,
                    )
                )
            )
        )


        if not np.isclose(
            reconstructed_probability,
            attack_probability,
            rtol=1e-6,
            atol=1e-8,
        ):

            raise RuntimeError(
                "Network XAI contributions "
                "failed probability reconstruction."
            )


        # ----------------------------------------------------
        # Rank by absolute local influence.
        # ----------------------------------------------------

        order = np.argsort(
            np.abs(
                feature_contributions
            )
        )[::-1][:top_k]


        row = frame.iloc[0]

        top_features = []


        for index in order:

            feature_name = (
                self.feature_names[
                    int(index)
                ]
            )

            contribution = float(
                feature_contributions[
                    index
                ]
            )


            top_features.append(
                {
                    "feature":
                        feature_name,

                    "value":
                        float(
                            row[
                                feature_name
                            ]
                        ),

                    "contribution":
                        contribution,

                    "direction":
                        (
                            "attack"
                            if contribution > 0
                            else "benign"
                        ),
                }
            )


        return {

            "detector":
                "network",

            "prediction":
                prediction,

            "malicious":
                malicious,

            "attack_probability":
                attack_probability,

            "threshold":
                self.threshold,

            "model":
                self.model_name,

            "feature_count":
                self.n_features,

            "explanation": {

                "method":
                    (
                        "Native LightGBM additive "
                        "feature contributions "
                        "(pred_contrib=True)"
                    ),

                "top_features":
                    top_features,
            },

            "warning":
                (
                    "This result is a model prediction "
                    "from CICIDS-style numerical flow "
                    "features. It does not identify a "
                    "specific attack family or establish "
                    "that an event is a literal zero-day "
                    "attack."
                ),
        }
    def prepare_batch_frame(self, frame: pd.DataFrame) -> pd.DataFrame:
        """Validate and order the CSV values supplied to LightGBM."""
        if frame.empty:
            raise ValueError(
                "Network CSV contains no rows."
            )


        missing = [
            feature
            for feature in self.feature_names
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

            raise ValueError(
                "Missing Network features: "
                f"{preview}{suffix}"
            )


        # --------------------------------------------------------
        # Exact frozen ordering.
        # --------------------------------------------------------

        model_frame = frame[
            self.feature_names
        ].copy()


        # --------------------------------------------------------
        # Force numerical representation.
        # --------------------------------------------------------

        for feature_name in self.feature_names:

            model_frame[
                feature_name
            ] = pd.to_numeric(
                model_frame[
                    feature_name
                ],
                errors="coerce",
            )


        values = model_frame.to_numpy(
            dtype=np.float64
        )


        if not np.all(
            np.isfinite(
                values
            )
        ):

            bad_locations = np.argwhere(
                ~np.isfinite(
                    values
                )
            )

            first_bad = bad_locations[0]

            row_index = int(
                first_bad[0]
            )

            feature_index = int(
                first_bad[1]
            )

            feature_name = (
                self.feature_names[
                    feature_index
                ]
            )

            raise ValueError(
                "Network CSV contains a missing, "
                "non-numeric, or non-finite value "
                f"at row {row_index + 1}, "
                f"feature {feature_name!r}."
            )


        return model_frame

    def analyze_batch(
        self,
        frame: pd.DataFrame,
    ) -> list[dict[str, Any]]:
        """
        Batch Network inference without per-row XAI.

        The DataFrame must already contain all 77 frozen
        features. Columns are explicitly reordered to the
        trained model's frozen feature order.
        """

        model_frame = self.prepare_batch_frame(frame)

        # ========================================================
        # Vectorized LightGBM inference
        # ========================================================

        probabilities = (
            self.classifier.predict_proba(
                model_frame
            )
        )


        attack_probabilities = (
            probabilities[
                :,
                self.positive_class_index
            ]
        )


        malicious_flags = (
            attack_probabilities
            >=
            self.threshold
        )


        results: list[
            dict[str, Any]
        ] = []


        for index, (
            probability,
            malicious,
        ) in enumerate(
            zip(
                attack_probabilities,
                malicious_flags,
            ),
            start=1,
        ):

            is_attack = bool(
                malicious
            )


            results.append(
                {
                    "row_number":
                        index,

                    "prediction":
                        (
                            "attack"
                            if is_attack
                            else "benign"
                        ),

                    "malicious":
                        is_attack,

                    "attack_probability":
                        float(
                            probability
                        ),
                }
            )


        return results