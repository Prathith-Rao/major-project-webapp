from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType
from typing import Any

import numpy as np
import pandas as pd
import tldextract


class URLDetector:
    """
    Inference service for the frozen Random Forest URL detector.

    The original frozen URL feature extractor is loaded directly
    from model_artifacts/url_feature_extractor.py.

    No feature definitions are recreated in the web application.
    """

    def __init__(
        self,
        artifact: Any,
        extractor_path: Path,
    ) -> None:

        self.artifact = artifact

        self.classifier = artifact.classifier

        self.threshold = float(
            artifact.default_research_threshold
        )

        self.model_name = str(
            artifact.model_name
        )

        self.feature_names = list(
            artifact.feature_names
        )

        # ----------------------------------------------------
        # Load the exact frozen Python feature extractor.
        # ----------------------------------------------------

        self.extractor = self._load_extractor(
            extractor_path
        )

        # ----------------------------------------------------
        # Use tldextract's bundled Public Suffix List snapshot.
        #
        # suffix_list_urls=() prevents network access and makes
        # inference deterministic/offline-friendly.
        # ----------------------------------------------------

        self.domain_extractor = (
            tldextract.TLDExtract(
                suffix_list_urls=()
            )
        )

        self._validate_contract()


    @staticmethod
    def _load_extractor(
        extractor_path: Path,
    ) -> ModuleType:

        if not extractor_path.exists():
            raise RuntimeError(
                "Frozen URL feature extractor "
                f"was not found at: {extractor_path}"
            )

        spec = (
            importlib.util.spec_from_file_location(
                "frozen_url_feature_extractor",
                extractor_path,
            )
        )

        if (
            spec is None
            or spec.loader is None
        ):
            raise RuntimeError(
                "Unable to create import specification "
                "for frozen URL feature extractor."
            )

        module = (
            importlib.util.module_from_spec(
                spec
            )
        )

        spec.loader.exec_module(
            module
        )

        return module


    def _validate_contract(
        self,
    ) -> None:

        if not hasattr(
            self.extractor,
            "extract_url_features",
        ):
            raise RuntimeError(
                "URL extractor does not expose "
                "extract_url_features()."
            )

        if not hasattr(
            self.extractor,
            "feature_names",
        ):
            raise RuntimeError(
                "URL extractor does not expose "
                "feature_names()."
            )


        extractor_features = list(
            self.extractor.feature_names()
        )


        # ----------------------------------------------------
        # This is critical:
        #
        # extractor order must match the exact order stored
        # with the trained Random Forest.
        # ----------------------------------------------------

        if (
            extractor_features
            !=
            self.feature_names
        ):
            raise RuntimeError(
                "Frozen URL extractor feature order "
                "does not match the trained model artifact."
            )


        if len(
            self.feature_names
        ) != 49:
            raise RuntimeError(
                "URL detector expected 49 frozen features, "
                f"but found {len(self.feature_names)}."
            )


        # ----------------------------------------------------
        # Ensure malicious class 1 exists.
        # ----------------------------------------------------

        classes = np.asarray(
            self.classifier.classes_
        )


        matches = np.where(
            classes == 1
        )[0]


        if len(matches) != 1:
            raise RuntimeError(
                "URL classifier does not contain exactly "
                "one malicious class labelled 1."
            )


        self.positive_class_index = int(
            matches[0]
        )


    def _registrable_domain(
        self,
        url: str,
    ) -> str:

        # ----------------------------------------------------
        # Reuse the frozen parser so hostname interpretation
        # matches the feature extractor.
        # ----------------------------------------------------

        parsed = (
            self.extractor.parse_url(
                url
            )
        )

        hostname = (
            parsed.hostname or ""
        ).lower()


        if not hostname:
            return ""


        try:

            extracted = (
                self.domain_extractor(
                    hostname
                )
            )

            registrable = (
                extracted
                .top_domain_under_public_suffix
            )

        except Exception:

            registrable = ""


        # ----------------------------------------------------
        # IP addresses / unusual hosts may not have a normal
        # public-suffix result. The frozen extractor already
        # has a conservative hostname fallback.
        # ----------------------------------------------------

        if not registrable:
            registrable = hostname


        return registrable.lower()


    def extract_features(
        self,
        url: str,
    ) -> tuple[pd.DataFrame, str]:

        cleaned_url = (
            url.strip()
        )


        if not cleaned_url:
            raise ValueError(
                "URL must not be empty."
            )


        registrable_domain = (
            self._registrable_domain(
                cleaned_url
            )
        )


        features = (
            self.extractor
            .extract_url_features(
                cleaned_url,
                registrable_domain,
            )
        )


        if not isinstance(
            features,
            dict,
        ):
            raise RuntimeError(
                "Frozen URL extractor did not "
                "return a dictionary."
            )


        extracted_names = list(
            features.keys()
        )


        # ----------------------------------------------------
        # Do not silently reorder mismatched feature sets.
        # A mismatch indicates a deployment error.
        # ----------------------------------------------------

        if (
            extracted_names
            !=
            self.feature_names
        ):
            raise RuntimeError(
                "Extracted URL feature order does not "
                "match the frozen model feature order."
            )


        values = [
            float(
                features[name]
            )
            for name
            in self.feature_names
        ]


        array = np.asarray(
            values,
            dtype=np.float64,
        )


        if not np.all(
            np.isfinite(
                array
            )
        ):
            raise RuntimeError(
                "URL feature extraction produced "
                "non-finite values."
            )


        frame = pd.DataFrame(
            [values],
            columns=self.feature_names,
        )


        return (
            frame,
            registrable_domain,
        )

    def analyze(
        self,
        *,
        url: str,
    ) -> dict[str, Any]:

        frame, registrable_domain = (
            self.extract_features(
                url
            )
        )


        probabilities = (
            self.classifier
            .predict_proba(
                frame
            )[0]
        )


        malicious_probability = float(
            probabilities[
                self.positive_class_index
            ]
        )


        malicious = bool(
            malicious_probability
            >=
            self.threshold
        )


        prediction = (
            "malicious"
            if malicious
            else "benign"
        )


        # --------------------------------------------------------
        # Deployment-time structural safeguards.
        #
        # These are already part of the frozen 49-feature
        # representation. No new model features are being created.
        # --------------------------------------------------------

        row = frame.iloc[0]


        structural_flags = {

            "hostname_is_ip":
                bool(
                    row[
                        "hostname_is_ip"
                    ]
                    > 0
                ),

            "hostname_has_punycode":
                bool(
                    row[
                        "hostname_has_punycode"
                    ]
                    > 0
                ),

            "has_userinfo":
                bool(
                    row[
                        "has_userinfo"
                    ]
                    > 0
                ),

            "nonstandard_port":
                bool(
                    row[
                        "nonstandard_port"
                    ]
                    > 0
                ),

            "encoded_separator":
                bool(
                    row[
                        "encoded_separator_count"
                    ]
                    > 0
                ),

            "at_symbol":
                bool(
                    row[
                        "at_count"
                    ]
                    > 0
                ),
        }


        return {
            "prediction":
                prediction,

            "malicious":
                malicious,

            "malicious_probability":
                malicious_probability,

            "threshold":
                self.threshold,

            "model":
                self.model_name,

            "feature_count":
                len(
                    self.feature_names
                ),

            "registrable_domain":
                registrable_domain,

            "structural_flags":
                structural_flags,
        }
        