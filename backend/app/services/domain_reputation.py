from __future__ import annotations

import csv
from pathlib import Path
from typing import Any


class DomainReputationService:
    """
    Offline domain-popularity/reputation context.

    This does NOT prove that a domain is safe.

    The service uses a frozen Tranco subset as contextual
    evidence alongside the independent ML detector.
    """

    def __init__(
        self,
        csv_path: Path,
    ) -> None:

        self.csv_path = csv_path

        self.domain_ranks: dict[
            str,
            int,
        ] = {}

        self._load()


    def _load(
        self,
    ) -> None:

        if not self.csv_path.exists():

            raise RuntimeError(
                "Domain reputation dataset "
                f"not found: {self.csv_path}"
            )


        with self.csv_path.open(
            "r",
            encoding="utf-8",
            newline="",
        ) as file:

            reader = csv.DictReader(
                file
            )


            for row in reader:

                domain = (
                    str(
                        row.get(
                            "domain",
                            "",
                        )
                    )
                    .strip()
                    .lower()
                    .rstrip(".")
                )


                try:

                    rank = int(
                        row.get(
                            "rank",
                            "",
                        )
                    )

                except (
                    TypeError,
                    ValueError,
                ):

                    continue


                if domain:

                    self.domain_ranks[
                        domain
                    ] = rank


        if not self.domain_ranks:

            raise RuntimeError(
                "Domain reputation dataset "
                "contained no valid domains."
            )


    @property
    def domain_count(
        self,
    ) -> int:

        return len(
            self.domain_ranks
        )


    def lookup(
        self,
        registrable_domain: str,
    ) -> dict[str, Any]:

        domain = (
            registrable_domain
            .strip()
            .lower()
            .rstrip(".")
        )


        rank = (
            self.domain_ranks
            .get(
                domain
            )
        )


        if rank is None:

            return {
                "domain":
                    domain,

                "listed":
                    False,

                "rank":
                    None,

                "tier":
                    "unlisted",

                "source":
                    "Tranco frozen deployment list",
            }


        if rank <= 1_000:

            tier = (
                "very_high_reputation"
            )

        else:

            tier = (
                "high_reputation"
            )


        return {
            "domain":
                domain,

            "listed":
                True,

            "rank":
                rank,

            "tier":
                tier,

            "source":
                "Tranco frozen deployment list",
        }