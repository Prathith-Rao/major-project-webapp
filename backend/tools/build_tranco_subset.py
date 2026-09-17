from __future__ import annotations

import csv
import sys
from pathlib import Path


DEFAULT_TOP_N = 10_000


def main() -> None:

    if len(sys.argv) < 2:
        print(
            "Usage:\n"
            "python tools/build_tranco_subset.py "
            "<path-to-top-1m.csv> [top_n]"
        )
        raise SystemExit(1)

    source_path = Path(
        sys.argv[1]
    ).expanduser().resolve()

    top_n = (
        int(sys.argv[2])
        if len(sys.argv) >= 3
        else DEFAULT_TOP_N
    )

    if not source_path.exists():
        raise FileNotFoundError(
            f"Tranco source file not found: "
            f"{source_path}"
        )

    if top_n <= 0:
        raise ValueError(
            "top_n must be greater than zero."
        )

    output_path = (
        Path("data")
        / f"tranco_top_{top_n}.csv"
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    rows_written = 0

    with source_path.open(
        "r",
        encoding="utf-8",
        newline="",
    ) as source_file:

        reader = csv.reader(
            source_file
        )

        with output_path.open(
            "w",
            encoding="utf-8",
            newline="",
        ) as output_file:

            writer = csv.writer(
                output_file
            )

            writer.writerow(
                [
                    "rank",
                    "domain",
                ]
            )

            for row in reader:

                if len(row) < 2:
                    continue

                try:
                    rank = int(
                        row[0]
                    )
                except ValueError:
                    continue

                domain = (
                    row[1]
                    .strip()
                    .lower()
                    .rstrip(".")
                )

                if (
                    not domain
                    or rank > top_n
                ):
                    continue

                writer.writerow(
                    [
                        rank,
                        domain,
                    ]
                )

                rows_written += 1

    print(
        f"Wrote {rows_written} domains "
        f"to {output_path.resolve()}"
    )


if __name__ == "__main__":
    main()