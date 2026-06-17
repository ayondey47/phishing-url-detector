"""Command-line interface for the phishing-URL detector.

Usage:
    python cli.py "http://paypal.com.secure-login.tk/account"
    python cli.py --file sample_data/urls.txt
"""

from __future__ import annotations

import argparse

from phishdetect import score_url


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Score URLs for phishing risk using structural heuristics."
    )
    parser.add_argument("urls", nargs="*", help="One or more URLs to score")
    parser.add_argument("--file", "-f", help="Path to a file with one URL per line")
    parser.add_argument("--min-level", choices=["low", "medium", "high"],
                        default="low", help="Only print URLs at/above this risk level")
    args = parser.parse_args(argv)

    urls = list(args.urls)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            urls.extend(line.strip() for line in fh if line.strip())
    if not urls:
        parser.error("provide URLs as arguments or via --file")

    order = {"low": 0, "medium": 1, "high": 2}
    flagged = False
    for url in urls:
        result = score_url(url)
        if order[result.level] >= order[args.min_level]:
            print(result.summary())
            print()
        if result.level == "high":
            flagged = True

    return 1 if flagged else 0


if __name__ == "__main__":
    raise SystemExit(main())
