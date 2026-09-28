#!/usr/bin/env python3

from __future__ import annotations

import argparse
import os
import re
import sys
from collections import Counter
from typing import Any

from pymongo import MongoClient
from pymongo.collection import Collection
from pymongo.errors import PyMongoError


MONGODB_URI = os.getenv("MONGODB_URI", "mongodb://root:m38SaBVWw9GiaGdDn6_gS@81.68.128.201:30000/admin")
MONGODB_DB = os.getenv("MONGODB_DB", "Hassets")

MONGODB_COLLECTION = os.getenv(
    "MONGODB_COLLECTION",
    "Hassets_latest",
)


VENDOR_PATTERNS: dict[str, tuple[str, ...]] = {
    "FortiGate": (
        r"\bfortigate\b",
        r"\bfortinet\b",
        r"\bfortios\b",
        r"\bforti[\s_-]*gate\b",
    ),
    "MikroTik": (
        r"\bmikrotik\b",
        r"\bmicrotik\b",
        r"\brouteros\b",
        r"\brouter[\s_-]*os\b",
    ),
    "TP-Link": (
        r"\btp[\s_-]*link\b",
        r"\btplink\b",
    ),
    "Juniper": (
        r"\bjuniper\b",
        r"\bjunos\b",
        r"\bj[\s_-]*web\b",
        r"\bjuniper[\s_-]*networks\b",
    ),
    "Zyxel": (
        r"\bzyxel\b",
        r"\bzywall\b",
        r"\busg[\s_-]*flex\b",
        r"\bzld\b",
    ),
}


def build_mongo_filter() -> dict[str, Any]:
    """
    Build a MongoDB filter that only reads records likely to match the target vendors.
    """
    alternatives: list[dict[str, Any]] = []

    for patterns in VENDOR_PATTERNS.values():
        for pattern in patterns:
            alternatives.append(
                {
                    "os_name": {
                        "$regex": pattern,
                        "$options": "i",
                    }
                }
            )

    return {
        "$and": [
            {"os_name": {"$type": "string"}},
            {"$or": alternatives},
        ]
    }


def classify_vendor(os_name: Any) -> str:
    """
    Classify the device vendor from the os_name field.
    """
    text = str(os_name or "").strip()

    for vendor, patterns in VENDOR_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, text, flags=re.IGNORECASE):
                return vendor

    return ""


def get_nested_value(
    document: dict[str, Any],
    dotted_field: str,
) -> Any:
    """
    Read either a top-level field or a dot-separated nested field.

    Examples:
        country
        location.country
        geo.country_code
    """
    value: Any = document

    for key in dotted_field.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(key)

    return value


def normalize_country(value: Any) -> str:
    """
    Normalize the country field to a non-empty string.

    Supported values:
        "US"
        "United States"
        {"code": "US"}
        {"name": "United States"}
    """
    if value is None:
        return ""

    if isinstance(value, dict):
        for key in (
            "country",
        ):
            nested_value = value.get(key)
            if nested_value is not None:
                text = str(nested_value).strip()
                if text:
                    return text

        return ""

    if isinstance(value, (list, tuple, set)):
        for item in value:
            country = normalize_country(item)
            if country:
                return country
        return ""

    return str(value).strip()


def get_ip(document: dict[str, Any]) -> str:
    """
    Read the IP field.
    """
    value = document.get("ip")
    return str(value).strip() if value is not None else ""


def build_projection(country_field: str) -> dict[str, int]:
    """
    Build a projection containing only fields required for the statistics.
    """
    projection = {
        "_id": 0,
        "ip": 1,
        "os_name": 1,
        country_field: 1,
    }

    return projection


def print_table(
    vendor_counts: Counter[str],
    vendor_country_counts: dict[str, Counter[str]],
    top_n: int,
) -> None:
    """
    Print the statistics table to the terminal.
    """
    print()
    print("=" * 100)
    print("Device Vendor and Top Country Statistics")
    print("=" * 100)

    for vendor in VENDOR_PATTERNS:
        total = vendor_counts[vendor]
        top_countries = vendor_country_counts[vendor].most_common(top_n)

        print()
        print(f"{vendor}: {total:,} devices")

        if not top_countries:
            print("  No valid country data")
            continue

        for index, (country, count) in enumerate(
            top_countries,
            start=1,
        ):
            ratio = count / total * 100 if total else 0.0

            print(
                f"  {index}. "
                f"{country:<25} "
                f"{count:>10,} "
                f"({ratio:6.2f}%)"
            )

    print()
    print("=" * 100)


def analyze_vendor_statistics(
    *,
    country_field: str,
    mongo_batch_size: int = 1000,
    top_n: int = 5,
    require_ip: bool = False,
) -> None:
    """
    Count devices by vendor and report the top N countries for each vendor.

    This function performs read-only operations:
        - count_documents
        - find

    It does not perform:
        - delete
        - update
        - insert
        - replace
    """
    if not MONGODB_URI:
        raise RuntimeError(
            "MONGODB_URI is not set. Configure the MongoDB address through an environment variable."
        )

    if mongo_batch_size <= 0:
        raise ValueError("--mongo-batch-size must be greater than 0")

    if top_n <= 0:
        raise ValueError("--top-n must be greater than 0")

    mongo_filter = build_mongo_filter()
    projection = build_projection(country_field)

    client = MongoClient(
        MONGODB_URI,
        serverSelectionTimeoutMS=10_000,
        connectTimeoutMS=10_000,
        socketTimeoutMS=30_000,
        appname="vendor-country-statistics",
    )

    vendor_counts: Counter[str] = Counter()
    vendor_country_counts: dict[str, Counter[str]] = {
        vendor: Counter()
        for vendor in VENDOR_PATTERNS
    }

    scanned_count = 0
    counted_count = 0
    skipped_no_ip = 0
    skipped_no_country = 0
    skipped_unclassified = 0

    try:
        client.admin.command("ping")

        collection: Collection = client[MONGODB_DB][
            MONGODB_COLLECTION
        ]

        matched_count = collection.count_documents(mongo_filter)

        print(
            f"[mongo] database={MONGODB_DB}",
            file=sys.stderr,
        )
        print(
            f"[mongo] collection={MONGODB_COLLECTION}",
            file=sys.stderr,
        )
        print(
            f"[mongo] matched documents={matched_count}",
            file=sys.stderr,
        )
        print(
            f"[mongo] country field={country_field}",
            file=sys.stderr,
        )

        cursor = collection.find(
            mongo_filter,
            projection=projection,
            no_cursor_timeout=True,
        ).batch_size(mongo_batch_size)

        try:
            for document in cursor:
                scanned_count += 1

                vendor = classify_vendor(
                    document.get("os_name")
                )

                if not vendor:
                    skipped_unclassified += 1
                    continue

                if require_ip:
                    ip = get_ip(document)

                    if not ip:
                        skipped_no_ip += 1
                        continue

                vendor_counts[vendor] += 1
                counted_count += 1

                raw_country = get_nested_value(
                    document,
                    country_field,
                )
                country = normalize_country(raw_country)

                if country:
                    vendor_country_counts[vendor][country] += 1
                else:
                    skipped_no_country += 1

                if scanned_count % 10_000 == 0:
                    print(
                        "[progress] "
                        f"scanned={scanned_count}, "
                        f"counted={counted_count}",
                        file=sys.stderr,
                    )

        finally:
            cursor.close()

        print_table(
            vendor_counts=vendor_counts,
            vendor_country_counts=vendor_country_counts,
            top_n=top_n,
        )

        print(
            "[done] "
            f"matched={matched_count}, "
            f"scanned={scanned_count}, "
            f"counted={counted_count}, "
            f"skipped_no_ip={skipped_no_ip}, "
            f"skipped_no_country={skipped_no_country}, "
            f"skipped_unclassified={skipped_unclassified}",
            file=sys.stderr,
        )


    except PyMongoError as exc:
        raise RuntimeError(
            f"MongoDB operation failed: {exc}"
        ) from exc

    finally:
        client.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only statistics for device vendors in MongoDB "
            "and the top countries for each vendor."
        )
    )


    parser.add_argument(
        "--country-field",
        default="country",
        help=(
            "Country field name. Nested fields are supported, for example: "
            "country, country_code, or location.country."
        ),
    )

    parser.add_argument(
        "--mongo-batch-size",
        type=int,
        default=1000,
        help="MongoDB cursor batch size.",
    )

    parser.add_argument(
        "--top-n",
        type=int,
        default=5,
        help="Number of countries shown for each vendor. Default: 5.",
    )

    parser.add_argument(
        "--require-ip",
        action="store_true",
        help="Only count records with a non-empty ip field.",
    )

    args = parser.parse_args()

    analyze_vendor_statistics(
        country_field=args.country_field,
        mongo_batch_size=args.mongo_batch_size,
        top_n=args.top_n,
        require_ip=args.require_ip,
    )


if __name__ == "__main__":
    main()