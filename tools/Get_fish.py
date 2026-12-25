#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Incrementally export new vulnerability assets from MongoDB, deduplicated by IP.

Requires: pip install pymongo
Set MONGODB_URI in the environment before running.
"""

import csv
import json
import os
import sys
import tempfile
from datetime import datetime
from collections import Counter
from pathlib import Path

from pymongo import DESCENDING, MongoClient
from pymongo.errors import PyMongoError

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mongo_env import resolve_mongodb_uri

DB_NAME = "Hassets"
COLLECTION_NAME = "Hassets_latest"
OUTPUT_DIR = Path(__file__).resolve().parent.parent / "fish"
TODAY = datetime.now().strftime("%Y-%m-%d")
OUTPUT_CSV = OUTPUT_DIR / f"PX-fish_{TODAY}.csv"
FILE_PATTERN = "PX-fish_*.csv"

TARGET_COUNTRIES = [
    "US", "CA", "MX",
    "BZ", "CR", "SV", "GT", "HN", "NI", "PA",
    "AG", "BS", "BB", "CU", "DM", "DO", "GD",
    "HT", "JM", "KN", "LC", "VC", "TT",
    "AR", "BO", "BR", "CL", "CO", "EC",
    "GY", "PY", "PE", "SR", "UY", "VE",
]

OUTPUT_FIELDS = [
    "ip", "domain_name", "country", "asn", "as_name", "service_name",
    "poc_severity", "os_device_type", "os_name", "org_name",
    "org_category", "poc_map", "timestamp",
]

QUERY = {
    "country": {"$in": TARGET_COUNTRIES},
    "poc_map": {"$exists": True, "$nin": [None, "", [], {}]},
}
PROJECTION = {
    "_id": 0, "ip": 1, "domain_name": 1, "country": 1,
    "asn": 1, "as_name": 1, "services.service_name": 1,
    "poc_severity": 1, "os_device_type": 1, "os_name": 1,
    "org_name": 1, "org_category": 1, "poc_map": 1, "timestamp": 1,
}


def nonempty_poc(value):
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, dict)):
        return bool(value)
    return True


def normalize_ip(value):
    """Use a consistent textual IP representation for CSV comparisons."""
    return str(value).strip() if value is not None else ""


def service_names(services):
    if isinstance(services, dict):
        services = [services]
    if not isinstance(services, list):
        return ""
    names = []
    seen = set()
    for service in services:
        if not isinstance(service, dict):
            continue
        value = service.get("service_name")
        for item in (value if isinstance(value, list) else [value]):
            if item is not None and str(item).strip():
                name = str(item)
                if name not in seen:
                    seen.add(name)
                    names.append(name)
    return ";".join(names)


def format_timestamp(value):
    if value is None or value == "":
        return ""
    try:
        if isinstance(value, datetime):
            return value.strftime("%Y-%m-%d")
        stamp = float(value)
        if stamp > 10**12:
            stamp /= 1000.0
        return datetime.fromtimestamp(stamp).strftime("%Y-%m-%d")
    except (ValueError, TypeError, OverflowError, OSError):
        return str(value)


def csv_value(value):
    if value is None:
        return ""
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, default=str)
    return str(value)


def build_row(doc, ip):
    row = {field: doc.get(field, "") for field in OUTPUT_FIELDS}
    row["ip"] = ip
    row["service_name"] = service_names(doc.get("services", []))
    row["timestamp"] = format_timestamp(doc.get("timestamp"))
    return {key: csv_value(value) for key, value in row.items()}


def read_csv_rows(path, retain_rows=False):
    """Read IPs, and optionally keep rows for same-day re-runs.

    Raise on a missing IP column or malformed CSV rather than silently
    skipping the file and accidentally re-exporting old assets.
    """
    ips = set()
    rows = []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or "ip" not in reader.fieldnames:
            raise ValueError(f"CSV missing 'ip' column: {path}")
        if retain_rows and not set(OUTPUT_FIELDS).issubset(reader.fieldnames):
            raise ValueError(f"Today's CSV is missing expected columns: {path}")
        for row in reader:
            if None in row:
                raise ValueError(f"Malformed CSV row in {path}")
            ip = normalize_ip(row.get("ip"))
            if not ip or ip in ips:
                continue
            ips.add(ip)
            if retain_rows:
                rows.append({key: row.get(key, "") for key in OUTPUT_FIELDS})
    return ips, rows


def main():
    # 本地 mongo_env 支持只读账号内置默认串；旧版本没有该参数时回退到通用解析
    try:
        uri = resolve_mongodb_uri(readonly=True)
    except TypeError:
        uri = resolve_mongodb_uri()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    historical_ips = set()
    historical_files = 0
    for path in sorted(OUTPUT_DIR.glob(FILE_PATTERN)):
        if path.resolve() == OUTPUT_CSV.resolve():
            continue
        file_ips, _ = read_csv_rows(path)
        historical_ips.update(file_ips)
        historical_files += 1

    today_rows = []
    today_ips = set()
    if OUTPUT_CSV.exists():
        today_ips, today_rows = read_csv_rows(OUTPUT_CSV, retain_rows=True)

    print(f"[+] Historical CSV files : {historical_files}")
    print(f"[+] Historical unique IPs: {len(historical_ips):,}")
    print(f"[+] Today's existing IPs : {len(today_ips):,}")
    print(f"[+] Output               : {OUTPUT_CSV}")

    stats = {"examined": 0, "historical": 0, "same_day": 0,
             "current_dup": 0, "empty_ip": 0, "empty_poc": 0, "new": 0}
    exported_ips = set()
    new_by_country = Counter()
    tmp_path = None

    try:
        with MongoClient(uri, serverSelectionTimeoutMS=10000,
                         connectTimeoutMS=10000, socketTimeoutMS=120000) as client:
            client.admin.command("ping")
            col = client[DB_NAME][COLLECTION_NAME]
            # Newest record per IP first; requires timestamp values of consistent type.
            cursor = col.find(QUERY, PROJECTION, no_cursor_timeout=True).sort(
                "timestamp", DESCENDING).batch_size(1000)
            try:
                with tempfile.NamedTemporaryFile(
                    "w", encoding="utf-8-sig", newline="", suffix=".tmp",
                    prefix=".PX-fish_", dir=OUTPUT_DIR, delete=False
                ) as handle:
                    tmp_path = Path(handle.name)
                    writer = csv.DictWriter(handle, fieldnames=OUTPUT_FIELDS)
                    writer.writeheader()
                    for row in today_rows:
                        writer.writerow(row)
                    for doc in cursor:
                        stats["examined"] += 1
                        if not nonempty_poc(doc.get("poc_map")):
                            stats["empty_poc"] += 1
                            continue
                        ip = normalize_ip(doc.get("ip"))
                        if not ip:
                            stats["empty_ip"] += 1
                        elif ip in historical_ips:
                            stats["historical"] += 1
                        elif ip in today_ips:
                            stats["same_day"] += 1
                        elif ip in exported_ips:
                            stats["current_dup"] += 1
                        else:
                            row = build_row(doc, ip)
                            writer.writerow(row)
                            country = (row.get("country") or "UNKNOWN").strip().upper() or "UNKNOWN"
                            new_by_country[country] += 1
                            exported_ips.add(ip)
                            stats["new"] += 1
                # Replaces output only after a successful complete query and write.
                os.replace(tmp_path, OUTPUT_CSV)
                tmp_path = None
            finally:
                cursor.close()
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink()

    for key, value in stats.items():
        print(f"[+] {key:12}: {value:,}")
    print("\n[+] Newly exported unique IPs by country (this run):")
    print(f"{'Country':<10} {'New IPs':>14}")
    for country, count in sorted(new_by_country.items(), key=lambda item: (-item[1], item[0])):
        print(f"{country:<10} {count:>14,}")
    print(f"{'TOTAL':<10} {sum(new_by_country.values()):>14,}")

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, csv.Error, PyMongoError) as exc:
        print(f"[-] Export failed, original CSV left unchanged: {exc}", file=sys.stderr)
        sys.exit(1)