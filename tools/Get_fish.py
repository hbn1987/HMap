#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import json
import csv
from pathlib import Path
from datetime import datetime
from pymongo import MongoClient, DESCENDING
from pymongo.errors import (
    ServerSelectionTimeoutError,
    OperationFailure
)


MONGODB_URI = os.getenv(
    "MONGODB_URI",
    "mongodb://hassets_ro:4eMeo38k5LQvXJoOvRs@81.68.128.201:30000/admin"
)

DB_NAME = "Hassets"
COLLECTION_NAME = "Hassets_latest"

OUTPUT_DIR = str(Path(__file__).resolve().parent / "data" / "fish")
TODAY = datetime.now().strftime("%Y-%m-%d")

os.makedirs(
    OUTPUT_DIR,
    exist_ok=True
)

OUTPUT_CSV = os.path.join(
    OUTPUT_DIR,
    f"PX-fish_{TODAY}.csv"
)

TARGET_COUNTRIES = [
    # 北美洲
    "US", "CA", "MX",

    # 中美洲
    "BZ", "CR", "SV", "GT", "HN", "NI", "PA",

    # 加勒比地区
    "AG", "BS", "BB", "CU", "DM", "DO", "GD",
    "HT", "JM", "KN", "LC", "VC", "TT",

    # 南美洲
    "AR", "BO", "BR", "CL", "CO", "EC",
    "GY", "PY", "PE", "SR", "UY", "VE"
]

OUTPUT_FIELDS = [
    "ip",
    "domain_name",
    "country",
    "asn",
    "as_name",
    "service_name",
    "poc_severity",
    "os_device_type",
    "os_name",
    "org_name",
    "org_category",
    "poc_map",
    "timestamp"
]


def is_non_empty_poc_map(value):
    """
    判断 poc_map 是否非空。
    """

    if value is None:
        return False

    if isinstance(value, str):
        return value.strip() != ""

    if isinstance(value, (list, dict)):
        return len(value) > 0

    return True


def extract_service_name(services):
    """
    从 services 数组中提取所有 service_name。

    MongoDB 示例结构：

    "services": [
        {
            "service_name": "FTP-21",
            "banner": "...",
            "banner_hash": 123456
        },
        {
            "service_name": "HTTP-80",
            "banner": "...",
            "banner_hash": 789012
        }
    ]

    输出：

    FTP-21;HTTP-80
    """

    if not services:
        return ""

    service_names = []

    # services 是 list
    if isinstance(services, list):

        for service in services:

            if not isinstance(service, dict):
                continue

            service_name = service.get(
                "service_name"
            )

            if not service_name:
                continue

            # service_name 本身是 list
            if isinstance(
                service_name,
                list
            ):

                for name in service_name:

                    if (
                        name
                        and name not in service_names
                    ):
                        service_names.append(
                            str(name)
                        )

            else:

                if (
                    service_name
                    not in service_names
                ):
                    service_names.append(
                        str(service_name)
                    )

    # 兼容 services 是 dict
    elif isinstance(
        services,
        dict
    ):

        service_name = services.get(
            "service_name"
        )

        if isinstance(
            service_name,
            list
        ):

            for name in service_name:

                if (
                    name
                    and name not in service_names
                ):
                    service_names.append(
                        str(name)
                    )

        elif service_name:

            service_names.append(
                str(service_name)
            )

    return ";".join(
        service_names
    )


def format_timestamp(value):
    """
    时间戳转换为 YYYY-MM-DD。

    支持：
    13位毫秒时间戳：
        1785363510881

    10位秒级时间戳：
        1785363510

    输出：
        2026-07-30

    注意：
    datetime.fromtimestamp() 使用服务器本地时区。
    """

    if value is None:
        return ""

    if value == "":
        return ""

    try:

        timestamp = float(value)

        # 毫秒时间戳
        # 例如：
        # 1785363510881
        if timestamp > 10**12:
            timestamp = timestamp / 1000.0

        dt = datetime.fromtimestamp(
            timestamp
        )

        return dt.strftime(
            "%Y-%m-%d"
        )

    except (
        ValueError,
        TypeError,
        OSError,
        OverflowError
    ):

        # 如果无法解析，
        # 保留原始值
        return str(value)


def normalize_csv_value(value):
    """
    MongoDB 数据转换为 CSV 可写格式。
    """

    if value is None:
        return ""

    if isinstance(
        value,
        (list, dict)
    ):

        return json.dumps(
            value,
            ensure_ascii=False
        )

    return value


def check_mongodb_connection(client):
    """
    检查 MongoDB 连接。
    """

    try:

        client.admin.command(
            "ping"
        )

        print(
            "[+] MongoDB connection successful."
        )

        return True

    except ServerSelectionTimeoutError as e:

        print(
            "[-] MongoDB connection failed: "
            "server selection timeout."
        )

        print(e)

        return False

    except OperationFailure as e:

        print(
            "[-] MongoDB authentication failed "
            "or operation not allowed."
        )

        print(e)

        return False

    except Exception as e:

        print(
            "[-] MongoDB connection failed."
        )

        print(e)

        return False


def main():

    client = MongoClient(
        MONGODB_URI,
        serverSelectionTimeoutMS=5000
    )

    if not check_mongodb_connection(
        client
    ):
        return

    db = client[
        DB_NAME
    ]

    col = db[
        COLLECTION_NAME
    ]

    #
    # 检查数据库
    #
    if DB_NAME not in client.list_database_names():

        print(
            f"[-] Database not found: "
            f"{DB_NAME}"
        )

        client.close()
        return

    #
    # 检查集合
    #
    if (
        COLLECTION_NAME
        not in db.list_collection_names()
    ):

        print(
            f"[-] Collection not found: "
            f"{COLLECTION_NAME}"
        )

        client.close()
        return

    print(
        f"[+] Using database  : "
        f"{DB_NAME}"
    )

    print(
        f"[+] Using collection: "
        f"{COLLECTION_NAME}"
    )

    #
    # 查询条件：
    #
    # 1. 国家为指定国家
    # 2. poc_map 存在
    # 3. poc_map 非空
    #
    query = {

        "country": {
            "$in": TARGET_COUNTRIES
        },

        "poc_map": {
            "$exists": True,
            "$nin": [
                None,
                "",
                [],
                {}
            ]
        }
    }

    #
    # MongoDB 中需要读取的字段
    #
    projection = {

        "_id": 0,

        "ip": 1,

        "domain_name": 1,

        "country": 1,

        "asn": 1,

        "as_name": 1,

        #
        # service_name 位于：
        #
        # services
        #   └── []
        #       └── service_name
        #
        "services.service_name": 1,

        "poc_severity": 1,

        "os_device_type": 1,

        "os_name": 1,

        "org_name": 1,

        "org_category": 1,

        "poc_map": 1,

        #
        # 必须读取原始 timestamp，
        # 用于排序以及转换
        #
        "timestamp": 1
    }

    #
    # MongoDB 直接按照原始 timestamp
    # 降序排列。
    #
    # 数值越大代表时间越新。
    #
    cursor = (
        col.find(
            query,
            projection
        )
        .sort(
            "timestamp",
            DESCENDING
        )
    )

    matched_count = 0

    with open(
        OUTPUT_CSV,
        "w",
        encoding="utf-8-sig",
        newline=""
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=OUTPUT_FIELDS
        )

        writer.writeheader()

        for doc in cursor:

            #
            # 再次检查 poc_map
            #
            if not is_non_empty_poc_map(
                doc.get(
                    "poc_map"
                )
            ):
                continue

            #
            # 构造 CSV 行
            #
            row = {

                "ip":
                    doc.get(
                        "ip",
                        ""
                    ),

                "domain_name":
                    doc.get(
                        "domain_name",
                        ""
                    ),

                "country":
                    doc.get(
                        "country",
                        ""
                    ),

                "asn":
                    doc.get(
                        "asn",
                        ""
                    ),

                "as_name":
                    doc.get(
                        "as_name",
                        ""
                    ),

                #
                # 从 services 数组提取
                # service_name
                #
                "service_name":
                    extract_service_name(
                        doc.get(
                            "services",
                            []
                        )
                    ),

                "poc_severity":
                    doc.get(
                        "poc_severity",
                        ""
                    ),

                "os_device_type":
                    doc.get(
                        "os_device_type",
                        ""
                    ),

                "os_name":
                    doc.get(
                        "os_name",
                        ""
                    ),

                "org_name":
                    doc.get(
                        "org_name",
                        ""
                    ),

                "org_category":
                    doc.get(
                        "org_category",
                        ""
                    ),

                "poc_map":
                    doc.get(
                        "poc_map",
                        ""
                    ),

                #
                # 13位毫秒时间戳
                # 转为 YYYY-MM-DD
                #
                "timestamp":
                    format_timestamp(
                        doc.get(
                            "timestamp",
                            ""
                        )
                    )
            }

            #
            # dict/list 转 JSON
            #
            for field in row:

                row[field] = (
                    normalize_csv_value(
                        row[field]
                    )
                )

            writer.writerow(
                row
            )

            matched_count += 1

    print(
        f"[+] Matched records: "
        f"{matched_count}"
    )

    print(
        f"[+] Saved CSV: "
        f"{OUTPUT_CSV}"
    )

    client.close()


if __name__ == "__main__":
    main()