import json
import re
import datetime
import os
import shutil
import tempfile
from pathlib import Path

import pandas as pd
from bson import BSON, InvalidDocument
from pymongo import MongoClient, ReplaceOne
from pymongo.errors import BulkWriteError, OperationFailure


# =========================
# Basic configuration
# =========================
DATA_DIR = "data/"
LATEST_JSON_FILE = "data/Hassets_latest.json"
BANNER_PREFIX = "Hhitlist-banner_"
COLLECTION_NAME = "Hassets_latest"
BATCH_SIZE = 1000
MAX_COLLECTION_SIZE = 10_000_000
TRIM_DELETE_BATCH_SIZE = 10_000
UNKNOWN_COUNTRY = "Unknown"

# 建议用环境变量，避免把数据库密码写死到代码里：
MONGODB_URI = os.getenv("MONGODB_URI", "mongodb://root:m38SaBVWw9GiaGdDn6_gS@81.68.128.201:30000/admin")
MONGODB_DB = os.getenv("MONGODB_DB", "Hassets")


# =========================
# File utilities
# =========================
def find_latest_file_with_date(prefix, folder="data/"):
    """
    在 folder 中查找与今天日期最接近的文件。
    支持无后缀、.json 和 .jsonl。
    返回完整文件路径，找不到则返回 None。
    """
    if not os.path.isdir(folder):
        return None

    if not folder.endswith("/"):
        folder += "/"

    today = datetime.date.today()
    closest_file = None
    closest_diff = None

    pattern = re.compile(
        rf"^{re.escape(prefix)}(\d{{4}}-\d{{2}}-\d{{2}})(?:\.jsonl|\.json)?$"
    )

    for filename in os.listdir(folder):
        match = pattern.match(filename)
        if not match:
            continue

        try:
            file_date = datetime.datetime.strptime(match.group(1), "%Y-%m-%d").date()
        except ValueError:
            continue

        diff = abs((today - file_date).days)
        if closest_diff is None or diff < closest_diff:
            closest_diff = diff
            closest_file = filename

    return folder + closest_file if closest_file else None


def merge_json_files_to_latest(file1, file2):
    """
    将 file2 增量合并到 file1。

    文件格式要求：JSON Lines，每行均为单 key：
        {"IPv6地址": { ... asset data ... }}

    合并规则：
    - 先读取 file1 的旧数据；
    - 再读取 file2；
    - 如果 IP 冲突，以 file2 为准；
    - 最后原子替换 file1，作为本地全量备份。

    注意：该函数只更新本地 latest JSON 备份，不再用于 MongoDB 全量导入。
    """
    if not file2 or not os.path.exists(file2):
        raise FileNotFoundError(f"增量文件不存在: {file2}")

    latest_path = Path(file1)
    latest_path.parent.mkdir(parents=True, exist_ok=True)

    # 大型备份必须在目标目录生成，避免耗尽 /tmp 所在的系统盘。
    # 同一文件系统内使用 os.replace，失败时保留原备份。
    temp_output = tempfile.NamedTemporaryFile(
        "w", dir=latest_path.parent, prefix=f".{latest_path.name}.",
        suffix=".tmp", delete=False, encoding="utf-8",
    )
    temp_path = temp_output.name
    merged = {}

    try:
        if os.path.exists(file1):
            print(f"📥 Loading keys from {file1} ...")
            with open(file1, "r", encoding="utf-8") as f1:
                for i, line in enumerate(f1, 1):
                    if not line.strip():
                        continue
                    try:
                        obj = json.loads(line)
                        if len(obj) != 1:
                            print(f"⚠️ Skipped line {i} in {file1}: not a single key-value pair")
                            continue
                        key, value = next(iter(obj.items()))
                        merged[key] = value
                        if i % 100_000 == 0:
                            print(f"✅ Loaded {i} lines from {file1}")
                    except Exception as e:
                        print(f"⚠️ Skipped line {i} in {file1}: {e}")
        else:
            print(f"ℹ️ {file1} 不存在，将直接用 {file2} 生成新的 latest 备份")

        print(f"📤 Updating with keys from {file2} (overwrite on conflict) ...")
        with open(file2, "r", encoding="utf-8") as f2:
            for i, line in enumerate(f2, 1):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                    if len(obj) != 1:
                        print(f"⚠️ Skipped line {i} in {file2}: not a single key-value pair")
                        continue
                    key, value = next(iter(obj.items()))
                    merged[key] = value
                    if i % 100_000 == 0:
                        print(f"✅ Merged {i} lines from {file2}")
                except Exception as e:
                    print(f"⚠️ Skipped line {i} in {file2}: {e}")

        print(f"📝 Writing merged data to temp file: {temp_path} ...")
        for i, (k, v) in enumerate(merged.items(), 1):
            json.dump({k: v}, temp_output, ensure_ascii=False)
            temp_output.write("\n")
            if i % 100_000 == 0:
                print(f"  ... wrote {i} lines")

        temp_output.flush()
        os.fsync(temp_output.fileno())
        temp_output.close()
        os.replace(temp_path, file1)
        print(f"✅ latest JSON 备份已更新: {file1}, total={len(merged)}")

    except Exception as e:
        print(f"❌ Error during merging latest JSON: {e}")
        try:
            temp_output.close()
        except Exception:
            pass
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise


# =========================
# Data transformation
# =========================
def ip6int_to_ints(ip6int):
    high = (ip6int >> 80) & (2**48 - 1)  # High 48 bits
    mid = (ip6int >> 32) & (2**48 - 1)   # Mid 48 bits
    low = ip6int & (2**32 - 1)           # Low 32 bits
    return high, mid, low


def process_service_data(service_name, service_data):
    """处理服务数据，生成标准化 service 文档。"""
    service_info = {
        "service_name": service_name.upper(),
        "banner": service_data.get("Banner", ""),
        "banner_hash": service_data.get("Banner Hash", None),
    }

    if service_name.startswith("https-"):
        # HTTPS 既有 HTTP body，又有 TLS 信息
        service_info.update({
            "body_title": service_data.get("Body Title"),
            "body_sha256": service_data.get("Body sha256"),
            "html_body": service_data.get("Html Body"),
            "jarm": service_data.get("Jarm"),
            "tls_banner": service_data.get("TLS Banner"),
            "favicon_hash": service_data.get("Favicon Hash", ""),
        })
    elif service_name.startswith("http-"):
        # 纯 HTTP
        service_info.update({
            "body_title": service_data.get("Body Title"),
            "body_sha256": service_data.get("Body sha256"),
            "html_body": service_data.get("Html Body"),
            "favicon_hash": service_data.get("Favicon Hash", ""),
        })

    # 保留机器人服务的协议、厂商、ROS 2 置信度和原始识别证据。
    if "Embodied" in service_data:
        service_info["embodied"] = service_data["Embodied"]

    return service_info


def create_document(ip, ip_data):
    """根据 IP 原始 JSON 数据创建 MongoDB 文档。"""
    if "IP Index" not in ip_data:
        raise KeyError(f"IP {ip} 缺少必需字段 IP Index")

    ip_index = ip_data["IP Index"]
    iphigh, ipmid, iplow = ip6int_to_ints(ip_index)
    timestamp = ip_data.get("Timestamp")

    services_list = [
        process_service_data(sn, sd)
        for sn, sd in ip_data.get("Services", {}).items()
    ]

    document = {
        "ip": ip,
        "ip_index_high": iphigh,
        "ip_index_mid": ipmid,
        "ip_index_low": iplow,
        "services": services_list,
        "country": ip_data.get("Country") if len(str(ip_data.get("Country"))) == 2 else "Unknown",
        "asn": ip_data.get("ASN", "Unknown"),
        "as_name": ip_data.get("AS Name", "Unknown"),
        "timestamp": timestamp,
        "poc_severity": 0,
        # "updated_at": datetime.datetime.now(datetime.UTC),
    }

    if "Domain Name" in ip_data:
        document["domain_name"] = ip_data["Domain Name"]

    if "OS" in ip_data:
        os_info = ip_data["OS"]
        document.update({
            "os_device_type": os_info.get("Device Type", "Unknown"),
            "os_name": os_info.get("OS", "Unknown"),
        })

    if "Org" in ip_data:
        org_info = ip_data["Org"]
        document.update({
            "org_name": org_info.get("Name", "Unknown"),
            "org_category": org_info.get("Category", "Unknown"),
        })

    if "PoC" in ip_data:
        poc_info = ip_data["PoC"]
        document.update({
            "poc_map": {k: v for k, v in poc_info.items() if k != "Severity"},
            "poc_severity": poc_info.get("Severity", 0),
        })

    if "PoC Findings" in ip_data:
        document["poc_findings"] = ip_data["PoC Findings"]

    return document


def is_valid_bson_document(doc, max_size=16 * 1024 * 1024):
    """判断文档是否小于 MongoDB 单文档最大限制。"""
    try:
        return len(BSON.encode(doc)) <= max_size
    except InvalidDocument as e:
        print(f"⚠️ 文档无效（BSON 编码失败）: {e}")
        return False


# =========================
# MongoDB incremental upsert
# =========================
def ensure_indexes(collection):
    """
    确保关键索引存在。
    不 drop collection，因此已有索引不会丢失。
    create_index 在索引已存在且定义一致时不会重复重建。
    """
    try:
        collection.create_index("ip", unique=True, background=True)
        collection.create_index([("country", 1)], background=True)
        collection.create_index([("asn", 1)], background=True)
        collection.create_index([("poc_severity", -1)], background=True)
        print("✅ indexes checked")
    except OperationFailure as e:
        print(f"⚠️ 创建索引失败，请检查是否存在重复 ip 或索引冲突: {e}")
        raise


def batch_upsert_to_mongo(collection, data_batch):
    """
    批量按 ip 更新/插入，并返回本批次实际新增文档数量。

    使用 ReplaceOne 的原因：
    - closest_banner_file 每行仍是完整 IP 记录时，MongoDB 文档应与最新 JSON 记录保持一致；
    - 本地 latest JSON 备份的合并逻辑也是同 IP 新记录整体覆盖旧记录；
    - 不 drop collection，因此不会触发索引重建。
    """
    if not data_batch:
        return {"matched": 0, "modified": 0, "upserted": 0}

    operations = []
    for doc in data_batch:
        ip = doc.get("ip")
        if not ip:
            continue

        operations.append(
            ReplaceOne(
                {"ip": ip},
                doc,
                upsert=True,
            )
        )

    if not operations:
        return {"matched": 0, "modified": 0, "upserted": 0}

    try:
        result = collection.bulk_write(operations, ordered=False)
        upserted_count = len(result.upserted_ids)
        print(
            "批量 upsert 完成: "
            f"matched={result.matched_count}, "
            f"modified={result.modified_count}, "
            f"upserted={upserted_count}"
        )
        return {
            "matched": result.matched_count,
            "modified": result.modified_count,
            "upserted": upserted_count,
        }
    except BulkWriteError as bwe:
        print(f"❌ 批量 upsert 部分失败: {bwe.details}")
        raise


def ensure_retention_index(collection):
    """
    为容量裁剪建立复合索引。

    裁剪条件固定为 country=Unknown，并按 timestamp 从早到晚选择，
    因此 (country, timestamp) 复合索引可以避免在千万级集合上反复全表排序。
    """
    try:
        collection.create_index(
            [("country", 1), ("timestamp", 1)],
            name="country_timestamp_retention_idx",
            background=True,
        )
        print("✅ retention index checked: (country, timestamp)")
    except OperationFailure as e:
        print(f"⚠️ 创建容量裁剪索引失败: {e}")
        raise


def trim_old_unknown_assets(
    collection,
    delete_count,
    delete_batch_size=TRIM_DELETE_BATCH_SIZE,
):
    """
    删除指定数量的旧 Unknown 资产。

    删除规则：
    1. 仅删除 country == "Unknown" 的文档；
    2. timestamp 升序，优先删除时间戳最早的数据；
    3. timestamp 缺失或为 None 的 Unknown 文档在 MongoDB 升序排序中会排在前面，
       因而会优先被视作最旧/最缺乏新鲜度证据的数据删除；
    4. 分批读取 _id + delete_many，避免一次性把大量 _id 放进内存。

    返回实际删除数量。
    """
    if delete_count <= 0:
        return 0

    deleted_total = 0
    print(f"🧹 集合超限，需要删除 {delete_count:,} 条旧 Unknown 资产")

    while deleted_total < delete_count:
        current_batch_size = min(delete_batch_size, delete_count - deleted_total)

        old_docs = list(
            collection.find(
                {"country": UNKNOWN_COUNTRY},
                {"_id": 1},
            )
            .sort([("timestamp", 1), ("_id", 1)])
            .limit(current_batch_size)
        )

        if not old_docs:
            break

        ids = [doc["_id"] for doc in old_docs]
        result = collection.delete_many({"_id": {"$in": ids}})
        deleted_total += result.deleted_count

        print(
            f"  已删除 {deleted_total:,}/{delete_count:,} 条 "
            f"country={UNKNOWN_COUNTRY} 的旧资产"
        )

        if result.deleted_count == 0:
            break

    if deleted_total < delete_count:
        print(
            f"⚠️ Unknown 资产不足：计划删除 {delete_count:,} 条，"
            f"实际仅删除 {deleted_total:,} 条。"
            "为遵守删除规则，没有删除其他 country 的资产。"
        )

    return deleted_total


def enforce_collection_limit(
    collection,
    current_count=None,
    max_documents=MAX_COLLECTION_SIZE,
):
    """
    将集合控制在 max_documents 条以内。

    current_count 可由调用方维护，避免每个 upsert 批次都执行千万级 count_documents。
    若未传入，则执行一次精确计数。

    返回裁剪后的逻辑文档数量。
    """
    if current_count is None:
        current_count = collection.count_documents({})

    if current_count <= max_documents:
        return current_count

    excess = current_count - max_documents
    deleted = trim_old_unknown_assets(collection, excess)
    return current_count - deleted


def process_large_json_file(file_path, db, collection_name, batch_size=1000):
    """
    增量处理 JSON Lines 文件，并按 ip upsert 到原 MongoDB 集合。

    流程：
    1. 先完成整个增量文件的所有 upsert；
    2. 插入/更新过程中不进行任何容量清洗；
    3. 所有 upsert 完成后，再精确统计集合文档数；
    4. 若超过 1000 万，仅删除 country=Unknown 且 timestamp 最早的资产，
       直到集合回到 1000 万条。

    不使用 temp_collection，不 drop 原集合，不 rename，避免索引重建。
    """
    if not file_path or not os.path.exists(file_path):
        raise FileNotFoundError(f"待导入文件不存在: {file_path}")

    collection = db[collection_name]

    # 清洗阶段需要按 country + timestamp 查找最旧 Unknown 资产。
    # 这里只检查/创建索引，不进行任何数据删除。
    ensure_retention_index(collection)

    total = 0
    skipped = 0
    batch = []

    try:
        # ---------------------------------------------------------
        # Step 1: 完成所有增量 upsert，期间不进行容量清洗
        # ---------------------------------------------------------
        with open(file_path, "r", encoding="utf-8") as file:
            for i, line in enumerate(file, 1):
                if not line.strip():
                    continue

                try:
                    data = json.loads(line)
                    if len(data) != 1:
                        print(f"⚠️ 第 {i} 行不是单键值结构，已跳过")
                        skipped += 1
                        continue

                    ip, ip_data = next(iter(data.items()))
                    doc = create_document(ip, ip_data)

                    if is_valid_bson_document(doc):
                        batch.append(doc)
                        total += 1
                    else:
                        print(f"⚠️ 文档超过 16MB，跳过 IP: {ip}")
                        skipped += 1

                    if len(batch) >= batch_size:
                        batch_upsert_to_mongo(collection, batch)
                        batch = []

                except json.JSONDecodeError as e:
                    print(f"⚠️ JSON 解码错误（第 {i} 行）: {e}")
                    skipped += 1
                except Exception as e:
                    print(f"⚠️ 第 {i} 行处理失败: {e}")
                    skipped += 1

                if i % 100_000 == 0:
                    print(
                        f"📥 已处理 {i} 行，"
                        f"有效文档数: {total}，"
                        f"跳过: {skipped}"
                    )

            if batch:
                batch_upsert_to_mongo(collection, batch)

        print("✅ 本次增量文件的所有 MongoDB upsert 已完成，开始统一容量清洗")

        # ---------------------------------------------------------
        # Step 2: 所有插入操作结束后，再统一清洗
        # ---------------------------------------------------------
        before_cleanup_count = collection.count_documents({})
        print(f"📊 清洗前集合总文档数: {before_cleanup_count:,}")

        if before_cleanup_count > MAX_COLLECTION_SIZE:
            excess = before_cleanup_count - MAX_COLLECTION_SIZE
            print(
                f"🧹 当前超过上限 {excess:,} 条，"
                f"开始删除 timestamp 最早的 country={UNKNOWN_COUNTRY} 资产"
            )

            deleted = trim_old_unknown_assets(collection, excess)

            # 清洗完成后必须重新精确统计，不能依赖估算。
            final_count = collection.count_documents({})
            print(
                f"🧹 清洗完成: 计划删除={excess:,}，"
                f"实际删除={deleted:,}，清洗后={final_count:,}"
            )

            # 如果 Unknown 数量不足，严格按照用户指定规则无法继续删除其他国家资产。
            # 此时直接报错，避免程序错误地声称已经保持在 1000 万。
            if final_count > MAX_COLLECTION_SIZE:
                remaining = final_count - MAX_COLLECTION_SIZE
                raise RuntimeError(
                    f"容量清洗未达到目标：当前仍有 {final_count:,} 条，"
                    f"超过 1000 万 {remaining:,} 条。"
                    f"原因是可删除的 country={UNKNOWN_COUNTRY} 资产数量不足；"
                    "按照当前规则不会删除其他 country 的资产。"
                )
        else:
            final_count = before_cleanup_count
            print(
                f"✅ 当前集合未超过 {MAX_COLLECTION_SIZE:,} 条，"
                "无需执行容量清洗"
            )

        print(
            f"✅ MongoDB 增量更新及容量清洗成功: 数据库 `{db.name}`，"
            f"集合 `{collection_name}`，本次有效文档数: {total}，"
            f"跳过: {skipped}，最终集合总文档数: {final_count:,}"
        )
        return {
            "total": total,
            "skipped": skipped,
            "final_count": final_count,
        }

    except Exception as e:
        print(f"❌ MongoDB 增量更新/容量清洗失败: {str(e)}")
        raise



# =========================
# Dashboard JSON export
# =========================
def load_country_dict(path="./tools/data/CC-Country.json"):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def export_country_jsons(db, collection_name):
    os.makedirs("data/jsons", exist_ok=True)
    collection = db[collection_name]

    pipeline = [
        {"$project": {"country": {"$ifNull": ["$country", "Unknown"]}}},
        {"$group": {"_id": "$country", "ip_count": {"$sum": 1}}},
        {"$sort": {"ip_count": -1}},
    ]

    results = collection.aggregate(pipeline)
    cc_dict = {}
    for result in results:
        cc_dict[result["_id"]] = result["ip_count"]

    countries_dict = load_country_dict()

    all_cc_result = {"title": "IPv6 Assets by Country (K)", "data": []}
    for cc, ip_count in cc_dict.items():
        if cc in countries_dict:
            all_cc_result["data"].append({
                "name": f"{cc}-{countries_dict[cc]}",
                "value": round(ip_count / 1000, 2),
            })

    output_json_file = "data/jsons/countryAsset.json"
    with open(output_json_file, "w", encoding="utf-8") as f:
        json.dump(all_cc_result, f, ensure_ascii=False, indent=2)
    print(f"results successfully saved to {output_json_file}")

    top_cc_result = {"data": [], "unit": "K"}
    print("total Countries:", len(cc_dict))

    filtered_cc = [(cc, num) for cc, num in cc_dict.items() if cc != "Unknown"]
    top10_cc = sorted(filtered_cc, key=lambda x: x[1], reverse=True)[:10]

    for cc, num in top10_cc:
        if cc in countries_dict:
            top_cc_result["data"].append({
                "name": f"{cc}-{countries_dict[cc]}",
                "value": round(num / 1000, 2),
            })

    output_json_file = "data/jsons/topCountry.json"
    with open(output_json_file, "w", encoding="utf-8") as f:
        json.dump(top_cc_result, f, ensure_ascii=False, indent=2)
    print(f"top 10 countries data exported to {output_json_file}")


def export_asn_json(db, collection_name):
    os.makedirs("data/jsons", exist_ok=True)
    collection = db[collection_name]

    asn_csv = "./tools/data/GeoLite2-ASN-Blocks-IPv6.csv"
    ASname_dict = {}
    data = pd.read_csv(asn_csv)
    for _, line in data.iterrows():
        ASname_dict[int(line["autonomous_system_number"])] = line["autonomous_system_organization"]

    pipeline = [
        {"$match": {"asn": {"$exists": True, "$ne": ""}}},
        {"$group": {"_id": "$asn", "ip_count": {"$sum": 1}}},
        {"$sort": {"ip_count": -1}},
        {"$limit": 11},
    ]

    results = list(collection.aggregate(pipeline))

    top_asn_result = {"data": [], "unit": "K"}
    for result in results:
        asn = result["_id"]
        if asn == "Unknown":
            continue
        try:
            asn_int = int(asn)
        except (TypeError, ValueError):
            continue

        ip_count = result["ip_count"]
        as_name = ASname_dict.get(asn_int, "Unknown")
        top_asn_result["data"].append({
            "name": f"AS{asn_int}-{as_name}",
            "value": round(ip_count / 1000, 2),
        })

    output_json_file = "data/jsons/topAS.json"
    with open(output_json_file, "w", encoding="utf-8") as f:
        json.dump(top_asn_result, f, ensure_ascii=False, indent=2)
    print(f"top 10 ASN data exported to {output_json_file}")


def copy_and_replace_files(src_folder, dest_folder):
    if not os.path.isdir(src_folder):
        print(f"⚠️ 源目录不存在，跳过复制: {src_folder}")
        return

    os.makedirs(dest_folder, exist_ok=True)

    for filename in os.listdir(src_folder):
        src_file_path = os.path.join(src_folder, filename)
        dest_file_path = os.path.join(dest_folder, filename)

        if os.path.isfile(src_file_path):
            shutil.copy2(src_file_path, dest_file_path)
            print(f"copied and replaced: {src_file_path} to {dest_file_path}")


def export_dashboard_files(db, collection_name):
    export_country_jsons(db, collection_name)
    export_asn_json(db, collection_name)

    # src_folder = "data/jsons"
    # dest_folder = "/dabing/vue-ipv6/src/data"
    # copy_and_replace_files(src_folder, dest_folder)


# =========================
# Main workflow
# =========================
def main():
    """
    正确流程：
    1. 找到最近的 Hhitlist-banner_YYYY-MM-DD 文件；
    2. 直接对 MongoDB 原集合 Hassets_latest 完成本次全部增量 upsert；
    3. 所有插入/更新操作结束后，统一检查集合数量；
    4. 若超过 1000 万，仅删除 timestamp 最早的 Unknown 资产，直到回到 1000 万；
    5. MongoDB 更新和清洗成功后，再把增量文件 merge 到本地 Hassets_latest.json；
    6. 基于 MongoDB 清洗后的最新集合重新导出前端统计 JSON。
    """
    closest_banner_file = find_latest_file_with_date(prefix=BANNER_PREFIX, folder=DATA_DIR)
    if closest_banner_file is None:
        raise FileNotFoundError(f"未找到 {DATA_DIR} 下的 {BANNER_PREFIX}YYYY-MM-DD 文件")

    print(f"使用增量文件: {closest_banner_file}")
    print(f"目标集合: {MONGODB_DB}.{COLLECTION_NAME}")
    print(f"latest JSON 备份文件: {LATEST_JSON_FILE}")

    client = MongoClient(MONGODB_URI)
    try:
        db = client[MONGODB_DB]

        # Step 1: 先更新 MongoDB，不 drop，不 rename，不重建集合索引
        process_large_json_file(
            file_path=closest_banner_file,
            db=db,
            collection_name=COLLECTION_NAME,
            batch_size=BATCH_SIZE,
        )

        # Step 2: MongoDB 更新成功后，再更新本地 latest JSON 备份
        merge_json_files_to_latest(LATEST_JSON_FILE, closest_banner_file)

        # Step 3: 重新生成前端统计 JSON
        export_dashboard_files(db, COLLECTION_NAME)

        print("✅ 全部流程执行完成")

    finally:
        client.close()


if __name__ == "__main__":
    main()
