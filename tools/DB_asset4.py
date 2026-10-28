import json
import re
import datetime
import os
import shutil
import tempfile

import pandas as pd
from bson import BSON, InvalidDocument
from pymongo import MongoClient, ReplaceOne
from pymongo.errors import BulkWriteError, OperationFailure


MONGODB_URI = os.getenv("MONGODB_URI", "mongodb://root:m38SaBVWw9GiaGdDn6_gS@81.68.128.201:30000/admin")
DB_NAME = "Hassets"
COLLECTION_NAME = "Hassets4_latest"

BANNER_PREFIX = "Hhitlist4-banner_"
DATA_FOLDER = "data4/"
LATEST_JSON_FILE = "data4/Hassets4_latest.json"
JSON_OUTPUT_FOLDER = "data4/jsons"

COUNTRY_FILE = "./tools/data/CC-Country.json"
ASN_FILE = "./tools/data/GeoLite2-ASN-Blocks-IPv4.csv"

# MongoDB collection retention settings
BATCH_SIZE = 1000
MAX_COLLECTION_SIZE = 10_000_000
TRIM_DELETE_BATCH_SIZE = 10_000
UNKNOWN_COUNTRY = "Unknown"


def find_latest_file_with_date(prefix, folder="data4/"):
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

    return os.path.join(folder, closest_file) if closest_file else None


def merge_json_files_to_latest(file1, file2):
    """
    将 file2 增量合并到 file1 全量备份文件中。
    两个文件均为 JSONL，每行格式为：{"ip": {...}}。
    如果 IP 冲突，file2 优先覆盖 file1。
    """
    if not file2 or not os.path.exists(file2):
        raise FileNotFoundError(f"增量文件不存在: {file2}")

    os.makedirs(os.path.dirname(file1) or ".", exist_ok=True)

    # 如果 latest 备份不存在，直接复制增量文件作为初始备份
    if not os.path.exists(file1):
        shutil.copy2(file2, file1)
        print(f"✅ {file1} 不存在，已直接从 {file2} 初始化备份")
        return

    # 大型备份必须在目标目录生成，避免耗尽 /tmp 所在的系统盘。
    # 同一文件系统内使用 os.replace，失败时保留原备份。
    temp_output = tempfile.NamedTemporaryFile(
        "w", dir=os.path.dirname(os.path.abspath(file1)),
        prefix=f".{os.path.basename(file1)}.",
        suffix=".tmp", delete=False, encoding="utf-8",
    )
    temp_path = temp_output.name
    merged = {}

    try:
        print(f"📥 Loading keys from {file1} ...")
        with open(file1, "r", encoding="utf-8") as f1:
            for i, line in enumerate(f1, 1):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                    if len(obj) != 1:
                        print(f"⚠️  Skipped line {i} in {file1}: not a single key-value pair")
                        continue
                    key, value = next(iter(obj.items()))
                    merged[key] = value
                    if i % 100_000 == 0:
                        print(f"✅ Loaded {i} lines from {file1}")
                except Exception as e:
                    print(f"⚠️  Skipped line {i} in {file1}: {e}")

        print(f"📤 Updating with keys from {file2} (overwrite on conflict) ...")
        with open(file2, "r", encoding="utf-8") as f2:
            for i, line in enumerate(f2, 1):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                    if len(obj) != 1:
                        print(f"⚠️  Skipped line {i} in {file2}: not a single key-value pair")
                        continue
                    key, value = next(iter(obj.items()))
                    merged[key] = value  # file2 优先
                    if i % 100_000 == 0:
                        print(f"✅ Merged {i} lines from {file2}")
                except Exception as e:
                    print(f"⚠️  Skipped line {i} in {file2}: {e}")

        print(f"📝 Writing merged data to {temp_path} ...")
        for i, (k, v) in enumerate(merged.items(), 1):
            json.dump({k: v}, temp_output, ensure_ascii=False)
            temp_output.write("\n")
            if i % 100_000 == 0:
                print(f"  ... wrote {i} lines")

        temp_output.flush()
        os.fsync(temp_output.fileno())
        temp_output.close()
        os.replace(temp_path, file1)
        print(f"✅ Done. Final merged file: {file1}")

    except Exception as e:
        print(f"❌ Error during merging: {e}")
        temp_output.close()
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise


def process_service_data(service_name, service_data):
    """处理服务数据生成标准化文档。"""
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
    """根据 IPv4 数据创建 MongoDB 文档。"""
    ip_index = ip_data["IP Index"]
    iphigh, ipmid, iplow = 0, 0, ip_index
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
    }

    # 可选字段处理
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
        print(f"⚠️ 文档无效（BSON编码失败）: {e}")
        return False


def ensure_ip_index(collection):
    """
    确保 ip 字段有索引，用于加速 upsert 的匹配条件。
    这里保持原脚本的普通索引策略，避免历史重复 IP 导致 unique 索引创建失败。
    """
    try:
        collection.create_index("ip", background=True)
        print("✅ 已确认/创建 ip 索引")
    except OperationFailure as e:
        print(f"⚠️ 创建 ip 索引失败，但不影响继续执行 upsert: {e}")


def ensure_retention_index(collection):
    """
    为容量清洗建立 (country, timestamp) 复合索引。

    清洗条件固定为 country=Unknown，并按 timestamp 升序删除最早资产；
    该索引可以避免在千万级集合上反复全表扫描和排序。
    """
    try:
        collection.create_index(
            [("country", 1), ("timestamp", 1)],
            name="country_timestamp_retention_idx",
            background=True,
        )
        print("✅ 已确认/创建容量清洗索引: (country, timestamp)")
    except OperationFailure as e:
        print(f"⚠️ 创建容量清洗索引失败: {e}")
        raise


def batch_upsert_to_mongo(collection, data_batch):
    """
    批量按 ip 更新/插入。
    与 latest JSON 的合并语义保持一致：同一 IP 使用新文档整体覆盖旧文档。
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
        print(f"批量 upsert 部分失败: {bwe.details}")
        raise


def trim_old_unknown_assets(
    collection,
    delete_count,
    delete_batch_size=TRIM_DELETE_BATCH_SIZE,
):
    """
    删除指定数量的旧 Unknown IPv4 资产。

    删除规则：
    1. 只删除 country == "Unknown"；
    2. timestamp 升序，优先删除时间戳最早的数据；
    3. timestamp 缺失/None 的记录在升序排序中会靠前，因此也会优先删除；
    4. 每批最多删除 TRIM_DELETE_BATCH_SIZE 条，避免一次加载过多 _id。
    """
    if delete_count <= 0:
        return 0

    deleted_total = 0
    print(f"🧹 集合超限，需要删除 {delete_count:,} 条旧 Unknown IPv4 资产")

    while deleted_total < delete_count:
        current_batch_size = min(
            delete_batch_size,
            delete_count - deleted_total,
        )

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
            f"country={UNKNOWN_COUNTRY} 的旧 IPv4 资产"
        )

        if result.deleted_count == 0:
            break

    if deleted_total < delete_count:
        print(
            f"⚠️ Unknown 资产不足：计划删除 {delete_count:,} 条，"
            f"实际仅删除 {deleted_total:,} 条。"
            "按照规则不会删除其他 country 的资产。"
        )

    return deleted_total


def enforce_collection_limit(
    collection,
    max_documents=MAX_COLLECTION_SIZE,
):
    """
    在所有增量 upsert 完成之后统一检查并执行容量限制。
    返回最终精确文档数量。
    """
    before_cleanup_count = collection.count_documents({})
    print(f"📊 清洗前集合总文档数: {before_cleanup_count:,}")

    if before_cleanup_count <= max_documents:
        print(
            f"✅ 当前集合未超过 {max_documents:,} 条，"
            "无需执行容量清洗"
        )
        return before_cleanup_count

    excess = before_cleanup_count - max_documents
    print(
        f"🧹 当前超过上限 {excess:,} 条，"
        f"开始删除 timestamp 最早的 country={UNKNOWN_COUNTRY} 资产"
    )

    deleted = trim_old_unknown_assets(collection, excess)
    final_count = collection.count_documents({})

    print(
        f"🧹 清洗完成: 计划删除={excess:,}，"
        f"实际删除={deleted:,}，清洗后={final_count:,}"
    )

    if final_count > max_documents:
        remaining = final_count - max_documents
        raise RuntimeError(
            f"容量清洗未达到目标：当前仍有 {final_count:,} 条，"
            f"超过上限 {remaining:,} 条。"
            f"原因是可删除的 country={UNKNOWN_COUNTRY} 资产不足；"
            "按照当前规则不会删除其他 country 的资产。"
        )

    return final_count


def process_large_json_file(file_path, db, collection_name, batch_size=BATCH_SIZE):
    """
    增量处理 JSON Lines 文件，并按 ip upsert 到 MongoDB 原集合。

    流程：
    1. 完成整个增量文件的全部 upsert；
    2. 插入过程中不做容量清洗；
    3. 全部 upsert 完成后精确统计集合数量；
    4. 若超过 10,000,000，只删除 country=Unknown 且 timestamp 最早的资产；
    5. 清洗后再次精确统计，确保集合不超过 10,000,000。
    """
    if not file_path or not os.path.exists(file_path):
        raise FileNotFoundError(f"输入文件不存在: {file_path}")

    collection = db[collection_name]
    ensure_ip_index(collection)
    # 这里只检查/创建索引，不在程序启动时执行删除。
    ensure_retention_index(collection)

    total = 0
    skipped = 0
    batch = []

    try:
        # Step 1: 先完成全部增量 upsert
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
                        f"📥 已处理 {i} 行，有效文档数: {total}，跳过: {skipped}"
                    )

            if batch:
                batch_upsert_to_mongo(collection, batch)

        print("✅ 本次 IPv4 增量文件全部 upsert 完成，开始统一容量检查")

        # Step 2: 所有插入结束后统一清洗
        final_count = enforce_collection_limit(
            collection,
            max_documents=MAX_COLLECTION_SIZE,
        )

        print(
            f"✅ IPv4 MongoDB 增量更新及容量清洗完成: 数据库 `{db.name}`，"
            f"集合 `{collection_name}`，本次有效文档数: {total}，"
            f"跳过: {skipped}，最终集合总文档数: {final_count:,}"
        )

        return {
            "total": total,
            "skipped": skipped,
            "final_count": final_count,
        }

    except Exception as e:
        print(f"❌ IPv4 数据更新/容量清洗失败: {str(e)}")
        raise

def load_country_dict(path=COUNTRY_FILE):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def generate_country_jsons(db, collection_name, countries_dict):
    os.makedirs(JSON_OUTPUT_FOLDER, exist_ok=True)
    collection = db[collection_name]

    pipeline = [
        {"$project": {"country": {"$ifNull": ["$country", "Unknown"]}}},
        {"$group": {"_id": "$country", "ip_count": {"$sum": 1}}},
        {"$sort": {"ip_count": -1}},
    ]

    results = collection.aggregate(pipeline)
    cc_dict = {}
    for result in results:
        country_code = result["_id"]
        ip_count = result["ip_count"]
        cc_dict[country_code] = ip_count

    all_cc_result = {"title": "IPv4 Assets by Country (K)", "data": []}
    for cc, ip_count in cc_dict.items():
        country_name = countries_dict.get(cc)
        if not country_name:
            continue
        all_cc_result["data"].append({
            "name": f"{cc}-{country_name}",
            "value": round(ip_count / 1000, 2),
        })

    output_json_file = os.path.join(JSON_OUTPUT_FOLDER, "countryAsset4.json")
    with open(output_json_file, "w", encoding="utf-8") as f:
        json.dump(all_cc_result, f, ensure_ascii=False, indent=2)
    print(f"results successfully saved to {output_json_file}")

    top_cc_result = {"data": [], "unit": "K"}
    print("total Countries:", len(cc_dict))

    top10_cc = sorted(cc_dict.items(), key=lambda x: x[1], reverse=True)[:10]
    for cc, num in top10_cc:
        country_name = countries_dict.get(cc, "Unknown")
        top_cc_result["data"].append({
            "name": f"{cc}-{country_name}",
            "value": round(num / 1000, 2),
        })

    output_json_file = os.path.join(JSON_OUTPUT_FOLDER, "topCountry4.json")
    with open(output_json_file, "w", encoding="utf-8") as f:
        json.dump(top_cc_result, f, ensure_ascii=False, indent=2)
    print(f"top 10 countries data exported to {output_json_file}")


def load_asn_dict(path=ASN_FILE):
    asn_dict = {}
    data = pd.read_csv(path)
    for _, line in data.iterrows():
        asn_dict[line["autonomous_system_number"]] = line["autonomous_system_organization"]
    return asn_dict


def generate_asn_json(db, collection_name, asn_dict):
    os.makedirs(JSON_OUTPUT_FOLDER, exist_ok=True)
    collection = db[collection_name]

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

        as_name = asn_dict.get(asn_int, "Unknown")
        ip_count = result["ip_count"]
        top_asn_result["data"].append({
            "name": f"AS{asn}-{as_name}",
            "value": round(ip_count / 1000, 2),
        })

    output_json_file = os.path.join(JSON_OUTPUT_FOLDER, "topAS4.json")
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


def main():
    closest_banner_file = find_latest_file_with_date(
        prefix=BANNER_PREFIX,
        folder=DATA_FOLDER,
    )

    if closest_banner_file is None:
        raise FileNotFoundError(
            f"未找到 {DATA_FOLDER} 下 prefix 为 {BANNER_PREFIX} 的文件"
        )

    print(f"使用 IPv4 增量文件: {closest_banner_file}")
    print(f"目标 MongoDB 集合: {COLLECTION_NAME}")

    client = MongoClient(MONGODB_URI)
    try:
        db = client[DB_NAME]

        # 1. 先完成 closest_banner_file 的全部增量 upsert。
        #    全部插入完成后，process_large_json_file 内部统一执行 1000 万容量清洗。
        process_large_json_file(
            file_path=closest_banner_file,
            db=db,
            collection_name=COLLECTION_NAME,
            batch_size=BATCH_SIZE,
        )

        # 2. MongoDB 更新和容量清洗成功后，再更新本地 latest JSON 备份。
        #    该步骤只维护 data4/Hassets4_latest.json，不再用于数据库导入。
        merge_json_files_to_latest(LATEST_JSON_FILE, closest_banner_file)

        # 3. 基于 MongoDB 清洗后的集合重新生成前端统计 JSON。
        countries_dict = load_country_dict(COUNTRY_FILE)
        generate_country_jsons(db, COLLECTION_NAME, countries_dict)

        asn_dict = load_asn_dict(ASN_FILE)
        generate_asn_json(db, COLLECTION_NAME, asn_dict)

    finally:
        client.close()


if __name__ == "__main__":
    main()
