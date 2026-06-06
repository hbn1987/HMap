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


MONGODB_URI = os.getenv(
    "MONGODB_URI",
    "mongodb://root:M26V2J_Wj4bYjB2WPWgGg@81.68.128.201:30000/admin"
)
DB_NAME = "Hassets"
COLLECTION_NAME = "Hassets4_latest"

BANNER_PREFIX = "Hhitlist4-banner_"
DATA_FOLDER = "data4/"
LATEST_JSON_FILE = "data4/Hassets4_latest.json"
JSON_OUTPUT_FOLDER = "data4/jsons"
VUE_DATA_FOLDER = "/dabing/vue-ipv6/src/data"

COUNTRY_FILE = "./tools/data/CC-Country.json"
ASN_FILE = "./tools/data/GeoLite2-ASN-Blocks-IPv4.csv"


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

    temp_output = tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8")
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

        temp_output.close()
        shutil.move(temp_path, file1)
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
        "country": ip_data.get("Country", "Unknown"),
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
    这里默认创建普通索引，避免历史数据中存在重复 ip 时 unique 索引创建失败。
    如果你确认集合中 ip 唯一，可手动在 MongoDB 中改建 unique 索引。
    """
    try:
        collection.create_index("ip", background=True)
        print("✅ 已确认/创建 ip 索引")
    except OperationFailure as e:
        print(f"⚠️ 创建 ip 索引失败，但不影响继续执行 upsert: {e}")


def batch_upsert_to_mongo(collection, data_batch):
    """
    批量按 ip 更新/插入。
    与 latest JSON 的合并语义保持一致：同一 IP 使用新文档整体覆盖旧文档。
    """
    if not data_batch:
        return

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
        return

    try:
        result = collection.bulk_write(operations, ordered=False)
        print(
            "批量 upsert 完成: "
            f"matched={result.matched_count}, "
            f"modified={result.modified_count}, "
            f"upserted={len(result.upserted_ids)}"
        )
    except BulkWriteError as bwe:
        print(f"批量 upsert 部分失败: {bwe.details}")
        raise


def process_large_json_file(file_path, db, collection_name, batch_size=1000):
    """
    增量处理 JSON Lines 文件，并按 ip upsert 到 MongoDB 原集合。
    不创建临时集合，不 drop 原集合，因此不会导致索引重建。
    """
    if not file_path or not os.path.exists(file_path):
        raise FileNotFoundError(f"输入文件不存在: {file_path}")

    collection = db[collection_name]
    ensure_ip_index(collection)

    total = 0
    skipped = 0
    batch = []

    try:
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

        print(
            f"✅ 增量更新完成: 数据库 `{db.name}`，集合 `{collection_name}`，"
            f"本次有效文档数: {total}，跳过: {skipped}，"
            f"当前总文档数: {collection.count_documents({})}"
        )

    except Exception as e:
        print(f"❌ 数据更新失败: {str(e)}")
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

        # 1. 先使用 closest_banner_file 增量 upsert 到 MongoDB。
        #    不再先 merge latest JSON，也不再导入全集，因此避免重复全量更新。
        process_large_json_file(
            file_path=closest_banner_file,
            db=db,
            collection_name=COLLECTION_NAME,
        )

        # 2. MongoDB 更新成功后，再更新本地 latest JSON 备份。
        #    该步骤只维护 data4/Hassets4_latest.json，不再用于数据库导入。
        merge_json_files_to_latest(LATEST_JSON_FILE, closest_banner_file)

        # 3. 基于 MongoDB 当前集合重新生成前端统计 JSON。
        countries_dict = load_country_dict(COUNTRY_FILE)
        generate_country_jsons(db, COLLECTION_NAME, countries_dict)

        asn_dict = load_asn_dict(ASN_FILE)
        generate_asn_json(db, COLLECTION_NAME, asn_dict)

    finally:
        client.close()

    # 4. 同步前端数据文件。
    copy_and_replace_files(JSON_OUTPUT_FOLDER, VUE_DATA_FOLDER)


if __name__ == "__main__":
    main()
