import json
import re
import datetime
import os
from pymongo import MongoClient
from pymongo.errors import BulkWriteError
import pandas as pd
import shutil
import tempfile
from bson import BSON, InvalidDocument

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

    pattern = re.compile(rf"^{re.escape(prefix)}(\d{{4}}-\d{{2}}-\d{{2}})(?:\.jsonl|\.json)?$")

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
    temp_output = tempfile.NamedTemporaryFile('w', delete=False, encoding='utf-8')
    temp_path = temp_output.name
    merged = {}

    try:
        print(f"📥 Loading keys from {file1} ...")
        with open(file1, 'r', encoding='utf-8') as f1:
            for i, line in enumerate(f1, 1):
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
        with open(file2, 'r', encoding='utf-8') as f2:
            for i, line in enumerate(f2, 1):
                try:
                    obj = json.loads(line)
                    if len(obj) != 1:
                        print(f"⚠️  Skipped line {i} in {file2}: not a single key-value pair")
                        continue
                    key, value = next(iter(obj.items()))
                    merged[key] = value  # ✅ file2 优先
                    if i % 100_000 == 0:
                        print(f"✅ Merged {i} lines from {file2}")
                except Exception as e:
                    print(f"⚠️  Skipped line {i} in {file2}: {e}")

        print(f"📝 Writing merged data to {temp_path} ...")
        for i, (k, v) in enumerate(merged.items(), 1):
            json.dump({k: v}, temp_output, ensure_ascii=False)
            temp_output.write('\n')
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

def ip6int_to_ints(ip6int):
    high = (ip6int >> 80) & (2**48 - 1)  # High 48 bits
    mid = (ip6int >> 32) & (2**48 - 1)   # Mid 48 bits
    low = ip6int & (2**32 - 1)            # Low 32 bits
    return high, mid, low

def process_service_data(service_name, service_data):
    """处理服务数据生成标准化文档"""
    service_info = {
        "service_name": service_name.upper(),
        "banner": service_data.get("Banner", ""),
        "banner_hash": service_data.get("Banner Hash", None)
    }

    if service_name.startswith("https-"):
        # HTTPS 既有 HTTP body，又有 TLS 信息
        service_info.update({
            "body_title": service_data.get("Body Title"),
            "body_sha256": service_data.get("Body sha256"),
            "body": service_data.get("Body"),
            "jarm": service_data.get("Jarm"),
        })
    elif service_name.startswith("http-"):
        # 纯 HTTP
        service_info.update({
            "body_title": service_data.get("Body Title"),
            "body_sha256": service_data.get("Body sha256"),
            "body": service_data.get("Body"),
        })

    
    return service_info

def create_document(ip, ip_data):
    """根据IP数据创建MongoDB文档"""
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
        "country": ip_data.get("Country", "Unknown"),
        "asn": ip_data.get("ASN", "Unknown"),
        "as_name": ip_data.get("AS Name", "Unknown"),
        "timestamp": timestamp
    }
    
    # 可选字段处理
    if "Domain Name" in ip_data:
        document["domain_name"] = ip_data["Domain Name"]
    
    if "OS" in ip_data:
        os_info = ip_data["OS"]
        document.update({
            "os_device_type": os_info.get("Device Type", "Unknown"),
            "os_name": os_info.get("OS", "Unknown")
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
            "poc_name": poc_info.get("Name", ""),
            "poc_description": ip_data.get("Description", ""),
            "severity_score": ip_data.get("Severity Score", 0)
        })

    return document

def batch_insert_to_mongo(collection, data_batch):
    """批量插入文档到MongoDB"""
    try:
        if data_batch:
            collection.insert_many(data_batch, ordered=False)
    except BulkWriteError as bwe:
        print(f"批量插入部分失败，成功插入 {bwe.details['nInserted']} 条记录")

def is_valid_bson_document(doc, max_size=16 * 1024 * 1024):
    """判断文档是否小于 MongoDB 单文档最大限制"""
    try:
        return len(BSON.encode(doc)) <= max_size
    except InvalidDocument as e:
        print(f"⚠️ 文档无效（BSON编码失败）: {e}")
        return False

def process_large_json_file(file_path, db, collection_name, batch_size=1000, temp_collection_name="temp_collection"):
    """处理大型 JSON Lines 文件并导入 MongoDB"""
    temp_collection = db[temp_collection_name]
    total = 0
    skipped = 0
    batch = []

    try:
        # 清理临时集合（如存在）
        if temp_collection_name in db.list_collection_names():
            temp_collection.drop()

        with open(file_path, 'r', encoding='utf-8') as file:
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
                        batch_insert_to_mongo(temp_collection, batch)
                        batch = []

                except json.JSONDecodeError as e:
                    print(f"⚠️ JSON 解码错误（第 {i} 行）: {e}")
                    skipped += 1

                if i % 100_000 == 0:
                    print(f"📥 已处理 {i} 行，成功插入文档数: {total}")

            # 插入剩余的批次
            if batch:
                batch_insert_to_mongo(temp_collection, batch)

        # 原子切换集合
        if collection_name in db.list_collection_names():
            db[collection_name].drop()

        db[temp_collection_name].rename(collection_name)
        print(f"✅ 数据导入成功: 数据库 `{db.name}`，集合 `{collection_name}`，总文档数: {db[collection_name].count_documents({})}")

    except Exception as e:
        # 错误处理与清理
        print(f"❌ 数据导入失败: {str(e)}")
        if temp_collection_name in db.list_collection_names():
            temp_collection.drop()
        raise

    finally:
        # 最终清理（如果 temp_collection 还存在且主集合也存在）
        if temp_collection_name in db.list_collection_names() and \
           collection_name in db.list_collection_names():
            temp_collection.drop()

def copy_and_replace_files(src_folder, dest_folder):
    for filename in os.listdir(src_folder):
        src_file_path = os.path.join(src_folder, filename)
        dest_file_path = os.path.join(dest_folder, filename)
        
        if os.path.isfile(src_file_path):
            shutil.copy2(src_file_path, dest_file_path)
            print(f"copied and replaced: {src_file_path} to {dest_file_path}")

if __name__ == "__main__":

    client = MongoClient('mongodb://dabing:ipv6celiang@localhost:27017/', authSource='Hassets')
    db = client['Hassets']

    closest_banner_file = find_latest_file_with_date(prefix = "Hhitlist-banner_", folder="data/")
    latest_json_file = "data/Hassets_latest.json"

    merge_json_files_to_latest(latest_json_file, closest_banner_file)

    collection_name = latest_json_file.rstrip(".json").replace("data/", "")
    
    process_large_json_file(
        file_path=latest_json_file,
        db=db,
        collection_name=collection_name
    )
    
    pipeline = [
        {"$project": {"country": {"$ifNull": ["$country", "Unknown"]}}},  # 处理空的 Country 字段
        {"$group": {"_id": "$country", "ip_count": {"$sum": 1}}},
        {"$sort": {"ip_count": -1}}
    ]

    # 执行聚合查询
    results = db[collection_name].aggregate(pipeline)

    # 整理数据
    cc_dict = {}
    for result in results:
        country_code = result["_id"]
        ip_count = result["ip_count"]
        cc_dict[country_code] = ip_count

    with open('./tools/data/CC-Country.json', 'r', encoding='utf-8') as f: # CC to country name
        countries_dict = json.load(f)

    all_cc_result = {"title": f"IPv6 Assets by Country (K)", "data": []}
    for cc, ip_count in cc_dict.items():
        try:
            all_cc_result["data"].append({"name": f"{cc}-{countries_dict[cc]}", "value": round(ip_count / 1000, 2)})
        except KeyError:
            pass    

    # 保存为 JSON 文件
    output_json_file = "data/jsons/countryAsset.json"
    with open(output_json_file, 'w', encoding='utf-8') as f:
        json.dump(all_cc_result, f, ensure_ascii=False, indent=2)

    print(f"results successfully saved to {output_json_file}")

    top_cc_result = {"data": [], "unit": "K"}
    print('total Countries:', len(cc_dict))

    filtered_cc = [(cc, num) for cc, num in cc_dict.items() if cc != "Unknown"]
    top10_cc = sorted(filtered_cc, key=lambda x: x[1], reverse=True)[:10]

    # 填充数据
    for cc, num in top10_cc:
        top_cc_result["data"].append({
            "name": f"{cc}-{countries_dict[cc]}",  # 使用国家代码
            "value": round(num / 1000, 2)
        })

    output_json_file = "data/jsons/topCountry.json"

    # 将结果写入 JSON 文件
    with open(output_json_file, 'w', encoding='utf-8') as f:
        json.dump(top_cc_result, f, ensure_ascii=False, indent=2)
    
    print(f"top 10 countries data exported to {output_json_file}")

    ASname_dict = dict()
    data = pd.read_csv('./tools/data/GeoLite2-ASN-Blocks-IPv6.csv')
    for _, line in data.iterrows():
        ASname_dict[line["autonomous_system_number"]] = line["autonomous_system_organization"]

    pipeline = [
        {"$match": {"asn": {"$exists": True, "$ne": ""}}},  # 筛选出asn字段存在且不为空的文档
        {"$group": {"_id": "$asn", "ip_count": {"$sum": 1}}},  # 按ASN分组并统计IP数量
        {"$sort": {"ip_count": -1}},  # 按IP数量降序排序
        {"$limit": 11}  # 取前10个ASN
    ]

    # 执行聚合查询
    results = list(db[collection_name].aggregate(pipeline))

    # 组织数据
    top_asn_result = {"data": [], "unit": "K"}
    for result in results:
        asn = result["_id"]
        if asn != 'Unknown':
            ip_count = result["ip_count"]
            top_asn_result["data"].append({
                "name": f"AS{asn}-{ASname_dict[int(asn)]}",  # 格式化名称
                "value": round(ip_count / 1000, 2)  # 转换单位为千，保留两位小数
            })

    # 生成输出 JSON 文件名
    output_json_file = f"data/jsons/topAS.json"

    # 写入 JSON 文件
    with open(output_json_file, 'w', encoding='utf-8') as f:
        json.dump(top_asn_result, f, ensure_ascii=False, indent=2)

    print(f"top 10 ASN data exported to {output_json_file}")

    client.close()

    src_folder = 'data/jsons'  
    dest_folder = '/dabing/vue-ipv6/src/data'  
    copy_and_replace_files(src_folder, dest_folder)