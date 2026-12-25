import json
import re
import datetime
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pandas as pd
from bson import BSON, InvalidDocument
from pymongo import MongoClient, ReplaceOne
from pymongo.errors import BulkWriteError, OperationFailure

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mongo_env import resolve_mongodb_uri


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
FALLBACK_COUNTRY = "CN"

# 数据库地址在运行时解析（环境变量或本机配置文件），仓库中不保存任何凭据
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


def _line_key(line):
    """
    从 `{"ip": {...}}` 行里快速取出 IP 键，避免整行 JSON 解析。

    解析失败返回 None，由调用方决定是否回退到 json.loads。
    """
    if not line.startswith('{"'):
        return None

    idx = line.find('": ', 2)

    if idx == -1:
        return None

    return line[2:idx]


def cleanup_stale_temp_files(latest_path):
    """
    删除历史残留的临时文件（进程被 OOM/SIGKILL 强杀时无法自行清理）。

    只清理同一目录下 `.<文件名>.*.tmp` 模式的空文件或旧文件。
    """
    latest_path = Path(latest_path)

    pattern = f".{latest_path.name}.*.tmp"

    removed = 0

    for path in latest_path.parent.glob(pattern):

        try:
            path.unlink()
            removed += 1
            print(f"🧹 清理残留临时文件: {path}")
        except OSError as exc:
            print(f"⚠️ 无法删除残留临时文件 {path}: {exc}")

    return removed


def _line_country_is_unknown(line):
    """
    快速判断一行资产是否属于 country == "Unknown"。

    兼容两种记录格式：
      * 数据库文档： "country": "CN"
      * 旧 banner 记录： "Country": "CN"
    与入库规则一致：国家码缺失或不是 2 位时视为 Unknown。
    """
    for pattern in ('"country": "', '"Country": "'):
        i = line.find(pattern)

        if i == -1:
            continue

        start = i + len(pattern)

        # 正好 2 个字符后就是结束引号 -> 视为有效国家码
        return line[start + 2:start + 3] != '"'

    return True


def _line_timestamp(line):
    """
    快速取出 timestamp（毫秒整数，缺失或非法返回 None，视为最旧）。

    兼容 "timestamp"（数据库文档）与 "Timestamp"（旧 banner 记录）。
    """
    for pattern in ('"timestamp": ', '"Timestamp": '):
        i = line.find(pattern)

        if i == -1:
            continue

        start = i + len(pattern)
        end = start

        while end < len(line) and line[end].isdigit():
            end += 1

        if end == start:
            return None

        try:
            return int(line[start:end])
        except ValueError:
            return None

    return None


def _timestamp_bucket(timestamp, resolution="ms"):
    """
    Unknown 资产的排序桶（None 归到最旧的 -1）。

    resolution="ms" 时按毫秒精确排序；桶数量过大时会退化为秒级。
    """
    if timestamp is None:
        return -1

    if resolution == "s":
        return timestamp // 1000

    return timestamp


def normalize_record(ip, data):
    """
    把一条资产记录统一成数据库文档格式。

    * 已是数据库文档（含 ip_index_high）：原样返回；
    * 是 banner 记录（含 IP Index / Services）：用 create_document() 转换。

    返回 None 表示该记录无法规范化，调用方应跳过。
    """
    if not isinstance(data, dict):
        return None

    if "ip_index_high" in data:
        data.setdefault("ip", ip)
        return data

    if "IP Index" in data:
        try:
            return create_document(ip, data)
        except Exception as exc:
            print(f"⚠️ {ip} 规范化失败: {exc}")
            return None

    return None


# Unknown 统计桶超过该数量时退化为秒级，控制内存
UNKNOWN_HIST_MAX_BUCKETS = 3_000_000


def _add_unknown_bucket(hist, timestamp):
    """
    记录一条 Unknown 资产的时间桶，超量时自动退化为秒级。

    返回当前分辨率（"ms" 或 "s"）。
    """
    key = _timestamp_bucket(timestamp, "ms")
    hist[key] = hist.get(key, 0) + 1

    if len(hist) <= UNKNOWN_HIST_MAX_BUCKETS:
        return "ms"

    degraded = {}

    for k, v in hist.items():
        nk = -1 if k == -1 else k // 1000
        degraded[nk] = degraded.get(nk, 0) + v

    hist.clear()
    hist.update(degraded)

    return "s"


def _line_country_code(line):
    """
    取出一行记录的国家码（兼容 "country" / "Country"），取不到返回 None。
    """
    for pattern in ('"country": "', '"Country": "'):

        i = line.find(pattern)

        if i == -1:
            continue

        start = i + len(pattern)
        end = line.find('"', start)

        if end == -1:
            return None

        return line[start:end]

    return None


def _scan_country_buckets(path, country, resolution="ms"):
    """
    扫描一遍本地备份，统计指定国家码的数量与时间戳分布（删除 CN 旧资产时用）。
    """
    count = 0
    hist = {}

    with open(path, "r", encoding="utf-8") as f:

        for line in f:

            if _line_country_code(line) != country:
                continue

            count += 1
            bucket = _timestamp_bucket(_line_timestamp(line), resolution)
            hist[bucket] = hist.get(bucket, 0) + 1

    return count, hist


def _pick_bucket_threshold(hist, take):
    """
    选出删除阈值桶：比它旧的全删，该桶内再删 need 条。

    返回 (threshold, need_in_bucket)。
    """
    if take <= 0:
        return None, 0

    before = 0

    for bucket in sorted(hist):

        if before + hist[bucket] >= take:
            return bucket, take - before

        before += hist[bucket]

    buckets = sorted(hist)

    return (buckets[-1], take - before) if buckets else (None, 0)

def enforce_backup_limit(
    path,
    total_records,
    unknown_records,
    unknown_hist,
    max_records=None,
    resolution="ms",
    cn_records=None,
    cn_hist=None,
):
    """
    本地备份的 1000 万上限，删除规则与数据库一致：

    1. 先删 country == "Unknown"，timestamp 升序（缺失视为最旧）；
    2. Unknown 不足时，再删 country == "CN" 的旧资产（同样 timestamp 升序）；
    3. 两者都不足时才告警，不会删除其他国家资产。

    返回 (删除数量, 剩余数量)。
    """
    if max_records is None:
        max_records = MAX_COLLECTION_SIZE

    if total_records <= max_records:
        print(
            f"✅ 本地备份未超过 {max_records:,} 条"
            f"（当前 {total_records:,}），无需清理"
        )
        return 0, total_records

    excess = total_records - max_records
    take_unknown = min(excess, unknown_records)
    remaining = excess - take_unknown

    print(
        f"🧹 本地备份超限：{total_records:,} > {max_records:,}，"
        f"需删除 {excess:,} 条；先删 Unknown {take_unknown:,} 条"
    )

    take_cn = 0

    if remaining > 0:

        if cn_hist is None:
            cn_records, cn_hist = _scan_country_buckets(path, FALLBACK_COUNTRY, resolution)

        take_cn = min(remaining, cn_records or 0)

        print(
            f"⚠️ Unknown 资产不足（可删 {unknown_records:,} 条），"
            f"继续删除最旧的 {take_cn:,} 条 country={FALLBACK_COUNTRY} 资产"
            f"（可删 {cn_records or 0:,} 条）"
        )

    if take_unknown + take_cn < excess:
        print(
            f"⚠️ Unknown + {FALLBACK_COUNTRY} 仍不足：计划删除 {excess:,} 条，"
            f"实际只能删除 {take_unknown + take_cn:,} 条"
        )

    if take_unknown + take_cn <= 0:
        return 0, total_records

    unk_threshold, unk_need = _pick_bucket_threshold(unknown_hist, take_unknown)
    cn_threshold, cn_need = _pick_bucket_threshold(cn_hist or {}, take_cn)

    tmp_path = path + ".trim.tmp"
    dropped_unknown = 0
    dropped_cn = 0
    dropped_in_unk = 0
    dropped_in_cn = 0
    kept = 0
    replaced = False

    try:

        with open(path, "r", encoding="utf-8") as src, open(
            tmp_path, "w", encoding="utf-8"
        ) as dst:

            for line in src:

                code = _line_country_code(line)
                is_unknown = code is None or len(code) != 2

                if dropped_unknown < take_unknown and is_unknown:

                    bucket = _timestamp_bucket(_line_timestamp(line), resolution)

                    if bucket < unk_threshold or (
                        bucket == unk_threshold and dropped_in_unk < unk_need
                    ):

                        if bucket == unk_threshold:
                            dropped_in_unk += 1

                        dropped_unknown += 1
                        continue

                elif dropped_cn < take_cn and code == FALLBACK_COUNTRY:

                    bucket = _timestamp_bucket(_line_timestamp(line), resolution)

                    if bucket < cn_threshold or (
                        bucket == cn_threshold and dropped_in_cn < cn_need
                    ):

                        if bucket == cn_threshold:
                            dropped_in_cn += 1

                        dropped_cn += 1
                        continue

                dst.write(line)
                kept += 1

            dst.flush()
            os.fsync(dst.fileno())

        if kept == 0:
            raise RuntimeError("本地备份清理后为空，已中止")

        os.replace(tmp_path, path)
        replaced = True

    finally:

        if not replaced and os.path.exists(tmp_path):
            os.remove(tmp_path)

    print(
        f"✅ 本地备份已清理：删除 Unknown {dropped_unknown:,} 条 + "
        f"{FALLBACK_COUNTRY} {dropped_cn:,} 条，剩余 {kept:,} 条（上限 {max_records:,}）"
    )

    return dropped_unknown + dropped_cn, kept


def merge_json_files_to_latest(file1, file2):
    """
    将 file2 增量合并到 file1（流式，内存占用只与增量文件相关）。

    文件格式：JSON Lines，每行均为单 key：
        {"IPv6地址": { ... 数据库文档 / banner 记录 ... }}

    行内记录统一为**数据库文档格式**（与远端 Hassets_latest 一致）：
      * 增量 file2 是 banner 记录，合并前用 create_document() 转换；
      * file1 如果是旧的 banner 记录行，也会就地转换成数据库文档。

    合并规则：
    - 增量文件 file2（当天的 banner，通常几百 MB）读入内存；
    - 全量备份 file1（可能几十 GB）逐行流式读取：命中就替换成新记录，
      不命中原样透传；
    - **同一 IP 只保留一条**（与远端 ip 唯一索引等价：基线里的重复行只留首条，
      增量内部的重复取最后一条）；
    - 1000 万上限按去重后的唯一 IP 数计算；
    - file2 独有的 IP 追加到末尾；
    - 最后原子替换 file1。

    注意：该函数只更新本地 latest JSON 备份，不再用于 MongoDB 全量导入。
    """
    if not file2 or not os.path.exists(file2):
        raise FileNotFoundError(f"增量文件不存在: {file2}")

    latest_path = Path(file1)
    latest_path.parent.mkdir(parents=True, exist_ok=True)

    # 进程被强杀（OOM/SIGKILL）时无法清理临时文件，启动时先清历史残留
    cleanup_stale_temp_files(latest_path)

    # 1) 增量文件读入内存（通常 10 万级 IP，几百 MB），并统一成数据库文档
    print(f"📥 Loading increments from {file2} ...")
    incoming = {}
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
                doc = normalize_record(key, value)
                if doc is None:
                    print(f"⚠️ Skipped line {i} in {file2}: 无法识别的记录格式")
                    continue
                incoming[key] = doc
                if i % 100_000 == 0:
                    print(f"✅ Loaded {i} increment lines")
            except Exception as e:
                print(f"⚠️ Skipped line {i} in {file2}: {e}")

    if not incoming:
        raise ValueError(f"增量文件没有有效记录: {file2}")

    # 大型备份必须在目标目录生成，避免耗尽 /tmp 所在的系统盘。
    # 同一文件系统内使用 os.replace，失败时保留原备份。
    temp_output = tempfile.NamedTemporaryFile(
        "w", dir=latest_path.parent, prefix=f".{latest_path.name}.",
        suffix=".tmp", delete=False, encoding="utf-8",
    )
    temp_path = temp_output.name

    stats = {
        "base_lines": 0,
        "replaced": 0,
        "passed": 0,
        "skipped": 0,
        "migrated": 0,
        "deduped": 0,
        "appended": 0,
        "total": 0,
        "unknown": 0,
    }
    unknown_hist = {}
    hist_resolution = "ms"
    replaced = False

    # 去重状态：seen_keys 记录已写出的 IP（远端有 ip 唯一索引，本地也必须唯一）
    seen_keys = set()

    def emit(out_line):
        """写出一行，并按“去重后的唯一 IP”统计总量与 Unknown 分布。"""
        nonlocal hist_resolution

        temp_output.write(out_line)
        stats["total"] += 1

        if _line_country_is_unknown(out_line):
            stats["unknown"] += 1
            hist_resolution = _add_unknown_bucket(
                unknown_hist,
                _line_timestamp(out_line),
            )

    try:
        # 2) 全量备份流式处理
        if os.path.exists(file1):

            print(f"🌊 Streaming {file1} ...")

            with open(file1, "r", encoding="utf-8") as f1:

                for i, line in enumerate(f1, 1):

                    stats["base_lines"] += 1

                    if not line.strip():
                        continue

                    if not line.endswith("\n"):
                        line += "\n"

                    # 快速取键：命中才需要改写，其余行原样透传
                    key = _line_key(line)

                    if key is None:

                        try:
                            obj = json.loads(line)

                            if not isinstance(obj, dict) or len(obj) != 1:
                                stats["skipped"] += 1
                                temp_output.write(line)
                                continue

                            key = next(iter(obj))

                        except Exception:
                            # 无法解析的旧行原样保留，避免静默丢数据
                            stats["skipped"] += 1
                            temp_output.write(line)
                            continue

                    if key in incoming:

                        out_line = (
                            json.dumps(
                                {key: incoming.pop(key)},
                                ensure_ascii=False,
                            )
                            + "\n"
                        )

                        stats["replaced"] += 1

                    else:

                        # 旧格式（banner 记录）基线：就地转成数据库文档
                        if '"IP Index"' in line:

                            doc = None

                            try:
                                doc = normalize_record(key, json.loads(line)[key])

                            except Exception:
                                doc = None

                            if doc is not None:
                                out_line = (
                                    json.dumps({key: doc}, ensure_ascii=False)
                                    + "\n"
                                )
                                stats["migrated"] += 1

                            else:
                                out_line = line
                                stats["passed"] += 1

                        else:

                            out_line = line
                            stats["passed"] += 1

                    # 去重：同一 IP 只保留一条（基线里已写过的直接跳过）
                    if key in seen_keys:

                        stats["deduped"] += 1
                        continue

                    seen_keys.add(key)
                    emit(out_line)

                    if i % 500_000 == 0:
                        print(
                            f"  ... {i:,} lines, replaced={stats['replaced']:,}, "
                            f"increment left={len(incoming):,}"
                        )

        else:
            print(f"ℹ️ {file1} 不存在，将直接用 {file2} 生成新的 latest 备份")

        # 3) 追加增量文件独有的 IP（增量内部重复已在 dict 里取最后一条）
        for key, value in incoming.items():
            out_line = json.dumps({key: value}, ensure_ascii=False) + "\n"
            stats["appended"] += 1
            emit(out_line)

        incoming.clear()

        temp_output.flush()
        os.fsync(temp_output.fileno())
        temp_output.close()

        os.replace(temp_path, file1)
        replaced = True

        print(
            f"✅ latest JSON 备份已更新: {file1}, "
            f"base_lines={stats['base_lines']:,} "
            f"replaced={stats['replaced']:,} "
            f"migrated={stats['migrated']:,} "
            f"deduped={stats['deduped']:,} "
            f"appended={stats['appended']:,} "
            f"passed={stats['passed']:,} "
            f"skipped={stats['skipped']:,} "
            f"total={stats['total']:,} "
            f"unknown={stats['unknown']:,}"
        )

        # 4) 本地备份同样限制在 1000 万，删除规则与数据库一致
        enforce_backup_limit(
            file1,
            stats["total"],
            stats["unknown"],
            unknown_hist,
            resolution=hist_resolution,
        )

    except Exception as e:
        print(f"❌ Error during merging latest JSON: {e}")
        raise

    finally:
        try:
            temp_output.close()
        except Exception:
            pass

        if not replaced and os.path.exists(temp_path):
            os.remove(temp_path)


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


def trim_old_assets_by_country(
    collection,
    delete_count,
    country=UNKNOWN_COUNTRY,
    delete_batch_size=TRIM_DELETE_BATCH_SIZE,
):
    """
    删除指定国家码中 timestamp 最早的若干文档。

    删除规则：
    1. 只删除 country == <country> 的文档；
    2. timestamp 升序，最早的最先删；
    3. timestamp 缺失/None 在升序排序中靠前，因此也会优先删除；
    4. 分批读取 _id + delete_many，避免一次性加载大量 _id。

    返回实际删除数量。
    """
    if delete_count <= 0:
        return 0

    deleted_total = 0
    print(f"🧹 需要删除 {delete_count:,} 条旧 country={country} 资产")

    while deleted_total < delete_count:
        current_batch_size = min(delete_batch_size, delete_count - deleted_total)

        old_docs = list(
            collection.find(
                {"country": country},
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

        print(f"  已删除 {deleted_total:,}/{delete_count:,} 条 country={country} 的旧资产")

        if result.deleted_count == 0:
            break

    if deleted_total < delete_count:
        print(
            f"⚠️ country={country} 资产不足：计划删除 {delete_count:,} 条，"
            f"实际仅删除 {deleted_total:,} 条"
        )

    return deleted_total


# 兼容旧调用名
def trim_old_unknown_assets(collection, delete_count, delete_batch_size=TRIM_DELETE_BATCH_SIZE):
    return trim_old_assets_by_country(
        collection, delete_count, UNKNOWN_COUNTRY, delete_batch_size
    )


def enforce_collection_limit(
    collection,
    current_count=None,
    max_documents=MAX_COLLECTION_SIZE,
):
    """
    把集合压回 max_documents 条以内。

    顺序：先删 timestamp 最早的 country=Unknown，数量不足时再删最旧的
    country=CN；两者都耗尽仍超限才报错。返回最终精确文档数。
    """
    if current_count is None:
        current_count = collection.count_documents({})

    if current_count <= max_documents:
        print(f"✅ 当前集合未超过 {max_documents:,} 条（当前 {current_count:,}），无需清洗")
        return current_count

    excess = current_count - max_documents

    print(
        f"🧹 集合超限：{current_count:,} > {max_documents:,}，需删除 {excess:,} 条；"
        f"先删最旧的 country={UNKNOWN_COUNTRY}，不足时再删最旧的 country={FALLBACK_COUNTRY}"
    )

    deleted = trim_old_assets_by_country(collection, excess, UNKNOWN_COUNTRY)
    remaining = excess - deleted

    if remaining > 0:
        print(
            f"⚠️ Unknown 资产不足（已删 {deleted:,} 条），"
            f"继续删除最旧的 {remaining:,} 条 country={FALLBACK_COUNTRY} 资产"
        )
        deleted += trim_old_assets_by_country(collection, remaining, FALLBACK_COUNTRY)

    final_count = collection.count_documents({})

    print(
        f"🧹 清洗完成: 计划删除={excess:,}，实际删除={deleted:,}，"
        f"清洗后={final_count:,}"
    )

    if final_count > max_documents:
        raise RuntimeError(
            f"容量清洗未达到目标：当前仍有 {final_count:,} 条，"
            f"超过上限 {final_count - max_documents:,} 条；"
            f"country={UNKNOWN_COUNTRY} 与 country={FALLBACK_COUNTRY} 的可删除资产均已耗尽。"
        )

    return final_count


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

                    # banner 记录会被转换；已是数据库文档（本地 latest 备份）则原样使用
                    doc = normalize_record(ip, ip_data)

                    if doc is None:
                        print(f"⚠️ 第 {i} 行无法识别的记录格式，已跳过")
                        skipped += 1
                        continue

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

        # 先删最旧的 Unknown，不足时再删最旧的 CN，把集合压回 1000 万
        final_count = enforce_collection_limit(
            collection,
            before_cleanup_count,
            MAX_COLLECTION_SIZE,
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

    client = MongoClient(resolve_mongodb_uri())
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
