import os
import yaml
import json
import re
import subprocess
import time
import shutil

def detect_protocol_keys(data):
    known_protocols = ['http', 'code', 'headless', 'javascript', 'tcp']
    return [proto for proto in known_protocols if proto in data]

def extract_fields_from_yaml(file_path, all_tags_set):
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            docs = list(yaml.safe_load_all(f))
            for data in docs:
                if isinstance(data, dict):
                    if data.get("self-contained", False):
                        return None

                    severity = data.get("info", {}).get("severity", "").lower()
                    if severity in ["high", "critical"]:
                        protocols = detect_protocol_keys(data)

                        raw_tags = data.get("info", {}).get("tags", "")
                        filtered_tags = {
                            tag.strip() for tag in raw_tags.split(",")
                            if tag.strip() and not tag.strip().lower().startswith(("cve", "cnvd", "headless", "code", "js", "rce", "network", "tcp"))
                        }
                        all_tags_set.update(filtered_tags)
                        tags_str = ",".join(sorted(filtered_tags))
                        
                        result = {
                            "id": data.get("id", ""),
                            "name": data.get("info", {}).get("name", ""),
                            "severity": severity,
                            "protocol": ",".join(protocols),
                            "tags": tags_str,
                            "shodan-query": data.get("info", {}).get("metadata", {}).get("shodan-query", ""),
                            "fofa-query": data.get("info", {}).get("metadata", {}).get("fofa-query", ""),
                            "censys-query": data.get("info", {}).get("metadata", {}).get("censys-query", "")
                        }

                        # 删除空的 query 字段
                        for key in ["shodan-query", "fofa-query", "censys-query"]:
                            if result.get(key, "") == "":
                                result.pop(key)

                        return result
    except Exception as e:
        print(f"Error parsing {file_path}: {e}")
    return None

def should_skip_dir(path):
    # 判断当前路径中是否包含 dns 或 file 子目录
    return any(skip in path.split(os.sep) for skip in ["dns", "file", "ssl"])

def extract_pixiu_mappings(value) -> list:
    if isinstance(value, list):
        value = " ".join(value)
    elif not isinstance(value, str):
        return []

    mappings = set()  # 使用 set 避免重复

    def clean(s):
        return s.strip().strip('"').strip("'").lower()

    # 1. favicon hash → services.favicon_hash
    for pattern in [
        r'http\.favicon\.hash(?:=|:)[\'"]?(-?\d+)[\'"]?',
        r'icon_hash(?:=|:)[\'"]?(-?\d+)[\'"]?',
    ]:
        for m in re.findall(pattern, value):
            mappings.add(f"Favicon Hash:{clean(m)}")

    # 2. 页面标题 → services.body_title
    for pattern in [
        r'(?<!http\.)title==["\']([^"\']+)["\']',         # title==（必须有引号）
        r'(?<!http\.)title(?:=|:)[\'"]([^\'"]+)[\'"]',    # title=
        r'http\.title(?:=|:)[\'"]([^\'"]+)[\'"]',         # http.title
    ]:
        for m in re.findall(pattern, value, flags=re.IGNORECASE):
            mappings.add(f"Body Title:{clean(m)}")


    # 3. 页面内容 → services.html_body
    for pattern in [
        r'body(?:=|:)[\'"]?([^\'"]+)[\'"]?',
        r'app(?:=|:)[\'"]?([^\'"]+)[\'"]?',
        r'http\.component(?:=|:)[\'"]?([^\'"]+)[\'"]?',
        r'(?:http\.)?html(?:=|:)[\'"]?([^\'"]+)[\'"]?',
    ]:
        for m in re.findall(pattern, value, flags=re.IGNORECASE):
            mappings.add(f"Html Body:{clean(m)}")

    # 4. 服务特征 → services.banner
    for pattern in [
        r'product(?:==|=|:)[\'"]?([^\'"]+)[\'"]?',
        r'header(?:=|:)[\'"]?([^\'"]+)[\'"]?',
    ]:
        for m in re.findall(pattern, value, flags=re.IGNORECASE):
            mappings.add(f"Banner:{clean(m)}")

    # 4.1 容错匹配（无引号但值带空格）→ body / banner
    for pattern, field in [
        (r'product(?:=|:)\s*([^\s,]+(?:\s+[^\s,]+)+)', "Banner"),
        (r'header(?:=|:)\s*([^\s,]+(?:\s+[^\s,]+)+)', "Banner"),
    ]:
        for m in re.findall(pattern, value):
            mappings.add(f"{field}:{clean(m)}")

    # 5. 端口号 → services.service_name
    for m in re.findall(r'port(?:=|:)[\'"]?(\d+)[\'"]?', value):
        mappings.add(f"Service Name:{clean(m)}")

    return sorted(mappings)

def update_nuclei_templates(template_dir="./Nuclei/nuclei-templates"):
    """
    调用 nuclei 命令更新本地模板目录
    """
    try:
        cmd = [
            "nuclei",
            "-update-templates",
            "-ud", template_dir
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        print("[DONE] Nuclei templates更新成功.")
        # print(result.stdout)
    except subprocess.CalledProcessError as e:
        print("[FATL] Nuclei templates更新失败.")
        print(e.stderr)
        exit()

def nuclei_summary(template_dir: str):
    update_nuclei_templates(template_dir)
    all_tags_set = set()

    output_file = os.path.join("tools", "data", "nuclei_summary.jsonl")
    temp_file = output_file + ".tmp"
    os.makedirs(os.path.dirname(output_file), exist_ok=True)

    query_keys = ["shodan-query", "fofa-query", "censys-query"]

    query_count = 0

    with open(output_file, "w", encoding='utf-8') as out_f:
        for root, dirs, files in os.walk(template_dir):
            if should_skip_dir(root):
                continue
            for file in files:
                if file.endswith(".yaml"):
                    full_path = os.path.join(root, file)
                    result = extract_fields_from_yaml(full_path, all_tags_set)
                    if result:
                        if any(result.get(k) for k in query_keys):
                            query_count += 1
                        out_f.write(json.dumps(result, ensure_ascii=False) + "\n")

    with open(temp_file, "w", encoding="utf-8") as out_f:
        with open(output_file, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    result = json.loads(line.strip())
                    pixiu_parts = set()

                    for key in query_keys:
                        value = result.pop(key, None)
                        if not value:
                            continue
                        if isinstance(value, list):
                            for v in value:
                                pixiu_parts.update(extract_pixiu_mappings(v))
                        else:
                            pixiu_parts.update(extract_pixiu_mappings(value))

                    if pixiu_parts:
                        result["pixiu-query"] = sorted(pixiu_parts)

                    out_f.write(json.dumps(result, ensure_ascii=False) + "\n")

                except json.JSONDecodeError as e:
                    print(f"[WARN] JSON decode error: {e}")

    os.replace(temp_file, output_file)
    print(f"[DONE] Nuclei summary written to {output_file} with {query_count} query-enabled templates.")

def load_banner_data(banner_file: str) -> dict:
    """
    读取 JSONL，每行形如：
        {"<ip>": {"Services": {...}, ...}}
    返回结构：
        { "<ip>": { "<service>": {...}, ... }, ... }
    仅提取 Services，忽略 OS/Geo/ASN/Domain 等其他字段。
    若同一 IP 的同名服务重复出现，则保留先出现的版本。
    """
    result = {}

    with open(banner_file, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue

            # 只接受单键字典：{"<ip>": {...}}
            if not isinstance(obj, dict) or len(obj) != 1:
                continue

            ip, record = next(iter(obj.items()))
            if not isinstance(record, dict):
                continue

            services = record.get("Services")
            if not isinstance(services, dict) or not services:
                continue

            dst = result.setdefault(ip, {})
            # 合并服务：同名服务不覆盖
            for svc_name, svc_val in services.items():
                if isinstance(svc_val, dict) and svc_name not in dst:
                    dst[svc_name] = svc_val

    return result

# 检查 banner 中是否包含 key-value 对
def check_banner_match(banner_data, key, value):
    matches = []

    for ip, services in banner_data.items():
        for service_name, service_data in services.items():
            banner_content = service_data.get("Banner", "").lower()
            body_content = service_data.get("Html Body", "").lower()
            title_content = service_data.get("Body Title", "").lower()
            favicon_hash = str(service_data.get("Favicon Hash", "")).lower()

            if key == "Banner" and value in banner_content:
                matches.append({"ip": ip, "service": service_name})
            elif key == "Html Body" and value in body_content:
                matches.append({"ip": ip, "service": service_name})
            elif key == "Body Title" and value in title_content:
                matches.append({"ip": ip, "service": service_name})
            elif key == "Service Name" and value in service_name.lower():
                matches.append({"ip": ip, "service": service_name})
            elif key == "Favicon Hash" and value == favicon_hash:
                matches.append({"ip": ip, "service": service_name})

    return matches

def format_match_targets(match_list):
    """
    将匹配目标格式化为逐行输出：
    http 或 https: http://[ip]:port
    其他协议: [ip]:port
    """
    formatted = []
    for item in match_list:
        ip = item["ip"]
        proto_port = item["service"]

        # 提取协议和端口
        for i, c in enumerate(proto_port):
            if c.isdigit():
                protocol = proto_port[:i]
                port = proto_port[i:]
                break
        else:
            protocol = proto_port
            port = ""

        if protocol in ["http", "https"]:
            formatted.append(f"{protocol}://[{ip}]:{port}")
        else:
            formatted.append(f"[{ip}]:{port}")
    return formatted


def nuclei_targets(banner_file, output_dir, input_file="./tools/data/nuclei_summary.jsonl"):
    # 正则用于解析 pixiu-query（如 "Banner:postgresql"）
    valid_keys = ["Banner", "Html Body", "Body Title", "Service Name", "Favicon Hash"]
    pattern = re.compile(
        rf"^\s*({'|'.join(re.escape(k) for k in valid_keys)})\s*[:：]\s*(.+?)\s*$"
    )

    output_dir = os.path.join(output_dir, "targets")
    if os.path.exists(output_dir):
        shutil.rmtree(output_dir)   # 删除整个目录及其内容
    os.makedirs(output_dir, exist_ok=True)

    banner_data = load_banner_data(banner_file)
    match_cache = {}

    total_lines = sum(1 for _ in open(input_file, "r", encoding="utf-8"))
    print(f"[+] Starting processing {total_lines} lines from {input_file}...")

    with open(input_file, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, 1):
            try:
                data = json.loads(line.strip())
                template_id = data.get("id")
                pixiu_queries = data.get("pixiu-query", [])

                if not template_id or not isinstance(pixiu_queries, list) or not pixiu_queries:
                    continue

                output_lines = []

                for query in pixiu_queries:
                    match = pattern.match(query)
                    if match:
                        key, value = match.groups()
                        if key in valid_keys and banner_data:
                            cache_key = f"{key}:{value}"
                            if cache_key not in match_cache:
                                match_cache[cache_key] = check_banner_match(banner_data, key, value)
                            matches = match_cache[cache_key]

                            if matches:
                                formatted_targets = format_match_targets(matches)
                                print(f"{template_id}: {key} → {value} (匹配到 {len(formatted_targets)} 个目标)")
                                output_lines.extend(formatted_targets)

                if output_lines:
                    output_path = os.path.join(output_dir, template_id)
                    with open(output_path, "w", encoding="utf-8") as out_f:
                        for line in output_lines:
                            out_f.write(line + "\n")

                # 输出进度
                if idx % 100 == 0 or idx == total_lines:
                    print(f"[+] Processed {idx}/{total_lines} lines ({(idx / total_lines) * 100:.2f}%)")

                if idx % 50 == 0:
                    time.sleep(0.01)

            except Exception as e:
                print(f"[!] Error processing line {idx}: {e}")

    print("[✓] Processing nuclei targets completed.")

