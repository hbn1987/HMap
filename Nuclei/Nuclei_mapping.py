import json
import os
import re
import time
import subprocess
from concurrent.futures import ThreadPoolExecutor
import psutil
import math

def load_banner_data(banner_file):
    banner_data = {}
    try:
        with open(banner_file, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    data = json.loads(line.strip())
                    ip = data.get("ip")
                    if not ip:
                        continue
                    # 当前行中的服务数据（排除 ip 字段）
                    services = {k: v for k, v in data.items() if k != "ip"}
                    if ip not in banner_data:
                        banner_data[ip] = {}
                    # 合并服务字典（不会覆盖已有的服务）
                    banner_data[ip].update(services)
                except json.JSONDecodeError as e:
                    print(f"[!] Error parsing banner line: {e}")
    except FileNotFoundError:
        print(f"[!] Banner file {banner_file} not found")
    return banner_data

# 检查 banner 中是否包含 key-value 对
def check_banner_match(banner_data, key, value):
    matches = []

    for ip, services in banner_data.items():
        for service_name, service_data in services.items():
            banner_content = service_data.get("Banner", "").lower()
            body_content = service_data.get("Body", "").lower()
            title_content = service_data.get("Body Title", "").lower()

            if key == "Banner" and value in banner_content:
                matches.append({"ip": ip, "service": service_name})
            elif key == "Body" and value in body_content:
                matches.append({"ip": ip, "service": service_name})
            elif key == "Body Title" and value in title_content:
                matches.append({"ip": ip, "service": service_name})
            elif key == "Service Name" and value in service_name.lower():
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


def process_files(input_file, output_dir, banner_file="banner_extract.jsonl"):
    # 正则用于解析 pixiu-query（如 "Banner:postgresql"）
    valid_keys = ["Banner", "Body", "Body Title", "Service Name"]
    pattern = re.compile(
        rf"^\s*({'|'.join(re.escape(k) for k in valid_keys)})\s*[:：]\s*(.+?)\s*$"
    )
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

    print("[✓] Processing completed.")

# ===== 强制杀残留 nuclei 进程 =====
def kill_lingering_nuclei():
    for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
        try:
            if 'nuclei' in proc.info['name'] or 'nuclei' in ' '.join(proc.info['cmdline']):
                print(f"[CLEANUP] Killing lingering nuclei PID={proc.pid}")
                proc.kill()
        except Exception as e:
            print(f"[ERROR] Failed to kill PID={proc.pid}: {e}")

# ===== 启动 nuclei 子进程 =====
def run_nuclei_with_pgid(template_id):
    target_file = os.path.join(targets_dir, template_id)
    temp_output = f"results_{template_id}.jsonl"
    cmd = [
        "nuclei", "-l", target_file,
        "-id", template_id,
        "-t", template_dir,
        "-iv", "6",
        "-jsonl", "-o", temp_output,
        "-silent", "-no-color",
        "-c", "1000", "-rl", "1000",
        "-timeout", "3", "-retries", "0"
    ]
    try:
        print(f"[START] {template_id}")
        process = subprocess.Popen(
            cmd,
            preexec_fn=os.setsid,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        return (template_id, process, temp_output)
    except Exception as e:
        print(f"[ERROR] Failed to start {template_id}: {e}")
        return (template_id, None, None)

def run_batches():
    template_ids = [f for f in os.listdir(targets_dir) if os.path.isfile(os.path.join(targets_dir, f))]
    total_templates = len(template_ids)
    batches = math.ceil(total_templates / max_workers)
    timeout_seconds = int(total_time_budget / batches)

    print(f"[INFO] Total templates: {total_templates}")
    print(f"[INFO] Max workers per batch: {max_workers}")
    print(f"[INFO] Total batches: {batches}")
    print(f"[INFO] Timeout per batch: {timeout_seconds // 60} minutes")

    for i in range(0, total_templates, max_workers):
        batch = template_ids[i:i + max_workers]
        print(f"\n[INFO] Processing batch {i // max_workers + 1}/{batches}: {batch}")

        start_time = time.time()
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(run_nuclei_with_pgid, tid): tid for tid in batch}
            processes = {}

            # 等待所有子任务启动（最多60秒）
            startup_deadline = time.time() + 60
            while futures and time.time() < startup_deadline:
                for future in list(futures):
                    if future.done():
                        try:
                            template_id, process, temp_output = future.result()
                            if process:
                                processes[template_id] = (process, temp_output)
                            futures.pop(future)
                        except Exception as e:
                            print(f"[ERROR] Cannot start task: {e}")
                            futures.pop(future)
                time.sleep(1)

            if futures:
                print(f"[WARNING] {len(futures)} tasks did not start in time.")
                for future in futures:
                    try:
                        print(f"[SKIP] {futures[future]} did not start properly.")
                    except:
                        pass
                futures.clear()

            # ===== 监控运行状态并控制 timeout =====
            while True:
                all_finished = True
                for template_id in list(processes.keys()):
                    proc, temp_output = processes[template_id]
                    if proc.poll() is not None:
                        code = proc.returncode
                        if code == 0:
                            print(f"[DONE] {template_id}")
                        else:
                            print(f"[FAIL] {template_id} exited with {code}")
                        processes.pop(template_id)
                    else:
                        all_finished = False

                elapsed = time.time() - start_time
                if all_finished:
                    break
                if elapsed > timeout_seconds:
                    print("[TIMEOUT] Batch exceeded timeout. Killing remaining tasks...")
                    kill_lingering_nuclei()
                    break

                time.sleep(check_interval)

    # ===== 最终清理（先 kill） =====
    try:
        kill_lingering_nuclei()
        subprocess.run(["pkill", "-9", "nuclei"], check=False)
        print("[CLEANUP] kill_lingering_nuclei + pkill executed")
    except Exception as e:
        print(f"[ERROR] Final cleanup failed: {e}")

    # ===== 合并所有输出文件 =====
    print("\n[INFO] Merging results...")
    with open(final_output, "w", encoding="utf-8") as fout, open(summary_output, "w", encoding="utf-8") as summary:
        for fname in os.listdir("."):
            if fname.startswith("results_") and fname.endswith(".jsonl"):
                try:
                    with open(fname, "r", encoding="utf-8") as fin:
                        for line in fin:
                            fout.write(line)
                            try:
                                record = json.loads(line)
                                summary_data = {
                                    "ip": record.get("ip"),
                                    "name": record.get("info", {}).get("name"),
                                    "description": record.get("info", {}).get("description"),
                                    "severity": record.get("info", {}).get("severity"),
                                    "template": record.get("template")
                                }
                                summary.write(json.dumps(summary_data, ensure_ascii=False) + "\n")
                            except json.JSONDecodeError:
                                print(f"[WARN] Invalid JSON in {fname}")
                    os.remove(fname)
                except Exception as e:
                    print(f"[ERROR] Failed to read or delete {fname}: {e}")

    print(f"\n[FINISHED] All results merged into {final_output} and summary saved to {summary_output}")


def extract_info(result):
    fields_to_extract = ["template", "ip"]
    extracted = {k: result.get(k) for k in fields_to_extract}
    
    # 提取 info.name 和 info.description
    info = result.get("info", {})
    extracted["name"] = info.get("name", "")
    extracted["description"] = info.get("description", "")
    extracted["severity"] = info.get("severity", "")

    return extracted

if __name__ == "__main__":
    # ===== 设置路径 =====
    targets_dir = "./targets"
    template_dir = "./nuclei-templates"
    final_output = "nuclei_results.jsonl"
    summary_output = "nuclei_results_summary.jsonl"

    # ===== 配置参数 =====
    max_workers = 10  # 每批最多并发 nuclei 数
    check_interval = 60  # 每60秒检查一次
    # total_time_budget = 2 * 24 * 60 * 60  # 2天
    total_time_budget = 20 * 60  # 测试用：20分钟

    run_batches()
