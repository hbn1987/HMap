import os
import sys
import re
import ipaddress
import pandas as pd
import pytricia
import pyasn
import json
import shutil
import tempfile
import subprocess
import ipaddress
import concurrent.futures
import time
import signal
from datetime import datetime, timedelta, date
from typing import Set
from concurrent.futures import ThreadPoolExecutor
import psutil
import math
import gc

sys.path.append(os.getcwd())
from tools.APD import APM, APD
from tools.Banner_extract import banner_extract_integrated, ldap_rdp_banner_extract
from tools.Favicon import fetch_favicons_in_dict
from tools.PyRecog import Recog_process
from tools.Org_anotation import annotate_org_and_classify
from tools.Nuclei_summary import nuclei_summary, nuclei_targets

# ===== PoC 配置参数 =====
targets_dir = "./data/targets"
template_dir = "./Nuclei/nuclei-templates"
today_str = datetime.now().strftime("%Y-%m-%d")
summary_output = f"data/Hhitlist-nuclei_{today_str}.jsonl"
max_workers = 10  # 每批最多并发 nuclei 数
check_interval = 60  # 每60秒检查一次
total_time_budget = 2 * 24 * 60 * 60  # 2天

def download():
    command = f"hmap -D hitlist"
    os.system(command)
    command = f"hmap -D aliasPrefix"
    os.system(command)
    command = f"mv G* data/"
    os.system(command)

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

    today = date.today()
    closest_file = None
    closest_diff = None

    pattern = re.compile(rf"^{re.escape(prefix)}(\d{{4}}-\d{{2}}-\d{{2}})(?:\.jsonl|\.json)?$")

    for filename in os.listdir(folder):
        match = pattern.match(filename)
        if not match:
            continue

        try:
            file_date = datetime.strptime(match.group(1), "%Y-%m-%d").date()
        except ValueError:
            continue

        diff = abs((today - file_date).days)
        if closest_diff is None or diff < closest_diff:
            closest_diff = diff
            closest_file = filename

    return folder + closest_file if closest_file else None

def get_Hhitlist_low(Galias):
    now = datetime.now()
    date_string = now.strftime("%Y-%m-%d")
    outf = f"data/Hhitlist-low_{date_string}"
    command = f"hmap -w data/prefixes32 -U low -x 42 -b {Galias} -f \"outersaddr\" " \
        f"-o {outf} -O csv -R 200000 --output-filter=\"type=1||type=3||type=129\""
    os.system(command)

def organize_seeds(Gseeds, Hhitlist_low):
    unique_seed = set()

    with open(Gseeds, 'r') as Gf:
        for line in Gf:
            unique_seed.add(line.strip())

    with open(Hhitlist_low, 'r') as Hf:
        for line in Hf:
            unique_seed.add(line.strip())

    print(f"total {len(unique_seed)} seed addresses")
    
    max_seeds_per_file = 5000000
    now = datetime.now()
    date_string = now.strftime("%Y-%m-%d")
    seed_count = 0
    file_count = 0
    seed_file = None
    file_list = list()
    Hseeds_path = f'data/Hseeds_{date_string}'
    Hseeds_file = open(Hseeds_path, 'w')

    for line in sorted(unique_seed):
        if seed_count % max_seeds_per_file == 0:
            if seed_file:
                seed_file.close()
            seed_file_path = f'data/Seeds{file_count}_{date_string}'
            seed_file = open(seed_file_path, 'w')
            file_count += 1
            file_list.append(seed_file_path)
            
        seed_file.write(line + '\n')
        seed_count += 1
        Hseeds_file.write(line + '\n')

    if seed_file:
        seed_file.close()
    Hseeds_file.close()
    return file_list

def TGA(seeds, GaliasPrefix):
    time.sleep(3)
    outf = seeds.replace("Seeds", "TGA")
    # command = f"hmap -I {seeds} -U tga -b {GaliasPrefix} -R 100000 -O csv -o {outf} -f \"outersaddr\" --output-filter=\"type=1||type=3||type=129\" --ignore-filelist-error"
    command = f"hmap -I {seeds} -U tga -R 200000 -O csv -o {outf} -f \"outersaddr\" --output-filter=\"type=1||type=3||type=129\" --ignore-filelist-error"
    os.system(command)

def get_files_with_tga_prefix(directory):
    pattern = re.compile(r'^TGA\d+')
    matched_files = []
    for filename in os.listdir(directory):
        if pattern.match(filename):
            matched_files.append(filename)
    return matched_files

def loop_remove_alias(filename, aliasfile):
    newfile = APM(filename, aliasfile)
    while(APD(newfile)):
        directory = 'data/'
        HaliasPrefix = find_latest_file_with_date('HaliasPrefix_', directory)
        APM(newfile, HaliasPrefix)

def get_external_interface():
    result = subprocess.run(
        ['ip', 'route', 'show', 'default'],
        capture_output=True,
        text=True
    )
    if result.returncode == 0:
        return result.stdout.split()[4]  # 第5个字段是网卡名
    return None

def yarrp_trace(targets):
    now = datetime.now()
    date_string = now.strftime("%Y-%m-%d")
    inf = get_external_interface()
    command = f"yarrp -t ICMP6 -i {targets} -r 200 -I {inf} -v -o data/Hhitlist-trace_{date_string}"
    os.system(command)    

def merge_results():
    def run_command_until_success(command):
        while True:
            status = os.system(command)
            if status == 0:
                print(f"command \"{command}\" executed successfully.")
                break
            else:
                print(f"command \"{command}\" failed. retrying...")
    now = datetime.now()
    date_string = now.strftime("%Y-%m-%d")
    command = f"cat data/TGA-APD* | sort | uniq > data/Hhitlist-tga_{date_string}"
    run_command_until_success(command)
    command = f"rm data/TGA*"
    run_command_until_success(command)
    command = f"rm data/Seeds*"
    run_command_until_success(command)
    tga = find_latest_file_with_date("Hhitlist-tga_", "data")
    trace = find_latest_file_with_date("Hhitlist-trace_", "data")

    temp_file = f"data/combined_{date_string}.tmp"
    command_merge = f"cat {trace} {tga} > {temp_file}"
    run_command_until_success(command_merge)

    output_file = f"data/Hhitlist_{date_string}"
    command_sort_uniq = f"sort {temp_file} | uniq > {output_file}"
    run_command_until_success(command_sort_uniq)

    command_remove_temp = f"rm {temp_file}"
    run_command_until_success(command_remove_temp)

def is_global_ipv6_address(ipv6_address: str) -> bool:
    try:
        ip = ipaddress.IPv6Address(ipv6_address)
        return ip.is_global
    except ipaddress.AddressValueError:
        return False
    
def rm_invalid_IP(filename='data/Hseeds_2024-09-13'):
    with open(filename, "r") as f:
        lines = f.read().splitlines()
    ips = [ip for ip in lines if is_global_ipv6_address(ip)]   
    print("valid address number:", len(ips))
    with open(filename, "w") as f:
        f.writelines(ip + "\n" for ip in ips)

def extract_date(filename):
    date_str = filename.replace("Hhitlist_", "")
    try:
        return datetime.strptime(date_str, '%Y-%m-%d')
    except ValueError as e:
        print(f"error parsing date from filename {filename}: {e}")

def get_recent_files(dir_path):
    print(f"getting IP targets that have been continuously active for over a month from {dir_path}")
    
    try:
        file_infos = os.listdir(dir_path)
    except OSError as e:
        return None, e
    
    matched_files = []
    for file_name in file_infos:
        if os.path.isdir(os.path.join(dir_path, file_name)):
            continue
        if file_name.startswith("Hhitlist_"):
            matched_files.append(file_name)
    
    matched_files.sort(key=lambda x: extract_date(x), reverse=True)
    
    if len(matched_files) > 2:
        return matched_files[:2], None
    return matched_files, None

def process_file(filename, ip_map):
    try:
        with open(filename, 'r') as file:
            for line in file:
                line = line.strip()
                if line:
                    ip_map[line] = ip_map.get(line, 0) + 1
    except IOError as e:
        return str(e)
    return None

def get_intersection(file1, file2):
    ip_map = {}

    err = process_file(file1, ip_map)
    if err:
        return None, err

    err = process_file(file2, ip_map)
    if err:
        return None, err

    return ip_map, None

def write_intersection_to_file(filename, ip_map):
    try:
        with open(filename, 'w') as file:
            num = 0
            for line, count in ip_map.items():
                if count == 2: 
                    file.write(line + "\n")
                    num += 1
            print(f"{num} IPv6 targets written to {filename}")
    except IOError as e:
       print(str(e))

def port_scan(targets):
    outf = targets.replace("Hhitlist_", "Hhitlist-port_")
    command = f"hmap -I {targets} -R 100000 -O csv -o {outf} -f \"saddr, sport\" " \
    f"--ignore-filelist-error -M tcp_syn -p 21-23,25,80,8000,8080,8888,110,143,443,4443,7443,8443,445,1433,1521,3306,5432,5672,6379,27017"
    os.system(command)
    command = f"sed -i '1d' {outf}"
    os.system(command)
    command = f"sed 's/,/,,/' {outf} > temp"
    os.system(command)
    command = f"mv temp {outf}"
    os.system(command)

def save_assets(assets, outf):
    try:
        with open(outf, 'w') as file:
            for ip in assets:
                file.write(f"{ip}\n")
        print(f"{len(assets)} assets saved to {outf}")
    except IOError as e:
        print(f"error writing assets to file: {e}")

def process_json(grab_results: str) -> None:
    """处理超大JSON文件（内存安全版）
    
    保持原函数名不变，完全流式处理：
    1. 内存占用恒定（仅存储IP集合和当前行数据）
    2. 原子性文件写入
    3. 完整的错误恢复机制
    """
    # 第一阶段：流式过滤到临时文件
    temp_file = tempfile.NamedTemporaryFile(
        mode='w', 
        encoding='utf-8',
        dir=os.path.dirname(grab_results),
        delete=False
    )
    temp_filename = temp_file.name
    assets: Set[str] = set()
    success_count = 0

    try:
        # 流式读取和处理
        with open(grab_results, 'r', encoding='utf-8') as src_file, \
             temp_file as dst_file:
            for line in src_file:
                line = line.strip()
                if not line:
                    continue
                
                try:
                    result = json.loads(line)
                    # 检查是否有成功模块
                    if any(
                        isinstance(m, dict) and m.get('status') == 'success'
                        for m in result.get('data', {}).values()
                    ):
                        dst_file.write(line + '\n')  # 直接写入原行避免重复序列化
                        success_count += 1
                        if ip := result.get('ip'):
                            assets.add(ip)
                except json.JSONDecodeError:
                    continue

        # 第二阶段：结果处理
        if success_count > 0:
            # 保存资产文件
            asset_file = grab_results.replace("service", "asset")
            with open(asset_file, 'w', encoding='utf-8') as f:
                f.write('\n'.join(assets))
            
            # 原子替换原文件
            shutil.move(temp_filename, grab_results)
            print(f"processed {success_count} results to {os.path.basename(grab_results)}")
        else:
            print("no success results found")
            os.unlink(temp_filename)

    except Exception as e:
        # 异常恢复
        print(f"error processing file: {e}")
        if os.path.exists(temp_filename):
            os.unlink(temp_filename)
        raise

def service_detection(targets):
    outf = targets.replace("port", "service")
    command = f"ZGrab/zgrab2 multiple -c ZGrab/multiple.ini -f {targets} -o {outf}"
    os.system(command)
    process_json(outf)

def os_extract(nmap_outf):
    with open(nmap_outf, 'r') as file:
        nmap_output = file.read()

    ip_pattern = r'Nmap scan report for (\S+)'
    device_type_pattern = r'Device type:\s*(.+)'
    os_pattern = r'Running(?: \(JUST GUESSING\))?:\s*(.+)'
    # cpe_pattern = r'OS CPE:\s*(.+)'

    with tempfile.NamedTemporaryFile('w', delete=False, dir='.') as temp_file:
        temp_filename = temp_file.name 
        ip_matches = list(re.finditer(ip_pattern, nmap_output))

        for i, match in enumerate(ip_matches):
            ip = match.group(1)
            end_pos = match.end()

            if i < len(ip_matches) - 1:
                next_ip_start = ip_matches[i + 1].start()
            else:
                next_ip_start = len(nmap_output) 

            search_scope = nmap_output[end_pos:next_ip_start]

            device_type_match = re.search(device_type_pattern, search_scope)
            os_version_match = re.search(os_pattern, search_scope)
            # cpe_match = re.search(cpe_pattern, search_scope)

            device_type = device_type_match.group(1) if device_type_match else 'Unknown'
            os_version = os_version_match.group(1) if os_version_match else 'Unknown'
            # cpe = cpe_match.group(1) if cpe_match else 'Unkown'

            if device_type == 'general purpose|phone':
                device_type = 'Unknown'
            
            if device_type != 'Unknown':
                device_type = device_type.split('|')[0].strip()
                if device_type == 'general purpose':
                    device_type = 'Server'
                os_version = re.split(r'\s*\([^)]*\)', os_version)[0].split(',')[0].strip()
                result = f"{ip},{device_type},{os_version}\n"
                temp_file.write(result)
    shutil.move(temp_filename, nmap_outf)
    print(f"OS detection results saved to file: {nmap_outf}")

def run_nmap_command4os(targets, outf):
    command = f"nmap -6 -O -Pn -n --max-hostgroup 10 -T5 -p 22,80,443 --osscan-limit --osscan-guess --max-retries 0 --host-timeout 30s {targets}"
    
    try:
        with open(outf, "a") as outfile:
            # Start a new process group
            process = subprocess.Popen(
                command,
                shell=True,
                stdout=outfile,
                stderr=outfile,
                preexec_fn=os.setsid
            )
            process.wait(timeout=100)
    except subprocess.TimeoutExpired:
        print(f"command timed out after 100 seconds: {command}")
        # Kill the entire process group
        os.killpg(os.getpgid(process.pid), signal.SIGTERM)
    except Exception as e:
        print(f"Error: {e}")

def run_nmap_command4windows(targets: str, outf: str):
    PORTS = "389,3389"
    SCRIPTS = ",".join([
        "ldap-rootdse",
        "rdp-enum-encryption",
        "rdp-ntlm-info",
    ])

    MAX_HOSTGROUP = 10
    HOST_TIMEOUT = "30s"      # 单主机超时
    TIMING = "T5"
    MAX_RETRIES = 0

    command = (
        f"nmap -6 -Pn -n "
        f"--max-hostgroup {MAX_HOSTGROUP} -{TIMING} "
        f"--max-retries {MAX_RETRIES} "
        f"--host-timeout {HOST_TIMEOUT} "
        f"-p {PORTS} "
        f"--script {SCRIPTS} "
        f"{targets}"
    )
    
    try:
        with open(outf, "a") as outfile:
            process = subprocess.Popen(
                command,
                shell=True,
                stdout=outfile,
                stderr=outfile,
                preexec_fn=os.setsid
            )
            process.wait(timeout=100)
    except subprocess.TimeoutExpired:
        print(f"command timed out after 100 seconds: {command}")
        os.killpg(os.getpgid(process.pid), signal.SIGTERM)
    except Exception as e:
        print(f"Error: {e}")

def nmap_scan_with_threads(ip_list, outf, run_nmap_command, max_threads=100):
    """
    使用多线程批量执行 nmap OS 探测（无进度输出）

    :param ip_list: list[str]，目标 IP 地址列表
    :param outf: str，输出文件路径
    :param run_nmap_command: callable，实际执行 nmap 的函数
    :param max_threads: int，最大并发线程数
    """
    group = []
    futures = []

    group_size = 10

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        # 提交任务（每 10 个 IP 一组）
        for i, ip in enumerate(ip_list, 1):
            group.append(ip)

            if i % group_size == 0:
                targets = " ".join(group)
                futures.append(executor.submit(run_nmap_command, targets, outf))
                group = []

        # 处理最后不足 10 个的 IP
        if group:
            targets = " ".join(group)
            futures.append(executor.submit(run_nmap_command, targets, outf))

        # 等待所有线程执行完毕
        for future in concurrent.futures.as_completed(futures):
            try:
                future.result()
            except Exception as exc:
                print(f"[ERROR] nmap task failed: {exc}")

def nmap_os_detection(ip_list):
    today = datetime.now().strftime("%Y-%m-%d")
    outf = os.path.join(directory, f"Hhitlist-os_{today}")
    nmap_scan_with_threads(ip_list, outf, run_nmap_command4os)
    os_extract(outf)

def ldap_rdp_detection(windows_devices, all_data, directory):
    # 创建临时文件
    tmp_file = tempfile.NamedTemporaryFile(
        mode="w+",
        prefix="ldap_rdp_",
        suffix=".tmp",
        dir=directory,     # 如果你希望临时文件也在该目录
        delete=False       # 手动删除，便于外部工具使用
    )
    outf = tmp_file.name

    nmap_scan_with_threads(windows_devices, outf, run_nmap_command4windows)
    ldap_rdp_banner_extract(outf, all_data)
    
    if os.path.exists(outf):
        os.remove(outf)

def extract_windows_devices(all_data):
    windows_devices = list()
    for ip, info in all_data.items():
        os_info = info.get("OS", {})
        os_name = os_info.get("OS", "").lower()
        if os_name:
            if "windows" in os_name:
                windows_devices.append(ip)
        else:
            windows_devices.append(ip)
    return windows_devices

def extract_domain_and_ip(outf):
    with open(outf) as f:
        lines = f.read().splitlines()    
    # Regular expression to match domain and IP within parentheses
    pattern = re.compile(r'Nmap scan report for ([\w\.\-]+) \(([\da-fA-F:]+)\)')
        
    with tempfile.NamedTemporaryFile(delete=False, mode="w", dir='.') as temp_file:
        for line in lines:
            match = pattern.search(line)
            if match:
                domain = match.group(1)
                ip_address = match.group(2)
                temp_file.write(f"{ip_address},{domain}\n")
    shutil.move(temp_file.name, outf)

def rDNS_with_threads(inf, max_threads=10):
    final_outf = inf.replace("asset", "dns")

    def run_rDNS(temp_in_file, temp_out_file):
        command = f"nmap -6 -R -sn -Pn --dns-servers 223.5.5.5 -iL {temp_in_file} -oN {temp_out_file}"
        subprocess.run(command, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    with open(inf) as f:
        ips = f.read().splitlines()

    chunk_size = len(ips) // max_threads + (1 if len(ips) % max_threads > 0 else 0)
    ip_chunks = [ips[i:i + chunk_size] for i in range(0, len(ips), chunk_size)]

    temp_in_files = []
    temp_out_files = []

    try:
        for chunk in ip_chunks:
            temp_in_file = tempfile.NamedTemporaryFile(delete=False, mode='w', dir='.')
            temp_in_file.write("\n".join(chunk))
            temp_in_file.close()
            temp_in_files.append(temp_in_file.name)

            temp_out_file = tempfile.NamedTemporaryFile(delete=False, mode='w', dir='.')
            temp_out_files.append(temp_out_file.name)
            temp_out_file.close()

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = [executor.submit(run_rDNS, temp_in_files[i], temp_out_files[i]) for i in range(len(temp_in_files))]

            for future in concurrent.futures.as_completed(futures):
                try:
                    future.result()
                except Exception as exc:
                    print(f"rDNS generated an exception: {exc}")

        with open(final_outf, 'w') as final_out_file:
            for temp_out_file in temp_out_files:
                with open(temp_out_file, 'r') as temp_file:
                    final_out_file.write(temp_file.read())

    finally:
        for temp_in_file in temp_in_files:
            os.remove(temp_in_file)
        for temp_out_file in temp_out_files:
            os.remove(temp_out_file)
    os.system("killall -9 nmap")
    extract_domain_and_ip(final_outf)

def RIPE_geoid():
    data = pd.read_csv('./tools/data/RIPE-Country-IPv6.csv')
    pyt = pytricia.PyTricia(128)
    for _, line in data.iterrows():
        if line["prefixes"] != "prefixes":
            pyt.insert(line["prefixes"], line["country code"])  
    return pyt

def distribution_analysis(file_name):
    outf = file_name.replace("asset", "geo")
    asn_dict = dict()
    pyt = RIPE_geoid() # IP to CC
    with open('./tools/data/CC-Country.json', 'r', encoding='utf-8') as f: # CC to country name
        countries_dict = json.load(f)
        cc_dict = {key: [] for key in countries_dict.keys()}

    asndb = pyasn.pyasn('./tools/data/ipasn_20221212.dat') # IP to ASN
    ASname_dict = dict()
    data = pd.read_csv('./tools/data/GeoLite2-ASN-Blocks-IPv6.csv')
    for _, line in data.iterrows():
        ASname_dict[line["autonomous_system_number"]] = line["autonomous_system_organization"]
    with open(outf, 'w') as outf:
        with open(file_name) as f:
            lines = f.read().splitlines()
            for ip in lines:
                geo = pyt.get(ip)
                if geo in cc_dict.keys():
                    cc_dict[geo].append(ip)
                else:
                    cc_dict[geo] = [ip]

                asn, prefix = asndb.lookup(ip)
                if asn is None:
                    asn = 'Unknown'
                    as_name = 'Unknown'
                else:
                    as_name = ASname_dict.get(asn, 'Unknown')
                    
                    if asn in asn_dict.keys():
                        asn_dict[asn].append(ip)
                    else:
                        asn_dict[asn] = [ip]
            
                outf.write(f"{ip},{geo},{asn},{as_name}\n")

# ==========================================================
# merge_基础函数：查找最近文件 / 读写 JSONL / 更新 IP 信息
# ==========================================================

def load_banner_as_dict(banner_file: str) -> dict:
    """从 JSONL 文件加载到字典结构"""
    all_data = {}
    with open(banner_file, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
                all_data.update(obj)
            except Exception:
                continue
    print(f"📥 已加载 {len(all_data)} 条 IP 记录")
    return all_data


def write_banner_from_dict(banner_file: str, all_data: dict):
    """将内存中的字典写回 JSONL 文件"""
    with open(banner_file, "w", encoding="utf-8") as f:
        for ip, value in all_data.items():
            f.write(json.dumps({ip: value}, ensure_ascii=False) + "\n")
    print(f"💾 已写入 {len(all_data)} 条记录到 {banner_file}")


def upsert_ip_meta(ip: str, fields: dict, *, all_data: dict, overwrite: bool = True):
    """
    安全地向 all_data[ip] 更新字段，支持 PoC 结构：
    fields 例如：
    {
        "PoC": {
            "Name1": "Description1",
            "Name2": "Description2",
            "Severity": 3
        }
    }
    """
    if ip not in all_data:
        return
    entry = all_data[ip]

    for k, v in fields.items():
        if k == "PoC" and isinstance(v, dict):
            poc_entry = entry.setdefault("PoC", {})
            # 更新 Severity
            new_score = v.get("Severity", 0)
            poc_entry["Severity"] = poc_entry.get("Severity", 0) + new_score

            # 更新 PoC Name -> Description
            for name, desc in v.items():
                if name != "Severity":
                    poc_entry[name] = desc
        else:
            # 通用字段更新
            if isinstance(v, dict) and isinstance(entry.get(k), dict):
                if overwrite:
                    entry[k].update(v)
                else:
                    for kk, vv in v.items():
                        if kk not in entry[k]:
                            entry[k][kk] = vv
            else:
                if overwrite or k not in entry:
                    entry[k] = v


# ==========================================================
# 各 merge_* 函数：仅更新内存，不写文件
# ==========================================================

def merge_os_to_banner(all_data: dict, data_folder="data/", os_prefix="Hhitlist-os_"):
    """
    从最近的 Hhitlist-os_YYYY-MM-DD 文件读取设备类型与操作系统信息。
    格式：ip,device_type,os_info
    """
    closest_os = find_latest_file_with_date(prefix=os_prefix, folder=data_folder)
    if not closest_os:
        print("⚠️ 未找到匹配的 OS 文件")
        return

    print(f"📂 读取 OS 文件: {closest_os}")
    count = 0
    with open(closest_os, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or "," not in s:
                continue
            parts = s.split(",", 2)
            if len(parts) < 3:
                continue
            ip, device_type, os_info = [x.strip() for x in parts]

            device_type = device_type[:1].upper() + device_type[1:]
            if device_type in {"RouterOS", "Broadband Router", "Broadband router"}:
                device_type = "Router"

            fields = {"OS": {"Device Type": device_type, "OS": os_info}}
            upsert_ip_meta(ip, fields, all_data=all_data)
            count += 1
    print(f"✅ 已合并 {count} 条 OS 记录到内存中")

def merge_dns_to_banner(all_data: dict, data_folder="data/", dns_prefix="Hhitlist-dns_"):
    """
    从最近的 Hhitlist-dns_YYYY-MM-DD 文件读取 DNS 信息，更新 Domain Name 字段。
    格式：ip,domain
    """
    closest_dns = find_latest_file_with_date(prefix=dns_prefix, folder=data_folder)
    if not closest_dns:
        print("⚠️ 未找到匹配的 DNS 文件")
        return

    print(f"📂 读取 DNS 文件: {closest_dns}")
    count = 0
    with open(closest_dns, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or "," not in s:
                continue
            ip, dns = s.split(",", 1)
            fields = {"Domain Name": dns.strip()}
            upsert_ip_meta(ip.strip(), fields, all_data=all_data)
            count += 1
    print(f"✅ 已合并 {count} 条 DNS 记录到内存中")


def merge_geo_to_banner(all_data: dict, data_folder="data/", geo_prefix="Hhitlist-geo_"):
    """
    从最近的 Hhitlist-geo_YYYY-MM-DD 文件读取 GEO/ASN 信息。
    格式：ip,country,asn,as_name
    """
    closest_geo = find_latest_file_with_date(prefix=geo_prefix, folder=data_folder)
    if not closest_geo:
        print(f"⚠️ 未找到匹配的 GEO 文件，前缀: {geo_prefix}")
        return

    print(f"📂 读取 GEO 文件: {closest_geo}")
    count = 0
    with open(closest_geo, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or "," not in s:
                continue
            parts = s.split(",", 3)
            if len(parts) < 4:
                continue
            ip, country, asn, as_name = [x.strip() for x in parts]
            fields = {"Country": country, "ASN": asn, "AS Name": as_name}
            upsert_ip_meta(ip, fields, all_data=all_data)
            count += 1
    print(f"✅ 已合并 {count} 条 GEO/ASN 记录到内存中")

# ==========================================================
# merge主控制函数：一次性合并并释放内存
# ==========================================================

def dns_geo_merge_pipeline(data_folder="data/"):
    """
    一次性执行 DNS、GEO信息合并流程，写回原 banner 文件。
    """
    banner_file = find_latest_file_with_date(prefix="Hhitlist-banner_")
    if not banner_file:
        print("❌ 未找到 banner 文件")
        return

    print(f"🚀 开始合并流程，目标文件：{banner_file}")
    all_data = load_banner_as_dict(banner_file)

    merge_dns_to_banner(all_data, data_folder=data_folder)
    merge_geo_to_banner(all_data, data_folder=data_folder)
    return all_data

# ===== 强制杀残留 nuclei 进程 =====
def kill_lingering_nuclei():
    it = psutil.process_iter(['pid', 'name', 'cmdline'])

    while True:
        try:
            proc = next(it)
        except StopIteration:
            break
        except Exception:
            continue

        try:
            name = proc.info.get('name') or ''
            cmdline = proc.info.get('cmdline') or []
            cmd_str = ' '.join(cmdline) if isinstance(cmdline, list) else str(cmdline)

            if 'nuclei' in name.lower() or 'nuclei' in cmd_str.lower():
                print(f"[CLEANUP] Killing lingering nuclei PID={proc.pid}")
                proc.kill()
        except Exception as e:
            print(f"[ERROR] Failed to kill PID={getattr(proc, 'pid', 'unknown')}: {e}")

# ===== 启动 nuclei 子进程 =====
def run_nuclei_with_pgid(template_id):
    target_file = os.path.join(targets_dir, template_id)
    temp_output = os.path.join(targets_dir, f"results_{template_id}.jsonl")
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

def extract_ip_from_host(host):
    """从 host 字符串（如 '[IP]:PORT'）中提取纯 IP 地址"""
    if not host:
        return None
    
    # 匹配 IPv4/IPv6（带端口，如 '[1.2.3.4]:80' 或 '[::1]:443'）
    match = re.match(r'^\[?(?P<ip>[0-9a-fA-F:\.]+)\]?(?::\d+)?$', host)
    if match:
        return match.group('ip')  # 提取 IP 部分
    return host  # 如果不是标准格式，返回原值（可选：return None）

def run_nuclei_batches():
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

    print("\n[INFO] Merging results into summary...")
    seen_summaries = set()
    with open(summary_output, "w", encoding="utf-8") as summary:
        for fname in os.listdir(targets_dir):
            if fname.startswith("results_") and fname.endswith(".jsonl"):
                file_path = os.path.join(targets_dir, fname)
                try:
                    with open(file_path, "r", encoding="utf-8") as fin:
                        for line in fin:
                            try:
                                record = json.loads(line)
                                # 逻辑处理
                                raw_ip = record.get("ip")
                                raw_host = record.get("host")

                                # 优先用 ip，如果 ip 为 null/None，则从 host 提取
                                ip = raw_ip if raw_ip is not None else extract_ip_from_host(raw_host)

                                summary_data = {
                                    "ip": ip,
                                    "name": record.get("template-id", ""),
                                    "description": record.get("info", {}).get("description"),
                                    "severity": record.get("info", {}).get("severity"),
                                    "template": record.get("template")
                                }
                                summary_str = json.dumps(summary_data, ensure_ascii=False)
                                if summary_str not in seen_summaries:
                                    seen_summaries.add(summary_str)
                                    summary.write(summary_str + "\n")
                            except json.JSONDecodeError:
                                print(f"[WARN] Invalid JSON in {fname}")
                    # os.remove(fname)
                except Exception as e:
                    print(f"[ERROR] Failed to read or delete {fname}: {e}")

    print(f"\n[FINISHED] Summary saved to {summary_output}")

def merge_poc_to_banner(all_data: dict, data_folder="data/", poc_prefix="Hhitlist-nuclei_"):
    """
    从最近的 Hhitlist-nuclei_YYYY-MM-DD 文件读取漏洞 PoC 信息并合并到内存。
    文件格式（JSONL，每行一个 JSON 对象）:
        {
            "ip": "2001:db8::1",
            "name": "CVE-2023-XXXX Exploit",
            "description": "Remote code execution vulnerability...",
            "severity": "high"
        }
    """
    closest_poc = find_latest_file_with_date(prefix=poc_prefix, folder=data_folder)
    if not closest_poc:
        print(f"⚠️ 未找到匹配的 PoC 文件，前缀: {poc_prefix}")
        return

    print(f"📂 读取 PoC 文件: {closest_poc}")
    count = 0
    severity_map = {
        "critical": 5,
        "high": 3,
        "medium": 2,
        "low": 1,
    }

    with open(closest_poc, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            try:
                record = json.loads(s)
            except json.JSONDecodeError:
                continue

            ip = record.get("ip")
            if not ip or ip not in all_data:
                continue

            name = record.get("name", "")
            description = record.get("description", "")
            severity = record.get("severity", "").lower()
            severity_score = severity_map.get(severity, 0)

            fields = {
                "PoC": {
                    name: description,
                    "Severity": severity_score
                }
            }

            # ✅ 使用通用 upsert 函数
            upsert_ip_meta(ip, fields, all_data=all_data)
            count += 1

    print(f"✅ 已合并 {count} 条 PoC 记录到内存中")


def extract_info(result):
    fields_to_extract = ["template", "ip"]
    extracted = {k: result.get(k) for k in fields_to_extract}
    
    # 提取 info.name 和 info.description
    info = result.get("info", {})
    extracted["name"] = info.get("name", "")
    extracted["description"] = info.get("description", "")
    extracted["severity"] = info.get("severity", "")

    return extracted

def find_old_data(base_dirs):
    # 获取半年前的日期
    half_year_ago = datetime.now() - timedelta(days=180)
    pattern = re.compile(r".*_(\d{4}-\d{2}-\d{2}).*")  # 文件名匹配模式
    
    old_data = []

    # 遍历指定目录及其子目录
    for base_dir in base_dirs:
        for root, _, files in os.walk(base_dir):
            for file in files:
                match = pattern.match(file)  # 检查文件名格式
                if match:
                    file_date_str = match.group(1)  # 提取日期部分
                    try:
                        file_date = datetime.strptime(file_date_str, "%Y-%m-%d")
                        # 检查日期是否早于半年前
                        if file_date <= half_year_ago:
                            full_path = os.path.join(root, file)
                            old_data.append(full_path)
                    except ValueError:
                        # 如果日期格式解析失败，跳过
                        pass
    return old_data  

if __name__ == "__main__":
    # step 1: seed collection
    directory = 'data/'
    download() # download Gasser et al.'s hitlist and alias prefixes
    Ghitlist = find_latest_file_with_date('Ghitlist_', directory)
    GaliasPrefix = find_latest_file_with_date('GaliasPrefix_', directory)    
    APM(Ghitlist, GaliasPrefix)
    get_Hhitlist_low(GaliasPrefix) # extensive collection of seed addresses
    Gseeds = find_latest_file_with_date('Gseeds_', directory)
    Hhitlist_low = find_latest_file_with_date('Hhitlist-low_', directory)
    file_list = organize_seeds(Gseeds, Hhitlist_low)    

    # step 2: host discovery
    for f in file_list:
        TGA(f, GaliasPrefix)
    for f in get_files_with_tga_prefix(directory):
        f = directory + f
        loop_remove_alias(f, GaliasPrefix)
    Hseeds = find_latest_file_with_date('Hseeds_', directory)
    yarrp_trace(Hseeds)
    merge_results()
    Hhitlist = find_latest_file_with_date('Hhitlist_', directory)
    rm_invalid_IP(Hhitlist)

    ### files, err = get_recent_files(directory)
    ### hitlist1 = os.path.join(directory, files[0])
    ### hitlist2 = os.path.join(directory, files[1])
    ### inter_hitlist, err = get_intersection(hitlist1, hitlist2)
    ### today = datetime.now().strftime("%Y-%m-%d")
    ### Hhitlist_month = os.path.join(directory, f"Hhitlist-month_{today}")
    ### write_intersection_to_file(Hhitlist_month, inter_hitlist)

    # step 3: port scan
    ### Hhitlist_month = find_latest_file_with_date('Hhitlist-month_', directory)
    port_scan(Hhitlist)

    # step 4: service detection
    Hhitlist_port = find_latest_file_with_date('Hhitlist-port_', directory)
    service_detection(Hhitlist_port)  
    Hhitlist_service = find_latest_file_with_date('Hhitlist-service_', directory) 
    banner_data = banner_extract_integrated(Hhitlist_service)
    ### banner_data = fetch_favicons_in_dict(banner_data)
    today = datetime.now().strftime("%Y-%m-%d")
    banner_file = os.path.join(directory, f"Hhitlist-banner_{today}.jsonl")
    write_banner_from_dict(banner_file, banner_data)    
    del banner_data
    gc.collect()
    
    # step 5: OS detection
    banner_file = find_latest_file_with_date(prefix="Hhitlist-banner_")
    unmatched_ips = Recog_process(banner_file)

    ### nmap_os_detection(unmatched_ips) 
    ### all_data = load_banner_as_dict(banner_file)
    ### merge_os_to_banner(all_data, data_folder=directory)     

    ### step 5.1: windows LDAP & RDP detection
    ### windows_devices = extract_windows_devices(all_data)
    ### print(f"{len(windows_devices)} windows devices for LDAP & RDP detection.")
    ### ldap_rdp_detection(windows_devices, all_data, directory)
    ### write_banner_from_dict(banner_file, all_data)
    ### del all_data
    ### gc.collect()

    # step 6: infomation anotation   
    Hhitlist_asset = find_latest_file_with_date('Hhitlist-asset_', directory)  
    rDNS_with_threads(Hhitlist_asset)
    distribution_analysis(Hhitlist_asset) 
    banner_data = dns_geo_merge_pipeline(directory)
    banner_data = annotate_org_and_classify(banner_data)
    banner_file = find_latest_file_with_date(prefix="Hhitlist-banner_")
    write_banner_from_dict(banner_file, banner_data)    
    del banner_data
    gc.collect()

    print("complete IPv6 asset scanning, start PoC detection.")

    # step 7: asset vulnerability discovery    
    nuclei_summary("./Nuclei/nuclei-templates")
    Hhitlist_banner = find_latest_file_with_date('Hhitlist-banner_', directory)
    nuclei_targets(Hhitlist_banner, directory)

    run_nuclei_batches()
    banner_data = load_banner_as_dict(banner_file)
    merge_poc_to_banner(banner_data, data_folder=directory)
    write_banner_from_dict(banner_file, banner_data)

    current_dir = os.getcwd()
    data_dir = os.path.join(current_dir, "data")

    old_data = find_old_data([current_dir, data_dir])

    if old_data:
        for f in old_data:
            try:
                os.remove(f)  # 尝试删除文件
                print(f"deleted: {f}")
            except Exception as e:
                pass