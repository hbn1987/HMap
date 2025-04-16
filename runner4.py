import os
import sys
import re
from datetime import datetime, timedelta
import ipaddress
import pandas as pd
import pytricia
import pyasn
import json
import zipfile
import shutil
import tempfile
import subprocess
import ipaddress
import subprocess
import concurrent.futures
import time
import geoip2.database
import signal
sys.path.append(os.getcwd())

def get_latest_file_with_date(pattern, directory):
    regex = re.compile(rf'{re.escape(pattern)}_(\d{{4}}-\d{{2}}-\d{{2}})')
    latest_date = None
    latest_file = None

    for filename in os.listdir(directory):

        match = regex.search(filename)
        if match:
            file_date = match.group(1)
            file_date = datetime.strptime(file_date, '%Y-%m-%d')
            
            if latest_date is None or file_date > latest_date:
                latest_date = file_date
                latest_file = filename

    return latest_file

def scan4():
    now = datetime.now()
    date_string = now.strftime("%Y-%m-%d")
    outf = f"data4/Hhitlist4_{date_string}"
    command = f"hmap -4 -R 200000 -O csv -o {outf} -f \"outersaddr\" --output-filter=\"type=1||type=3||type=129\" -b /etc/hmap/blacklist4.conf"
    os.system(command)

def extract_date(filename):
    date_str = filename.replace("Hhitlist_", "")
    try:
        return datetime.strptime(date_str, '%Y-%m-%d')
    except ValueError as e:
        print(f"error parsing date from filename {filename}: {e}")

def port_scan(targets):
    outf = targets.replace("_", "-port_")
    command = f"hmap -4 -I {targets} -R 100000 -O csv -o {outf} -f \"saddr, sport\" " \
    f"--ignore-filelist-error -M tcp_syn -p 21-23,25,80,110,143,443,445,1433,1521,3306,5432,5672,6379,27017"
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

def process_json(grab_results):
    assets = set()
    try:
        with open(grab_results, 'r') as file:
            success_results = []
            for line in file:
                try:
                    result = json.loads(line)                    
                    for module, data in result.get('data', {}).items():
                        if isinstance(data, dict) and data.get('status') == 'success':
                            success_results.append(result)

                            ip_address = result.get('ip')
                            if ip_address:
                                assets.add(ip_address)

                            break
                except json.JSONDecodeError as e:
                    print(f"error parsing json: {e}")
                    continue
            
            if success_results:
                with tempfile.NamedTemporaryFile(delete=False, mode='w', dir='.') as temp_file:
                    temp_filename = temp_file.name
                    for result in success_results:
                        json_line = json.dumps(result)
                        temp_file.write(f"{json_line}\n")
                shutil.move(temp_filename, grab_results)
                print(f"success results found and saved to {os.path.basename(grab_results)}")
            else:
                print("no success results found")
            
            outf = grab_results.replace("service", "asset")
            save_assets(assets, outf)

    except IOError as e:
        print(f"error opening raw file: {e}")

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
    cpe_pattern = r'OS CPE:\s*(.+)'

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
            cpe_match = re.search(cpe_pattern, search_scope)

            device_type = device_type_match.group(1) if device_type_match else 'Unknown'
            os_version = os_version_match.group(1) if os_version_match else 'Unknown'
            cpe = cpe_match.group(1) if cpe_match else 'Unkown'

            if device_type == 'general purpose|phone':
                device_type = 'Unknown'
            
            if device_type != 'Unknown':
                result = f"{ip},{device_type},{os_version},{cpe}\n"
                temp_file.write(result)
    shutil.move(temp_filename, nmap_outf)
    print(f"OS detection results saved to file: {nmap_outf}")

def run_nmap_command(targets, outf):
    command = f"nmap -O -Pn -n --max-hostgroup 10 -T5 -p 22,80,443 --osscan-limit --osscan-guess --max-retries 0 --host-timeout 30s {targets}"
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

def os_scan_with_threads(inf, outf, max_threads=100):
    with open(inf) as f:
        lines = f.read().splitlines()
    group = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = []
        
        for i, line in enumerate(lines, 1):
            group.append(line)
            
            if i % 10 == 0:
                targets = " ".join(group)
                futures.append(executor.submit(run_nmap_command, targets, outf))
                group = []
        
        if group:
            targets = " ".join(group)
            futures.append(executor.submit(run_nmap_command, targets, outf))

        for future in concurrent.futures.as_completed(futures):
            try:
                future.result() 
            except Exception as exc:
                print(f"generated an exception: {exc}")

def os_detection(inf):
    outf = inf.replace("asset", "os")
    os_scan_with_threads(inf, outf)
    os_extract(outf)

def extract_domain_and_ip(outf):
    with open(outf) as f:
        lines = f.read().splitlines()    
    # Regular expression to match domain and IP within parentheses
    # pattern = re.compile(r'Nmap scan report for ([\w\.\-]+) \(([\da-fA-F:]+)\)')
    pattern = re.compile(r'Nmap scan report for ([\w\.\-]+) \(([\d\.]+)\)')
        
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
        command = f"nmap -R -sn -Pn --dns-servers 223.5.5.5 -iL {temp_in_file} -oN {temp_out_file}"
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
    ccreader = geoip2.database.Reader('./tools/data/GeoLite2-Country.mmdb')

    asndb = pyasn.pyasn('./tools/data/ipasn4_20250318.dat') # IP to ASN

    ASname_dict = dict()
    data = pd.read_csv('./tools/data/GeoLite2-ASN-Blocks-IPv4.csv')
    for _, line in data.iterrows():
        ASname_dict[line["autonomous_system_number"]] = line["autonomous_system_organization"]

    with open(outf, 'w') as outf:
        with open(file_name) as f:
            lines = f.read().splitlines()
            for ip in lines:
                try:
                    response = ccreader.country(ip)            
                    geo = response.country.iso_code
                except Exception:
                    geo = 'unknown'

                asn, prefix = asndb.lookup(ip)
                if asn is None:
                    asn = 'unknown'
                    as_name = 'unknown'
                else:
                    as_name = ASname_dict.get(asn, 'unknown')
                    
                    if asn in asn_dict.keys():
                        asn_dict[asn].append(ip)
                    else:
                        asn_dict[asn] = [ip]
            
                outf.write(f"{ip},{geo},{asn},{as_name}\n")

    ccreader.close()
    # Output top 10 CC information
    # top_cc_result = {"data": [], "unit": "K"}
    # print('total CC:', len(cc_dict))
    # top10_cc = sorted(cc_dict.items(), key=lambda x: len(x[1]), reverse=True)[:10]
    # for cc, ips in top10_cc: 
    #     top_cc_result["data"].append({"name": f"{cc}-{countries_dict[cc]}", "value": round(len(ips)/1000, 2)})  
    # output_json_file = "data/jsons/topCountry.json"
    # with open(output_json_file, 'w', encoding='utf-8') as f:
    #     json.dump(top_cc_result, f, ensure_ascii=False, indent=2)

    # Output top 10 ASN information
    # print("total ASes:", len(asn_dict))
    # top_as_result = {"data": [], "unit": "K"}
    # top10_asn = sorted(asn_dict.items(), key=lambda x: len(x[1]), reverse=True)[:10]
    # for asn, ips in top10_asn:
    #     top_as_result["data"].append({"name": f"AS{asn}-{ASname_dict[asn]}", "value": round(len(ips)/1000, 2)})
    # output_json_file = "data/jsons/topAS.json"
    # with open(output_json_file, 'w', encoding='utf-8') as f:
    #     json.dump(top_as_result, f, ensure_ascii=False, indent=2)

    # Output all CC information
    # now = datetime.now()
    # date_string = now.strftime("%Y-%m-%d")
    # all_cc_result = {"title": f"IPv6 Assets by Country Scanned on {date_string} (10K)", "data": []}
    # for cc, ips in cc_dict.items(): 
    #     try:
    #         all_cc_result["data"].append({"name": f"{cc}-{countries_dict[cc]}", "value": round(len(ips)/10000, 2)})
    #     except KeyError:
    #         pass    
    # output_json_file = "data/jsons/countryAsset.json"
    # with open(output_json_file, 'w', encoding='utf-8') as f:
    #     json.dump(all_cc_result, f, ensure_ascii=False, indent=2)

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

    # step 1: host discovery
    directory = 'data4/'
    if not os.path.exists(directory):
        os.makedirs(directory)
    scan4()
    
    # step 2: port scan
    Hhitlist4 = directory + get_latest_file_with_date("Hhitlist4", directory)    
    port_scan(Hhitlist4)

    # step 3: service detection
    Hhitlist4_port = directory + get_latest_file_with_date('Hhitlist4-port', directory)
    service_detection(Hhitlist4_port)
    Hhitlist4_asset = directory + get_latest_file_with_date('Hhitlist4-asset', directory)   

    # step 4: OS detection
    os_detection(Hhitlist4_asset)

    # step 5: infomation anotation    
    rDNS_with_threads(Hhitlist4_asset)
    distribution_analysis(Hhitlist4_asset) 
    print("complete IPv4 asset scanning.")

    current_dir = os.getcwd()
    data_dir = os.path.join(current_dir, "data4")

    old_data = find_old_data([current_dir, data_dir])

    if old_data:
        for f in old_data:
            try:
                os.remove(f)  # 尝试删除文件
                print(f"deleted: {f}")
            except Exception as e:
                pass
