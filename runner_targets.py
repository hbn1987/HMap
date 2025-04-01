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
import requests
from ipaddress import IPv6Address, IPv6Network

sys.path.append(os.getcwd())
from tools.APD import APM, APD

def download_raw_data(filename, url):
    """Download data from a URL and save it to a file."""
    try:
        headers = {"Accept": "Agent-007"}
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            with open(filename, 'w') as file:
                file.write(response.text)
            return True
        else:
            print(f"Failed to download data. HTTP Status Code: {response.status_code}")
            return False
    except Exception as e:
        print(f"An error occurred: {e}")
        return False

def get_file_names(directory):
    """Get a list of file names in the specified directory."""
    if os.path.exists(directory):
        return os.listdir(directory)
    return []

def data_download(asn):
    # Create directories if they don't exist
    if not os.path.exists(DOWNLOAD):
        os.makedirs(DOWNLOAD, mode=0o755)  # S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH

    # Generate query time
    now = time.localtime()
    querytime = f"{now.tm_year}{now.tm_mon:02d}{now.tm_mday:02d}"

    # Get list of files in the DOWNLOAD directory
    file_names = get_file_names(DOWNLOAD)

    filename_str = f"{asn}_{querytime}"
    file_exists = False

    for file_name in file_names:
        if asn in file_name:
            file_exists = True
            break

    if not file_exists:
        print(f"Start downloading the announced prefixes of {asn}")
        filename_str = os.path.join(DOWNLOAD, f"{filename_str}.json")
        url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
        if download_raw_data(filename_str, url):
            print("Finish downloading the AS announced prefixes")
        else:
            print("Failed to download the AS announced prefixes")
    else:
        print(f"The announced prefixes of {asn} have already been downloaded")

def find_and_open_file(target):
    pv4 = list()
    pv6 = list()
    for filename in os.listdir(DOWNLOAD):
        if filename.startswith(target + "_") and filename.endswith(".json"):
            filepath = os.path.join(DOWNLOAD, filename)
            print(f"Found file: {filepath}")
            try:
                with open(filepath, 'r', encoding='utf-8') as file:
                    data = json.load(file)
                    if "data" in data and "prefixes" in data["data"]:
                        for item in data["data"]["prefixes"]:
                            prefix = item["prefix"]
                            if is_ipv4(prefix):
                                pv4.append(prefix)
                            elif is_ipv6(prefix):
                                pv6.append(prefix)
                            else:
                                print(f"Prefix: {prefix} is unknown format")
                    else:
                        print("Invalid JSON structure: 'prefixes' not found")
            except Exception as e:
                print(f"Failed to process file {filepath}: {e}")
            return pv4, pv6
    print(f"No file found for target: {target}")

def is_ipv4(prefix):
    parts = prefix.split('.')
    if len(parts) == 4 and '/' in prefix: 
        return True
    return False

def is_ipv6(prefix):
    if ':' in prefix and '/' in prefix:
        return True
    return False

def is_valid_ipv6(ip_str):
    try:
        ip_obj = IPv6Address(ip_str)
        return isinstance(ip_obj, IPv6Address)
    except ValueError:
        return False

def is_seed(prefixv6, hitlist_file):
    seeds = list()
    subnet_objects = [IPv6Network(subnet) for subnet in prefixv6]

    with open(hitlist_file, "r") as f:
        lines = f.read().splitlines()
        for ip in lines:
            try:
                ip_obj = IPv6Address(ip)
                for subnet in subnet_objects:
                    if ip_obj in subnet:
                        seeds.append(ip)
                        break
            except ValueError:
                print(f"Invalid IP: {ip}")
                continue

    print(f"Collected {len(seeds)} seeds from file {hitlist_file}")
    return seeds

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

def DNS_with_threads(plist, max_threads=10):
    now = datetime.now()
    date_string = now.strftime("%Y-%m-%d")
    final_outf = directory + f"Htarget-dns_{date_string}"
    def run_DNS(temp_in_file, temp_out_file):
        command = f"nmap -R -sn -Pn --dns-servers 223.5.5.5 -iL {temp_in_file} -oN {temp_out_file}"
        subprocess.run(command, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


    chunk_size = len(plist) // max_threads + (1 if len(plist) % max_threads > 0 else 0)
    prefix_chunks = [plist[i:i + chunk_size] for i in range(0, len(plist), chunk_size)]

    temp_in_files = []
    temp_out_files = []

    try:
        for chunk in prefix_chunks:
            temp_in_file = tempfile.NamedTemporaryFile(delete=False, mode='w', dir='.')
            temp_in_file.write("\n".join(chunk))
            temp_in_file.close()
            temp_in_files.append(temp_in_file.name)

            temp_out_file = tempfile.NamedTemporaryFile(delete=False, mode='w', dir='.')
            temp_out_files.append(temp_out_file.name)
            temp_out_file.close()

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = [executor.submit(run_DNS, temp_in_files[i], temp_out_files[i]) for i in range(len(temp_in_files))]

            for future in concurrent.futures.as_completed(futures):
                try:
                    future.result()
                except Exception as exc:
                    print(f"DNS generated an exception: {exc}")

        with open(final_outf, 'w') as final_out_file:
            for temp_out_file in temp_out_files:
                with open(temp_out_file, 'r') as temp_file:
                    final_out_file.write(temp_file.read())

    finally:
        for temp_in_file in temp_in_files:
            os.remove(temp_in_file)
        for temp_out_file in temp_out_files:
            os.remove(temp_out_file)
    extract_domain(final_outf)

def extract_domain(outf):
    domain_set = set()
    with open(outf) as f:
        lines = f.read().splitlines()
    
    pattern = re.compile(r'Nmap scan report for ([\w\.\-]+) \(([\d\.]+)\)')
    
    with tempfile.NamedTemporaryFile(delete=False, mode="w", dir='.') as temp_file:
        for line in lines:
            match = pattern.search(line)
            if match:
                domain = match.group(1)
                # ip_address = match.group(2)
                domain_set.add(domain)

        for d in domain_set:
            temp_file.write(f"{d}\n")
    
    shutil.move(temp_file.name, outf)

def subDomain_with_threads(inf, max_threads=10):
    final_outf = inf.replace("dns", "seeds")

    def run_rDNS(temp_in_file, temp_out_file):
        command = f"nmap -sn -Pn --dns-servers 223.5.5.5 --script dns-brute6 -iL {temp_in_file} -oN {temp_out_file}"
        subprocess.run(command, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    with open(inf) as f:
        dms = f.read().splitlines()

    chunk_size = len(dms) // max_threads + (1 if len(dms) % max_threads > 0 else 0)
    ip_chunks = [dms[i:i + chunk_size] for i in range(0, len(dms), chunk_size)]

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
                    print(f"Sub-domain rDNS generated an exception: {exc}")

        with open(final_outf, 'w') as final_out_file:
            for temp_out_file in temp_out_files:
                with open(temp_out_file, 'r') as temp_file:
                    final_out_file.write(temp_file.read())

    finally:
        for temp_in_file in temp_in_files:
            os.remove(temp_in_file)
        for temp_out_file in temp_out_files:
            os.remove(temp_out_file)
    extract_ipv6_after_domain(final_outf)

def extract_ipv6_after_domain(file_path):
    pattern = re.compile(r'^\s*\|\s*([\w\.-]+)\s*-\s*([\da-fA-F:]+(::[\da-fA-F:]+)?)')
    
    with open(file_path, 'r') as file:
        content = file.readlines()
    
    in_dns_brute6_section = False
    
    with tempfile.NamedTemporaryFile(mode='w', delete=False) as temp_file:
        ipset = set()
        for line in content:
            if "dns-brute6:" in line:
                in_dns_brute6_section = True
                continue
            
            if not in_dns_brute6_section:
                continue
            
            if line.strip().startswith("|_"):
                in_dns_brute6_section = False
                continue
            
            match = pattern.search(line)
            if match:
                # domain = match.group(1)
                ipv6 = match.group(2)
                ipset.add(ipv6)
        for ipv6 in ipset:
            temp_file.write(f"{ipv6}\n")
        print(f"Collected {len(ipset)} seeds from sub-domains")

    shutil.move(temp_file.name, file_path)

def organize_seeds(Tseeds):
    unique_seed = set()

    with open(Tseeds, 'r') as Tf:
        for line in Tf:
            unique_seed.add(line.strip())

    print(f"Total {len(unique_seed)} seed addresses in target networks")

    with open(Tseeds, 'w') as Tf:
        for line in sorted(unique_seed):                
            Tf.write(line + '\n')

def TGA(seeds):
    time.sleep(3)
    outf = seeds.replace("seeds", "tga")
    # command = f"hmap -I {seeds} -U tga -b {GaliasPrefix} -R 100000 -O csv -o {outf} -f \"outersaddr\" --output-filter=\"type=1||type=3||type=129\" --ignore-filelist-error"
    command = f"hmap -I {seeds} -U tga -R 100000 -O csv -o {outf} -f \"outersaddr\" --output-filter=\"type=1||type=3||type=129\" --ignore-filelist-error"
    os.system(command)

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
    print("Valid address number:", len(ips))
    with open(filename, "w") as f:
        f.writelines(ip + "\n" for ip in ips)

def port_scan(targets):
    outf = targets.replace("tga", "port")
    command = f"hmap -I {targets} -R 100000 -O csv -o {outf} -f \"saddr, sport\" " \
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
    command = f"nmap -6 -O -Pn -n --max-hostgroup 10 -T5 -p 22,80,443 --osscan-limit --osscan-guess --max-retries 0 --host-timeout 0.5m {targets}"
    try:
        with open(outf, "a") as outfile:
            subprocess.run(command, shell=True, stdout=outfile, stderr=outfile, timeout=100)
    except subprocess.TimeoutExpired:
        print(f"command timed out after 100 seconds: {command}")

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
                    asn = 'unknown'
                    as_name = 'unknown'
                else:
                    as_name = ASname_dict.get(asn, 'unknown')
                    
                    if asn in asn_dict.keys():
                        asn_dict[asn].append(ip)
                    else:
                        asn_dict[asn] = [ip]
            
                outf.write(f"{ip},{geo},{asn},{as_name}\n")
  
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

    # step 1: seed collection
    DOWNLOAD = "download"
    targets = ["AS13984", "AS14593", "AS40714"]
    prefixv4 = list()
    prefixv6 = list()
    for asn in targets:
        data_download(asn)
        pv4, pv6 = find_and_open_file(asn)
        prefixv4 += pv4
        prefixv6 += pv6
    
    directory = 'data/'
    
    DNS_with_threads(prefixv4)
    inf = directory + get_latest_file_with_date('Htarget-dns', directory)
    subDomain_with_threads(inf)

    Hseeds_file = directory + get_latest_file_with_date('Hseeds', directory)
    Tseeds = is_seed(prefixv6, Hseeds_file)
    
    Hhitlist_file = directory + get_latest_file_with_date('Hhitlist', directory)
    Tseeds += is_seed(prefixv6, Hhitlist_file)

    E_seeds = DOWNLOAD + '/Eseeds' 
    Tseeds += is_seed(prefixv6, E_seeds)

    inf = directory + get_latest_file_with_date('Htarget-seeds', directory)
    with open(inf, 'a') as file:
        for ip in Tseeds:
            file.write(f"{ip}\n")
 
    # step 2: host discovery
    GaliasPrefix = directory + get_latest_file_with_date('GaliasPrefix', directory)
    APM(inf, GaliasPrefix)
    organize_seeds(inf) 
    TGA(inf)      
    Thitlist = directory + get_latest_file_with_date('Htarget-tga', directory)
    rm_invalid_IP(Thitlist)

    # step 3: port scan
    port_scan(Thitlist)

    # step 4: service detection
    Thitlist_port = directory + get_latest_file_with_date('Htarget-port', directory)
    service_detection(Thitlist_port)
    Thitlist_asset = directory + get_latest_file_with_date('Htarget-asset', directory)   

    # step 5: OS detection
    os_detection(Thitlist_asset)

    # step 6: infomation anotation    
    rDNS_with_threads(Thitlist_asset)
    distribution_analysis(Thitlist_asset) 

    print("complete IPv6 target network asset scanning.")

    current_dir = os.getcwd()
    data_dir = os.path.join(current_dir, "data")

    old_data = find_old_data([current_dir, data_dir])

    if old_data:
        for f in old_data:
            try:
                os.remove(f) 
                print(f"deleted: {f}")
            except Exception as e:
                pass
