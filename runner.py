import os
import sys
import re
from datetime import datetime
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

sys.path.append(os.getcwd())
from tools.APD import APM, APD

def download():
    command = f"hmap -D hitlist"
    os.system(command)
    command = f"hmap -D aliasPrefix"
    os.system(command)
    command = f"mv G* data/"
    os.system(command)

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
    
    max_seeds_per_file = 10000000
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
    outf = seeds.replace("Seeds", "TGA")
    # command = f"hmap -I {seeds} -U tga -b {GaliasPrefix} -R 200000 -O csv -o {outf} -f \"outersaddr\" --output-filter=\"type=1||type=3||type=129\" --ignore-filelist-error"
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
        HaliasPrefix = directory + get_latest_file_with_date('HaliasPrefix', directory)
        APM(newfile, HaliasPrefix)

def yarrp_trace(targets):
    now = datetime.now()
    date_string = now.strftime("%Y-%m-%d")
    command = f"yarrp -t ICMP6 -i {targets} -r 200 -I eno1 -v -o data/Hhitlist-trace_{date_string}"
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
    tga = get_latest_file_with_date("Hhitlist-tga", "data")
    trace = get_latest_file_with_date("Hhitlist-trace", "data")

    temp_file = f"data/combined_{date_string}.tmp"
    command_merge = f"cat data/{trace} data/{tga} > {temp_file}"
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
    outf = targets.replace("month", "port")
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

            device_type = device_type_match.group(1) if device_type_match else 'Unknown'
            os_version = os_version_match.group(1) if os_version_match else 'Unknown'

            if device_type == 'general purpose|phone':
                device_type = 'Unknown'
            
            if device_type != 'Unknown':
                result = f"{ip},{device_type},{os_version}\n"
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
    # top_cc_result = {"data": [], "unit": "M"}
    # print('total CC:', len(cc_dict))
    # top10_cc = sorted(cc_dict.items(), key=lambda x: len(x[1]), reverse=True)[:10]
    # for cc, ips in top10_cc: 
    #     top_cc_result["data"].append({"name": f"{cc}-{countries_dict[cc]}", "value": round(len(ips)/1000000, 2)})  
    # output_json_file = "data/jsons/topCountry.json"
    # with open(output_json_file, 'w', encoding='utf-8') as f:
    #     json.dump(top_cc_result, f, ensure_ascii=False, indent=2)

    # Output top 10 ASN information
    # print("total ASes:", len(asn_dict))
    # top_as_result = {"data": [], "unit": "M"}
    # top10_asn = sorted(asn_dict.items(), key=lambda x: len(x[1]), reverse=True)[:10]
    # for asn, ips in top10_asn:
    #     top_as_result["data"].append({"name": f"AS{asn}-{ASname_dict[asn]}", "value": round(len(ips)/1000000, 2)})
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

# def monthly_scan_result(num, filename = "data/jsons/monthlyScan.json"):
#     with open(filename, 'r') as file:
#         monthly_count = json.load(file)

#     now = datetime.now()
#     current_month = now.strftime("%m")
#     monthly_count["data"].append({"label": f"{current_month}", "value": num})

#     with open(filename, 'w', encoding='utf-8') as f:
#         json.dump(monthly_count, f, ensure_ascii=False, indent=2)
        
# def download_table(Hhitlist, num, filename = "data/jsons/scanInfo.json"):
#     zip_path = Hhitlist + ".zip"
#     with zipfile.ZipFile(zip_path, 'w') as zipf:
#         zipf.write(Hhitlist, arcname=Hhitlist)
    
#     with open(filename, 'r') as file:
#         json_data = json.load(file)
    
#     now = datetime.now()
#     date_string = now.strftime("%Y-%m-%d")

#     file_size_bytes = os.path.getsize(zip_path)
#     file_size_gb = round(file_size_bytes / (1024 ** 3), 2)
    
#     keyword_index = zip_path.find("Hhitlist")
#     Hfilename = zip_path[keyword_index:]
#     new_data = {
#         "scandate": date_string,
#         "number": f"{num}M",
#         "size": f"{file_size_gb}GB",
#         "download": f"http://175.6.54.250/{Hfilename}"
#     }

#     json_data.append(new_data)
#     with open(filename, 'w', encoding='utf-8') as f:
#         json.dump(json_data, f, ensure_ascii=False, indent=2)

# def copy_and_replace_files(src_folder, dest_folder):
#     for filename in os.listdir(src_folder):
#         src_file_path = os.path.join(src_folder, filename)
#         dest_file_path = os.path.join(dest_folder, filename)
        
#         if os.path.isfile(src_file_path):
#             shutil.copy2(src_file_path, dest_file_path)
#             print(f"Copied and replaced: {src_file_path} to {dest_file_path}")

# def move_zip_file(src_folder, dest_folder):
#     for filename in os.listdir(src_folder):
#         if filename.endswith('.zip'):
#             src_file_path = os.path.join(src_folder, filename)
#             dest_file_path = os.path.join(dest_folder, filename)
            
#             shutil.move(src_file_path, dest_file_path)
#             print(f"Moved: {src_file_path} to {dest_file_path}")


if __name__ == "__main__":
    # step 1: seed collection
    directory = 'data/'
    download() # download Gasser et al.'s hitlist and alias prefixes
    Ghitlist = directory + get_latest_file_with_date('Ghitlist', directory)
    GaliasPrefix = directory + get_latest_file_with_date('GaliasPrefix', directory)    
    APM(Ghitlist, GaliasPrefix)
    get_Hhitlist_low(GaliasPrefix) # extensive collection of seed addresses
    Gseeds = directory + get_latest_file_with_date('Gseeds', directory)
    Hhitlist_low = directory + get_latest_file_with_date('Hhitlist-low', directory)
    file_list = organize_seeds(Ghitlist, Hhitlist_low)    

    # step 2: host discovery
    for f in file_list:
        TGA(f, GaliasPrefix)
    for f in get_files_with_tga_prefix(directory):
        f = directory + f
        loop_remove_alias(f, GaliasPrefix)
    Hseeds = directory + get_latest_file_with_date('Hseeds', directory)
    yarrp_trace(Hseeds)
    merge_results()
    Hhitlist = directory + get_latest_file_with_date('Hhitlist', directory)
    rm_invalid_IP(Hhitlist)
    files, err = get_recent_files(directory)
    hitlist1 = os.path.join(directory, files[0])
    hitlist2 = os.path.join(directory, files[1])
    inter_hitlist, err = get_intersection(hitlist1, hitlist2)
    today = datetime.now().strftime("%Y-%m-%d")
    Hhitlist_month = os.path.join(directory, f"Hhitlist-month_{today}")
    write_intersection_to_file(Hhitlist_month, inter_hitlist)

    # step 3: port scan
    port_scan(Hhitlist_month)

    # step 4: service detection
    Hhitlist_port = directory + get_latest_file_with_date('Hhitlist-port', directory)
    service_detection(Hhitlist_port)
    Hhitlist_asset = directory + get_latest_file_with_date('Hhitlist-asset', directory)   

    # step 5: OS detection
    os_detection(Hhitlist_asset)

    # step 6: infomation anotation    
    rDNS_with_threads(Hhitlist_asset)
    distribution_analysis(Hhitlist_asset) 

    print("complete IPv6 asset scanning.")
    
    # total = round(len(ips)/1000000, 2)
    # monthly_scan_result(total)
    # download_table(Hhitlist, total)
    # src_folder = 'data/jsons'  
    # dest_folder = '/dabing/vue-ipv6/src/data'  
    # copy_and_replace_files(src_folder, dest_folder)
    # src_folder = 'data'
    # dest_folder = '/dabing/vue-ipv6/public'
    # move_zip_file(src_folder, dest_folder)
    # HaliasPrefix = directory + get_latest_file_with_date('HaliasPrefix', directory)
    # alias_unfile(HaliasPrefix)
