import os
import requests
import gzip
import json
import datetime

# 获取最近三年的年份
def get_recent_years(years=3):
    current_year = datetime.datetime.now().year
    return [current_year - i for i in range(years)]

# 定义下载和存储函数
def download_nvd_data(url, output_path):
    print(f"downloading NVD data from {url}...")
    response = requests.get(url, stream=True)
    if response.status_code == 200:
        with open(output_path, "wb") as file:
            for chunk in response.iter_content(chunk_size=8192):
                file.write(chunk)
        print(f"file downloaded: {output_path}")
    else:
        print(f"failed to download file. HTTP Status Code: {response.status_code}")

# 解压缩 .gz 文件
def decompress_gz_file(gz_path, json_path):
    print(f"decompressing {gz_path}...")
    with gzip.open(gz_path, 'rb') as gz_file:
        with open(json_path, 'wb') as json_file:
            json_file.write(gz_file.read())
    print(f"file decompressed: {json_path}")

def download_recent_cve_data(years=3):
    output_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nvd_data")
    os.makedirs(output_dir, exist_ok=True)

    recent_years = get_recent_years(years)
    base_url = "https://nvd.nist.gov/feeds/json/cve/1.1/"

    for year in recent_years:
        file_name = f"nvdcve-1.1-{year}.json.gz"
        nvd_url = base_url + file_name
        compressed_file = os.path.join(output_dir, file_name)
        json_file = os.path.join(output_dir, file_name.replace(".gz", ""))

        # 下载数据
        download_nvd_data(nvd_url, compressed_file)

        # 解压缩数据
        decompress_gz_file(compressed_file, json_file)

def parse_nvd_json(json_path):
    print(f"parsing JSON data from {json_path}...")
    with open(json_path, 'r', encoding='utf-8') as file:
        data = json.load(file)

    cve_details = {}
    for item in data.get("CVE_Items", []):
        cve_id = item.get("cve", {}).get("CVE_data_meta", {}).get("ID", "")
        description = ""
        descriptions = item.get("cve", {}).get("description", {}).get("description_data", [])
        if descriptions:
            description = descriptions[0].get("value", "")

        cpe_matches = []
        for node in item.get("configurations", {}).get("nodes", []):
            for match in node.get("cpe_match", []):
                if match.get("vulnerable", False):
                    cpe_matches.append(match.get("cpe23Uri", ""))
        if cve_id and cpe_matches:  # 只添加有 CPE 数据的 CVE
            cve_details[cve_id] = {
                "description": description,
                "cpe_matches": cpe_matches
            }

    print(f"Extracted {len(cve_details)} CVE entries with CPE data.")
    return cve_details


# 解析文件夹下所有 CVE JSON 文件
def parse_all_cve_json(directory):
    print(f"parsing all CVE JSON files in directory: {directory}...")
    all_cve_to_cpe = {}

    for file_name in os.listdir(directory):
        if file_name.endswith(".json"):
            json_path = os.path.join(directory, file_name)
            cve_to_cpe = parse_nvd_json(json_path)
            all_cve_to_cpe.update(cve_to_cpe)

    print(f"extracted a total of {len(all_cve_to_cpe)} CVE entries from all files.")
    return all_cve_to_cpe

def cve2cpeDict(directory, cve_data):
    cpe_to_details = {}
    for cve_id, details in cve_data.items():
        description = details.get("description", "")
        cpe_matches = details.get("cpe_matches", [])
        
        for cpe in cpe_matches:
            if cpe:  # Ensure the cpe value exists
                if cpe not in cpe_to_details:
                    cpe_to_details[cpe] = {}
                # Add the CVE and description to the dictionary for this cpe
                cpe_to_details[cpe][cve_id] = description

    # Convert the cpe dictionary values back to a list of unique tuples
    final_cpe_to_details = {
        cpe: [(cve, description) for cve, description in details.items()]
        for cpe, details in cpe_to_details.items()
    }
    
    cve2cpe_file = os.path.join(directory, "cve2cpe.json")
    with open(cve2cpe_file, 'w', encoding='utf-8') as f:
        json.dump(final_cpe_to_details, f, indent=4, ensure_ascii=False)
    
    print(f"transformed CPE data has been saved to {cve2cpe_file}")


if __name__ == "__main__":
    # download_recent_cve_data(years=3)
    directory = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nvd_data")
    all_cve_to_cpe = parse_all_cve_json(directory)
    cve2cpeDict(directory, all_cve_to_cpe)
    

