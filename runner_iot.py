#!/usr/bin/env python3

import gc
import glob
import ipaddress
import json
import os
import re
import subprocess
import time
import sys
import shutil
import tempfile
import concurrent.futures
import argparse
import geoip2.database

from datetime import date, datetime

import pandas as pd
import pytricia
import pyasn


sys.path.append(os.getcwd())

from tools.PyRecog import Recog_process
from tools.Org_anotation import annotate_org_and_classify
from tools.Nuclei_summary import nuclei_summary, nuclei_targets
from tools.IoT_udp_probe import write_payload_dir as write_iot_udp_payloads

# IPv6 前置阶段（种子收集 + 主机发现）复用 runner.py 的实现
from runner import (
    APM,
    TGA,
    get_Hhitlist_low,
    get_files_with_tga_prefix,
    loop_remove_alias,
    organize_seeds,
    rm_invalid_IP,
    yarrp_trace,
)

from runner import (
    run_nuclei_batches,
    merge_poc_to_banner,
    find_old_data,
)

from runner4 import (
    run_nuclei_batches as run_nuclei_batches_v4,
    merge_poc_to_banner as merge_poc_to_banner_v4,
)
# ============================================================
# 配置
# ============================================================

DATA_DIR = "data"
IPV4_DATA_DIR = "data4"

ZGRAB_BIN = "./ZGrab/zgrab2"

IPV4_PARTS = {
    1: "0.0.0.0/2",
    2: "64.0.0.0/2",
    3: "128.0.0.0/2",
    4: "192.0.0.0/2",
}

IPV4_LLM_PORTS = [
    100, 1337, 3000, 3001, 4891, 5000, 7860,
    8000, 8080, 8188, 8265, 8888, 9000, 11434,
]

# ============================================================
# IoT 设备识别配置
#
# TCP 端口由 HMap tcp_syn 发现，再交给 zgrab2 multiple_iot.ini；
# UDP 端口由 HMap udp 模块发现，再由 tools/IoT_udp_probe.py 主动探测，
# 两者输出合并为同一份 service 文件。
# ============================================================

IOT_TCP_PORTS = [
    21, 22, 23,
    80, 443, 554,
    502, 1234, 1883, 2404,
    5001, 8000, 8080, 8883, 8899,
    37777, 44818, 4840,
]

IOT_UDP_PORTS = [
    161, 162,
    1900, 5353, 5683,
    47808,
]

# zgrab2 multiple 实例名 -> (探测协议, 端口)
# 探测协议用于选择解析分支；写入 Banner 的服务键统一为「协议-端口」，
# 与 LLM 侧（http-11434 / https-8000）保持一致。
IOT_MODULES = {
    # ---- TCP：ZGrab2 multiple ----
    "iot_ftp21": ("ftp", 21),
    "iot_ssh22": ("ssh", 22),
    "iot_telnet23": ("telnet", 23),
    "iot_http80": ("http", 80),
    "iot_onvif80": ("onvif", 80),
    "iot_https443": ("https", 443),
    "iot_tls443": ("tls", 443),
    "iot_rtsp554": ("rtsp", 554),
    "iot_mqtt1883": ("mqtt", 1883),
    "iot_dnp32404": ("dnp3", 2404),
    "iot_modbus502": ("modbus", 502),
    "iot_http1234": ("http", 1234),
    "iot_lmstudio1234": ("lmstudio", 1234),
    "iot_http5001": ("http", 5001),
    "iot_kobold5001": ("koboldcpp", 5001),
    "iot_http8000": ("http", 8000),
    "iot_http8080": ("http", 8080),
    "iot_onvif8080": ("onvif", 8080),
    "iot_mqtts8883": ("mqtts", 8883),
    "iot_http8899": ("http", 8899),
    "iot_onvif8899": ("onvif", 8899),
    "iot_dahua37777": ("dahua", 37777),
    "iot_enip44818": ("enip", 44818),
    "iot_opcua4840": ("opcua", 4840),

    # ---- UDP：tools/IoT_udp_probe.py ----
    "iot_udp161": ("snmp", 161),
    "iot_udp162": ("snmp", 162),
    "iot_udp1900": ("ssdp", 1900),
    "iot_udp5353": ("mdns", 5353),
    "iot_udp5683": ("coap", 5683),
    "iot_udp47808": ("bacnet", 47808),
}

# 探测协议 -> Banner 服务键前缀
# onvif / lmstudio / koboldcpp / dahua 实际都是 HTTP 探测，tls 是 https 的握手，
# 它们不再单独占一个服务键，证据（ONVIF / Vendor / TLS / LLM Framework）下沉为字段。
IOT_SERVICE_ALIAS = {
    "onvif": "http",
    "lmstudio": "http",
    "koboldcpp": "http",
    "dahua": "http",
    "tls": "https",
}


def iot_service_key(service_proto, port):
    """
    返回统一的服务键：协议-端口，例如 http-80 / https-443 / mqtt-1883。
    """

    proto = IOT_SERVICE_ALIAS.get(
        str(service_proto),
        str(service_proto)
    )

    return f"{proto}-{port}"

# module_data.protocol 允许值
# 以 IOT_MODULES 里的探测协议为准（onvif/lmstudio/koboldcpp/dahua 等
# 实际都是 http 模块，但为避免上游写法差异被静默丢弃，一并放行）
IOT_MODULE_PROTOCOLS = {
    "ftp", "ssh", "telnet", "http", "https", "tls", "banner",
    "mqtt", "mqtts", "dnp3", "modbus", "enip", "opcua", "rtsp",
    "snmp", "ssdp", "mdns", "coap", "bacnet", "dahua",
    "onvif", "lmstudio", "koboldcpp",
} | {probe for probe, _ in IOT_MODULES.values()}

# 端口 -> (协议, 默认设备类型)
IOT_PORT_META = {
    21: ("ftp", "网络设备"),
    22: ("ssh", "网络设备"),
    23: ("telnet", "网络设备"),
    80: ("http", "物联网设备"),
    443: ("https", "物联网设备"),
    554: ("rtsp", "摄像头"),
    502: ("modbus", "工控设备"),
    1234: ("http", "个人机"),
    1883: ("mqtt", "物联网网关"),
    2404: ("dnp3", "工控设备"),
    5001: ("http", "个人机"),
    8000: ("http", "摄像头"),
    8080: ("http", "物联网设备"),
    8883: ("mqtts", "物联网网关"),
    8899: ("http", "物联网设备"),
    37777: ("http", "摄像头"),
    44818: ("enip", "工控设备"),
    4840: ("opcua", "工控设备"),
    161: ("snmp", "网络设备"),
    162: ("snmp", "网络设备"),
    1900: ("ssdp", "智能家居"),
    5353: ("mdns", "智能家居"),
    5683: ("coap", "物联网设备"),
    47808: ("bacnet", "楼宇自控"),
}

# 这些协议只出现在物联网/工控/智能家居/摄像头设备上，
# 且必须来自真实响应（非 Port Only）才算 IoT 指纹证据。
IOT_STRONG_PROTOCOLS = {
    "onvif", "rtsp", "modbus", "enip", "dnp3", "opcua",
    "bacnet", "ssdp", "mdns", "coap", "mqtt", "mqtts",
    "snmp", "dahua",
}

# 品牌/设备指纹规则，顺序即优先级（摄像头优先）
# (品牌, 中文名, 设备类型, 正则列表)
IOT_VENDOR_RULES = [    ("Hikvision", "海康威视", "摄像头", [
        r"hikvision",
        r"app-webs",
        r"/isapi/",
        r"\bds-[0-9]{3,}",
        r"\bdvrdvs\b",
        r"hkvision",
    ]),
    ("Dahua", "大华", "摄像头", [
        r"dahua",
        r"\bdh-[a-z0-9]{3,}",
        r"dhip",
    ]),
    ("Uniview", "宇视", "摄像头", [
        r"uniview",
        r"\bunv\b",
        r"univiewtech",
    ]),
    ("Axis", "安讯士", "摄像头", [
        r"axis communications",
        r"/axis-cgi/",
        r"\baxis [a-z0-9]{1,6}[0-9]\b",
    ]),
    ("Bosch", "博世", "摄像头", [
        r"\bbosch\b",
        r"\bfwpp\b",
    ]),
    ("ZKTeco", "中控智慧", "门禁", [
        r"zkteco",
        r"\bzk(?:access|soft|tl)\b",
    ]),
    ("Suprema", "Suprema", "门禁", [
        r"suprema",
        r"biostar",
    ]),
    ("Apple", "苹果", "智能家居", [
        r"homekit",
        r"_hap\._tcp",
        r"_airplay\._tcp",
        r"\bairplay\b",
    ]),
    ("Amazon", "亚马逊", "智能家居", [
        r"_amzn\._tcp",
        r"amazon echo",
        r"\balexa\b",
    ]),
    ("Google", "谷歌", "智能家居", [
        r"_googlecast\._tcp",
        r"chromecast",
    ]),
    ("Xiaomi", "小米", "智能家居", [
        r"\bxiaomi\b",
        r"\bmijia\b",
        r"_miio\._tcp",
    ]),
    ("Sonoff", "易微联", "智能家居", [
        r"\bsonoff\b",
        r"ewelink",
    ]),
    ("Tuya", "涂鸦", "智能家居", [
        r"\btuya\b",
    ]),
    ("TP-Link", "TP-Link", "路由器", [
        r"tp-?link",
        r"\barcher\b",
        r"tplink",
    ]),
    ("MikroTik", "MikroTik", "路由器", [
        r"mikrotik",
        r"routeros",
    ]),
    ("Huawei", "华为", "路由器", [
        r"huawei",
        r"\bhg[0-9]{3}",
        r"honor router",
    ]),
    ("D-Link", "D-Link", "路由器", [
        r"d-link",
        r"\bdir-[0-9]{3}",
    ]),
    ("NETGEAR", "网件", "路由器", [
        r"netgear",
    ]),
    ("Tenda", "腾达", "路由器", [
        r"\btenda\b",
    ]),
    ("Siemens", "西门子", "工控设备", [
        r"siemens",
        r"\bs7-?[0-9]{3}",
    ]),
    ("Schneider", "施耐德", "工控设备", [
        r"schneider",
        r"modicon",
    ]),
    ("Rockwell", "罗克韦尔", "工控设备", [
        r"rockwell",
        r"allen-?bradley",
        r"controllogix",
    ]),
    ("Moxa", "摩莎", "工控设备", [
        r"\bmoxa\b",
    ]),
    ("Omron", "欧姆龙", "工控设备", [
        r"\bomron\b",
    ]),
    ("Honeywell", "霍尼韦尔", "楼宇自控", [
        r"honeywell",
    ]),
    ("Johnson Controls", "江森自控", "楼宇自控", [
        r"johnson controls",
        r"\bjci\b",
    ]),
    ("Dell", "戴尔", "个人机", [
        r"\bdell\b",
        r"idrac",
    ]),
    ("HPE", "惠普", "个人机", [
        r"hewlett",
        r"\bhpe\b",
        r"\bilo\b",
    ]),
    ("Supermicro", "超微", "个人机", [
        r"supermicro",
    ]),
    ("Lenovo", "联想", "个人机", [
        r"lenovo",
    ]),
    ("LM Studio", "LM Studio", "个人机", [
        r"lm studio",
        r"lmstudio",
        r"/api/v0/models",
    ]),
    ("KoboldCpp", "KoboldCpp", "个人机", [
        r"koboldcpp",
        r"kobold ai",
        r"/api/extra/version",
    ]),
]

# 个人机（本地 LLM 服务）端口，避免与 IoT 共用的 8000/8080 混淆
PERSONAL_MACHINE_PORTS = {
    100, 1234, 1337, 3000, 3001, 4891, 5000, 5001,
    7860, 8188, 8265, 8888, 9000, 11434,
}

IOT_PROBE_DIR = os.path.join("tools", "data", "iot_probes")

IPV4_GEOLITE_ASN_CSV = "./tools/data/GeoLite2-ASN-Blocks-IPv4.csv"
IPASN_DB = "./tools/data/ipasn_20221212.dat"


SELECTED_FRAMEWORKS = {
    "AnythingLLM",
    "Ollama",
    "Open WebUI",
    "Gradio",
    "Jupyter Notebook",
    "Ray Serve",
    "FastAPI / Swagger UI",
    "ComfyUI",
    "NextChat",
    "Text Generation Web UI",
    "GPT4All",
    "vLLM",
    "Llamafile",
    "Jan",
    "llama.cpp",
}


# 新版 ZGrab multiple 模块格式：
#
# data.llm100
# data.llm1337
# data.llm3000
# ...
#
# 不支持旧的 data.llm
LLM_MODULE_RE = re.compile(
    r"^llm(\d+)$",
    re.IGNORECASE
)


# ============================================================
# 查找最近的数据文件
# ============================================================

def find_latest_file_with_date(
    prefix,
    folder=DATA_DIR
):

    if not os.path.isdir(folder):
        return None

    today = date.today()

    files = []

    for name in os.listdir(folder):

        if not name.startswith(prefix):
            continue

        # 跳过合并/备份产生的临时文件，避免被当作最新数据文件
        if name.endswith(".bak") or name.endswith(".tmp"):
            continue

        try:

            d = datetime.strptime(
                name[len(prefix):].split(".")[0],
                "%Y-%m-%d"
            ).date()

        except ValueError:
            continue

        files.append(
            (
                abs((today - d).days),
                name
            )
        )

    if not files:
        return None

    files.sort()

    return os.path.join(
        folder,
        files[0][1]
    )


# ============================================================
# 新版 LLM module 解析
# ============================================================

def iter_llm_modules(obj):
    """
    仅解析新版 multiple 输出中的 LLM module。

    支持：

        data.llm100
        data.llm1337
        data.llm3000
        data.llm3001
        ...
        data.llm11434

    不支持：

        data.llm

    返回：

        module_name
        module_port
        module_data
    """

    if not isinstance(obj, dict):
        return

    data = obj.get("data") or {}

    if not isinstance(data, dict):
        return

    for module_name, module_data in data.items():

        if not isinstance(module_data, dict):
            continue

        match = LLM_MODULE_RE.fullmatch(
            str(module_name)
        )

        if not match:
            continue

        # 新结构应为 protocol=llm
        protocol = str(
            module_data.get("protocol") or ""
        ).lower()

        if protocol != "llm":
            continue

        try:
            module_port = int(
                match.group(1)
            )

        except (TypeError, ValueError):
            continue

        yield (
            module_name,
            module_port,
            module_data
        )


# ============================================================
# 新版 IoT module 解析
# ============================================================

def iter_iot_modules(obj):
    """
    解析 IoT module：

        data.iot_http80
        data.iot_onvif80
        data.iot_mqtt1883
        data.iot_enip44818
        data.iot_udp161
        ...

    返回：

        module_name
        module_port
        service_protocol
        module_data
    """

    if not isinstance(obj, dict):
        return

    data = obj.get("data") or {}

    if not isinstance(data, dict):
        return

    for module_name, module_data in data.items():

        if not isinstance(module_data, dict):
            continue

        meta = IOT_MODULES.get(
            str(module_name)
        )

        if not meta:
            continue

        service_protocol, module_port = meta

        protocol = str(
            module_data.get("protocol") or ""
        ).lower()

        if (
            protocol
            and protocol not in IOT_MODULE_PROTOCOLS
        ):
            continue

        yield (
            module_name,
            module_port,
            service_protocol,
            module_data
        )


# ============================================================
# HMap LLM 端口扫描
# ============================================================

def port_scan(targets):

    outf = targets.replace(
        "Hhitlist_",
        "Hhitlist-port_",
        1
    )

    llm_ports = (
        "100,"
        "1337,"
        "3000,"
        "3001,"
        "4891,"
        "5000,"
        "7860,"
        "8000,"
        "8080,"
        "8188,"
        "8265,"
        "8888,"
        "9000,"
        "11434"
    )

    command = (
        f'hmap -I {targets} '
        f'-R 100000 '
        f'-O csv '
        f'-o {outf} '
        f'-f "saddr, sport" '
        f'--ignore-filelist-error '
        f'-M tcp_syn '
        f'-p {llm_ports}'
    )

    print(
        "[+] Execute:",
        command
    )

    os.system(command)

    # 删除 CSV 表头
    os.system(
        f"sed -i '1d' {outf}"
    )

    # ip,port -> ip,,port
    os.system(
        f"sed 's/,/,,/' {outf} > temp"
    )

    os.system(
        f"mv temp {outf}"
    )

    print(
        f"[+] HMap port scan finished: {outf}"
    )

    return outf


# ============================================================
# ZGrab multiple LLM service detection
# ============================================================

def service_detection_llm(targets):

    today = datetime.now().strftime(
        "%Y-%m-%d"
    )

    output = os.path.join(
        DATA_DIR,
        f"Hhitlist-service_{today}"
    )

    cmd = [
        ZGRAB_BIN,
        "multiple",

        "-c",
        "ZGrab/multiple_llm.ini",

        "-f",
        targets,

        "-o",
        output,
    ]

    print(
        "[+] Execute:",
        " ".join(cmd)
    )

    subprocess.run(
        cmd,
        check=True
    )

    print(
        f"[+] ZGrab LLM detection finished: {output}"
    )

    return output


# ============================================================
# 过滤 ZGrab success
# ============================================================

def filter_successful_service(
    grab_results,
    filtered,
    iterator,
    label,
    errors="strict"
):
    """
    只保留至少有一个 module 成功（status=success）的记录，成功后原子替换原文件。

    iterator 为 iter_llm_modules / iter_iot_modules，其最后一项是 module_data。
    """

    count = 0

    try:

        with open(
            grab_results,
            "r",
            encoding="utf-8",
            errors=errors
        ) as src, open(
            filtered,
            "w",
            encoding="utf-8"
        ) as dst:

            for line in src:

                line = line.strip()

                if not line:
                    continue

                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue

                # 有一条 module 成功即保留（原实现用 break 跳出，这里等价）
                if not any(
                    item[-1].get("status") == "success"
                    for item in iterator(obj)
                ):
                    continue

                dst.write(line + "\n")
                count += 1

        if count == 0:

            if os.path.exists(filtered):
                os.remove(filtered)

            print(f"[-] no successful {label} zgrab results")

            return False

        os.replace(filtered, grab_results)

        print(f"[+] successful {label} records: {count}")
        print(f"[+] {label} service file replaced: {grab_results}")

        return True

    except Exception:

        if os.path.exists(filtered):
            os.remove(filtered)

        raise


def process_json(grab_results):
    """仅保留至少一个 LLM module 成功的记录（IPv6）。"""
    return filter_successful_service(
        grab_results,
        grab_results.replace(
            "Hhitlist-service_", "Hhitlist-service-filter_", 1
        ),
        iter_llm_modules,
        "LLM"
    )


# ============================================================
# IoT 端口扫描 / 服务探测
# ============================================================

def ensure_iot_probes():
    """
    生成 ZGrab banner 模块使用的二进制探测载荷：
        rtsp_options.bin  RTSP OPTIONS 请求
        opcua_hel.bin     OPC UA Hello (HEL)
    """

    os.makedirs(
        IOT_PROBE_DIR,
        exist_ok=True
    )

    rtsp = (
        b"OPTIONS * RTSP/1.0\r\n"
        b"CSeq: 1\r\n"
        b"User-Agent: iot-scan/1.0\r\n"
        b"\r\n"
    )

    # OPC UA HEL：8 字节报文头 + 5 个 uint32 + 空 endpointUrl
    opcua = (
        b"HELF"
        + (32).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (65536).to_bytes(4, "little")
        + (65536).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
    )

    for name, payload in (
        ("rtsp_options.bin", rtsp),
        ("opcua_hel.bin", opcua),
    ):

        path = os.path.join(
            IOT_PROBE_DIR,
            name
        )

        old = None

        if os.path.exists(path):

            with open(path, "rb") as f:
                old = f.read()

        if old != payload:

            with open(path, "wb") as f:
                f.write(payload)

    return IOT_PROBE_DIR


def merge_text_files(target, sources, unique_by_first_field=False):
    """
    将 sources 合并进 target 并去重。

    使用系统 sort 控制内存占用：
        unique_by_first_field=True  -> 按第一个逗号前的字段去重
        否则按整行去重
    """

    sources = [
        path
        for path in (sources or [])
        if path and os.path.exists(path)
    ]

    if not sources:
        return target

    os.makedirs(
        os.path.dirname(target) or ".",
        exist_ok=True
    )

    tmp = target + ".merge"

    with open(tmp, "w", encoding="utf-8") as out:

        if os.path.exists(target):

            with open(
                target,
                "r",
                encoding="utf-8",
                errors="ignore"
            ) as f:
                shutil.copyfileobj(f, out)

        for path in sources:

            with open(
                path,
                "r",
                encoding="utf-8",
                errors="ignore"
            ) as f:
                shutil.copyfileobj(f, out)

    if unique_by_first_field:
        cmd = ["sort", "-t,", "-k1,1", "-u", tmp, "-o", tmp]
    else:
        cmd = ["sort", "-u", tmp, "-o", tmp]

    subprocess.run(cmd, check=False)

    os.replace(tmp, target)

    print(f"[+] merged -> {target}")

    return target


def _append_hmap_csv(src, dst, append=False):
    """
    将 HMap CSV 归一化为 zgrab multiple 输入：ip,,port
    """

    written = 0

    with open(
        src,
        "r",
        encoding="utf-8",
        errors="ignore"
    ) as fsrc, open(
        dst,
        "a" if append else "w",
        encoding="utf-8"
    ) as fdst:

        for line in fsrc:

            line = line.strip()

            if not line:
                continue

            parts = [
                x.strip()
                for x in line.split(",")
            ]

            if len(parts) < 2:
                continue

            ip = parts[0]

            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue

            try:
                port = int(parts[1])
            except (TypeError, ValueError):
                continue

            fdst.write(
                f"{ip},,{port}\n"
            )

            written += 1

    return written


def _run_hmap_ports(
    targets,
    ports,
    outf,
    mode,
    ipv6=True,
    rate=100000,
    shard=None,
    append=False
):
    """
    执行一次 HMap 扫描并把结果追加/写入 outf。
    """

    port_csv = ",".join(
        str(p)
        for p in ports
    )

    tmp = tempfile.NamedTemporaryFile(
        mode="w+",
        encoding="utf-8",
        prefix="hmap-iot-",
        suffix=".csv",
        dir=os.path.dirname(outf) or ".",
        delete=False
    )

    tmp_name = tmp.name
    tmp.close()

    if ipv6:

        command = (
            f'hmap -6 '
            f'-I {targets} '
            f'-R {rate} '
            f'-O csv '
            f'-o {tmp_name} '
            f'-f "saddr, sport" '
            f'--ignore-filelist-error '
            f'{mode} '
            f'-p {port_csv}'
        )

    else:

        if shard is None:
            raise ValueError("IPv4 scan requires shard index")

        command = (
            f'hmap -4 '
            f'-R {rate} '
            f'-p {port_csv} '
            f'-O csv '
            f'-f "saddr,sport" '
            f'-b /etc/hmap/blacklist4.conf '
            f'--ignore-filelist-error '
            f'{mode} '
            f'-o {tmp_name} '
            f'--shards=4 '
            f'--shard={shard} '
            f'--seed=42'
        )

    print("[+] Execute:", command)

    try:

        ret = os.system(command)

        if ret != 0:

            print(
                f"[!] HMap failed: "
                f"ports={port_csv}, return={ret}"
            )

            return 0

        count = _append_hmap_csv(
            tmp_name,
            outf,
            append=append
        )

        print(
            f"[+] HMap ports={port_csv} "
            f"rows={count}"
        )

        return count

    finally:

        if os.path.exists(tmp_name):
            os.remove(tmp_name)


def port_scan_iot(targets):
    """
    IPv6 IoT 端口发现：
        TCP -> HMap tcp_syn
        UDP -> HMap udp + 每端口协议载荷
    """

    staging = targets.replace(
        "Hhitlist_",
        ".Hhitlist-iot-port_",
        1
    )

    target = targets.replace(
        "Hhitlist_",
        "Hhitlist-port_",
        1
    )

    # 清空 staging
    with open(staging, "w", encoding="utf-8"):
        pass

    tcp_rows = _run_hmap_ports(
        targets,
        IOT_TCP_PORTS,
        staging,
        "-M tcp_syn",
        ipv6=True,
        append=False
    )

    payload_dir = write_iot_udp_payloads()

    udp_rows = _run_hmap_ports(
        targets,
        IOT_UDP_PORTS,
        staging,
        f"-M udp --probe-args=dir:{payload_dir}",
        ipv6=True,
        append=True
    )

    merge_text_files(target, [staging])

    os.remove(staging)

    print(
        f"[+] IoT port scan finished: {target} "
        f"(tcp={tcp_rows}, udp={udp_rows})"
    )

    return target


def port_scan_iot_v4(part, rate=100000):
    """
    IPv4 IoT 端口发现（四分片，与 port_scan_v4 一致）。
    """

    if part not in IPV4_PARTS:
        raise ValueError("part must be one of 1, 2, 3, 4")

    shard = part - 1

    today = datetime.now().strftime("%Y-%m-%d")

    os.makedirs(
        IPV4_DATA_DIR,
        exist_ok=True
    )

    staging = os.path.join(
        IPV4_DATA_DIR,
        f".Hhitlist4-iot-port_{today}"
    )

    target = os.path.join(
        IPV4_DATA_DIR,
        f"Hhitlist4-port_{today}"
    )

    with open(staging, "w", encoding="utf-8"):
        pass

    print(f"[+] IPv4 IoT part {part}, shard {shard}/4")

    tcp_rows = _run_hmap_ports(
        None,
        IOT_TCP_PORTS,
        staging,
        "-M tcp_syn",
        ipv6=False,
        rate=rate,
        shard=shard,
        append=False
    )

    payload_dir = write_iot_udp_payloads()

    udp_rows = _run_hmap_ports(
        None,
        IOT_UDP_PORTS,
        staging,
        f"-M udp --probe-args=dir:{payload_dir}",
        ipv6=False,
        rate=rate,
        shard=shard,
        append=True
    )

    merge_text_files(target, [staging])

    os.remove(staging)

    print(
        f"[+] IoT IPv4 port scan finished: {target} "
        f"(tcp={tcp_rows}, udp={udp_rows})"
    )

    return target


def run_iot_udp_probe(
    targets,
    output,
    threads=200,
    timeout=2.0,
    retries=2
):

    if not os.path.exists(targets):
        return None

    cmd = [
        sys.executable,
        "-u",
        "tools/IoT_udp_probe.py",
        "--input",
        targets,
        "--output",
        output,
        "--ports",
        ",".join(str(p) for p in IOT_UDP_PORTS),
        "--threads",
        str(threads),
        "--timeout",
        str(timeout),
        "--retries",
        str(retries),
    ]

    print("[+] Execute:", " ".join(cmd))

    try:
        subprocess.run(cmd, check=False)

    except OSError as exc:

        print(f"[!] IoT UDP probe failed: {exc}")

        return None

    return output if os.path.exists(output) else None


def _merge_iot_service_file(
    output,
    udp_output
):

    if not udp_output or not os.path.exists(udp_output):
        return

    count = 0

    with open(output, "a", encoding="utf-8") as dst, open(
        udp_output,
        "r",
        encoding="utf-8",
        errors="ignore"
    ) as src:

        for line in src:

            line = line.strip()

            if not line:
                continue

            dst.write(line + "\n")
            count += 1

    print(
        f"[+] IoT UDP records merged: {count}"
    )


def service_detection_iot(
    targets,
    data_dir=DATA_DIR,
    service_prefix=".Hhitlist-iot-service_",
    udp_prefix=".Hhitlist-iot-udp_"
):

    today = datetime.now().strftime("%Y-%m-%d")

    output = os.path.join(
        data_dir,
        f"{service_prefix}{today}"
    )

    ensure_iot_probes()

    cmd = [
        ZGRAB_BIN,
        "multiple",
        "-c",
        "ZGrab/multiple_iot.ini",
        "-f",
        targets,
        "-o",
        output,
    ]

    print("[+] Execute:", " ".join(cmd))

    subprocess.run(cmd, check=True)

    udp_output = os.path.join(
        data_dir,
        f"{udp_prefix}{today}"
    )

    udp_output = run_iot_udp_probe(
        targets,
        udp_output
    )

    _merge_iot_service_file(
        output,
        udp_output
    )

    if udp_output and os.path.exists(udp_output):
        os.remove(udp_output)

    print(
        f"[+] ZGrab IoT detection finished: {output}"
    )

    return output


def service_detection_iot_v4(targets, part):

    return service_detection_iot(
        targets,
        data_dir=IPV4_DATA_DIR,
        service_prefix=".Hhitlist4-iot-service_",
        udp_prefix=".Hhitlist4-iot-udp_"
    )


def process_json_iot(grab_results):
    """仅保留至少一个 IoT module 成功的记录（成功则原子替换原文件）。"""
    filtered = grab_results.replace("iot-service_", "iot-service-filter_", 1)

    if filtered == grab_results:
        filtered = grab_results + ".filter"

    return filter_successful_service(
        grab_results,
        filtered,
        iter_iot_modules,
        "IoT",
        errors="ignore"
    )


# ============================================================
# 基础函数
# ============================================================

def lower(v):

    return str(
        v or ""
    ).lower()


def is_json_like(e):

    body = str(
        e.get("body_preview")
        or ""
    ).lstrip()

    return (
        "json"
        in lower(
            e.get("content_type")
        )
        or body.startswith("{")
        or body.startswith("[")
    )


def starts_json_list(e):

    return str(
        e.get("body_preview")
        or ""
    ).lstrip().startswith("[")


def source_frameworks(e):
    """
    从 endpoint_sources 中获得候选 framework。
    """

    out = []

    for source in (
        e.get("endpoint_sources")
        or []
    ):

        if not isinstance(
            source,
            dict
        ):
            continue

        fw = source.get(
            "framework"
        )

        if (
            fw
            and fw not in out
        ):
            out.append(
                fw
            )

    return out


def openai_model_list(
    path,
    json_like,
    body
):

    return (
        path in (
            "/v1/models",
            "/v1/files"
        )
        and json_like
        and (
            '"data"' in body
            or body.lstrip().startswith("[")
        )
    )


def merge_unique(a, b):

    return list(
        dict.fromkeys(
            (a or [])
            +
            (b or [])
        )
    )


# ============================================================
# Framework 分类
# ============================================================

def classify_endpoint(e):
    """
    根据 endpoint HTTP 返回内容判断 15 类 LLM Framework。

    endpoint_sources 只用于限定候选 Framework，
    最终仍需要根据响应内容进一步验证。
    """

    path = (
        e.get("path")
        or ""
    )

    try:

        status = int(
            e.get("status_code")
            or 0
        )

    except (
        TypeError,
        ValueError
    ):

        status = 0


    body = lower(
        e.get("body_preview")
    )


    title_body = (
        lower(
            e.get("title")
        )
        + " "
        + body
    ).strip()


    json_like = is_json_like(
        e
    )


    matches = []


    for fw in source_frameworks(e):

        if fw not in SELECTED_FRAMEWORKS:
            continue


        reason = None

        confidence = "strong"

        note = None


        # ====================================================
        # AnythingLLM
        # ====================================================

        if fw == "AnythingLLM":

            if "anythingllm" in title_body:

                reason = (
                    "AnythingLLM title/body marker"
                )


        # ====================================================
        # Ollama
        # ====================================================

        elif fw == "Ollama":

            if (
                path == "/api/tags"
                and json_like
                and '"models"' in body
            ):

                reason = (
                    "Ollama /api/tags JSON models field"
                )


            elif (
                path == "/api/version"
                and json_like
                and '"version"' in body
            ):

                reason = (
                    "Ollama /api/version JSON version field"
                )


            elif "ollama" in title_body:

                reason = (
                    "Ollama title/body marker"
                )


        # ====================================================
        # Open WebUI
        # ====================================================

        elif fw == "Open WebUI":

            if "open webui" in title_body:

                reason = (
                    "Open WebUI title/body marker"
                )


        # ====================================================
        # Gradio
        # ====================================================

        elif fw == "Gradio":

            if (
                json_like
                and all(
                    x in body
                    for x in (
                        '"components"',
                        '"mode"',
                        '"version"'
                    )
                )
            ):

                reason = (
                    "Gradio config JSON fields"
                )


            elif (
                json_like
                and '"named_endpoints"' in body
            ):

                reason = (
                    "Gradio API info JSON fields"
                )


            elif "gradio" in title_body:

                reason = (
                    "Gradio title/body marker"
                )


        # ====================================================
        # Jupyter
        # ====================================================

        elif fw == "Jupyter Notebook":

            if (
                path == "/api"
                and json_like
                and '"version"' in body
            ):

                reason = (
                    "Jupyter /api JSON version field"
                )


            elif "jupyter" in title_body:

                reason = (
                    "Jupyter title/body marker"
                )


        # ====================================================
        # Ray Serve
        # ====================================================

        elif fw == "Ray Serve":

            if (
                "ray::servereplica"
                in body
                or '"applications"'
                in body
            ):

                reason = (
                    "Ray Serve response/trace marker"
                )


        # ====================================================
        # FastAPI
        # ====================================================

        elif fw == "FastAPI / Swagger UI":

            if (
                "swagger ui" in body
                or '"openapi"' in body
            ):

                reason = (
                    "FastAPI OpenAPI/Swagger marker"
                )


        # ====================================================
        # ComfyUI
        # ====================================================

        elif fw == "ComfyUI":

            if (
                json_like
                and '"devices"' in body
                and '"system"' in body
            ):

                reason = (
                    "ComfyUI system_stats JSON fields"
                )


            elif "comfyui" in title_body:

                reason = (
                    "ComfyUI title/body marker"
                )


        # ====================================================
        # NextChat
        # ====================================================

        elif fw == "NextChat":

            if (
                "nextchat" in title_body
                or '"needcode"' in body
            ):

                reason = (
                    "NextChat title/config marker"
                )


        # ====================================================
        # Text Generation Web UI
        # ====================================================

        elif fw == "Text Generation Web UI":

            if (
                path == "/v1/internal/model/list"
                and json_like
                and (
                    starts_json_list(e)
                    or '"model_names"' in body
                )
            ):

                reason = (
                    "Text Generation Web UI model-list JSON"
                )


            elif (
                "text generation webui"
                in title_body
                or
                "text generation web ui"
                in title_body
            ):

                reason = (
                    "Text Generation Web UI ecosystem title/body marker"
                )


        # ====================================================
        # GPT4All
        # ====================================================

        elif fw == "GPT4All":

            if "gpt4all" in title_body:

                reason = (
                    "GPT4All title/body marker"
                )


            elif openai_model_list(
                path,
                json_like,
                body
            ):

                reason = (
                    "OpenAI-compatible JSON API shape"
                )

                confidence = "weak"

                note = (
                    "OpenAI-compatible responses indicate "
                    "an API family, not this exact framework."
                )


        # ====================================================
        # vLLM
        # ====================================================

        elif fw == "vLLM":

            if openai_model_list(
                path,
                json_like,
                body
            ):

                reason = (
                    "OpenAI-compatible JSON API shape"
                )

                confidence = "weak"

                note = (
                    "OpenAI-compatible responses indicate "
                    "an API family, not this exact framework."
                )


            elif (
                path == "/health"
                and 200 <= status < 300
            ):

                reason = (
                    "vLLM documented health endpoint response"
                )

                confidence = "weak"


        # ====================================================
        # Llamafile
        # ====================================================

        elif fw == "Llamafile":

            if "llamafile" in title_body:

                reason = (
                    "Llamafile title/body marker"
                )


            elif openai_model_list(
                path,
                json_like,
                body
            ):

                reason = (
                    "OpenAI-compatible JSON API shape"
                )

                confidence = "weak"

                note = (
                    "OpenAI-compatible responses indicate "
                    "an API family, not this exact framework."
                )


        # ====================================================
        # Jan
        # ====================================================

        elif fw == "Jan":

            if (
                "jan ai" in title_body
                or "jan.ai" in title_body
            ):

                reason = (
                    "Jan title/body marker"
                )


            elif openai_model_list(
                path,
                json_like,
                body
            ):

                reason = (
                    "OpenAI-compatible JSON API shape"
                )

                confidence = "weak"

                note = (
                    "OpenAI-compatible responses indicate "
                    "an API family, not this exact framework."
                )


        # ====================================================
        # llama.cpp
        # ====================================================

        elif fw == "llama.cpp":

            if (
                path == "/health"
                and status == 200
                and (
                    '"status"' in body
                    or "ok" in body
                )
            ):

                reason = (
                    "llama.cpp health API shape"
                )


            elif (
                path == "/v1/models"
                and json_like
                and '"data"' in body
            ):

                reason = (
                    "llama.cpp OpenAI-compatible model API shape"
                )

                confidence = "weak"


            elif "llama.cpp" in title_body:

                reason = (
                    "llama.cpp title/body marker"
                )


        # ====================================================
        # 保存匹配
        # ====================================================

        if reason:

            item = {
                "framework": fw,
                "confidence": confidence,
                "reason": reason,
            }

            if note:

                item["note"] = note

            matches.append(
                item
            )


    return sorted(
        matches,
        key=lambda x: (
            x["confidence"] != "strong",
            x["framework"].casefold()
        )
    )


# ============================================================
# Banner
# ============================================================

def build_banner(
    status,
    server,
    ctype,
    frameworks,
    reasons
):

    lines = [
        (
            "HTTP/Unknown "
            f"{status if status is not None else 'No status line'}"
        )
    ]


    if server:

        lines.append(
            f"Server: {server}"
        )


    if ctype:

        lines.append(
            f"Content-Type: {ctype}"
        )


    if frameworks:

        lines.append(
            "LLM Framework: "
            + ", ".join(
                frameworks
            )
        )


    if reasons:

        lines.append(
            "LLM Framework Reason: "
            + "; ".join(
                reasons
            )
        )


    return "\n".join(
        lines
    )


def extract_llm_http_banner(e):
    """
    从一个 endpoint 提取有效 LLM HTTP/HTTPS Banner。
    """

    if not isinstance(
        e,
        dict
    ):
        return None


    scheme = lower(
        e.get("scheme")
        or "http"
    )


    if scheme not in (
        "http",
        "https"
    ):

        scheme = "http"


    status = e.get(
        "status_code"
    )

    server = (
        e.get("server")
        or ""
    )

    ctype = (
        e.get("content_type")
        or ""
    )

    body = (
        e.get("body_preview")
        or ""
    )

    sha = (
        e.get("body_sha256")
        or "No body_sha256"
    )

    title = (
        e.get("title")
        or ""
    )


    # 没有任何 HTTP 响应
    if (
        status is None
        and not server
        and not ctype
        and not body
        and not title
    ):

        return None


    # HTML Title
    if (
        not title
        and body
    ):

        m = re.search(
            r"<title[^>]*>(.*?)</title>",
            body,
            re.I | re.S
        )

        if m:

            title = (
                m.group(1)
                .strip()
            )


    # Framework 分类
    matches = classify_endpoint(
        e
    )


    frameworks = list(
        dict.fromkeys(

            m["framework"]

            for m in matches

            if m.get(
                "framework"
            )
        )
    )


    reasons = list(
        dict.fromkeys(

            m["reason"]

            for m in matches

            if m.get(
                "reason"
            )
        )
    )


    # 必须实际识别到 LLM Framework
    if not frameworks:
        return None


    return {

        "Scheme":
            scheme,

        "Status":
            status,

        "Server":
            server,

        "ContentType":
            ctype,

        "Banner":
            build_banner(
                status,
                server,
                ctype,
                frameworks,
                reasons
            ),

        "Body Title":
            title,

        "Html Body":
            body,

        "Body sha256":
            sha,

        # 内部使用
        "_frameworks":
            frameworks,

        "_reasons":
            reasons,
    }


# ============================================================
# 从新版 multiple LLM 输出提取资产
# ============================================================

def llm_banner_extract_integrated(
    input_file,
    log_every=10000
):

    all_data = {}


    # 用于同 IP + service 多 endpoint 合并
    service_state = {}


    records = 0

    modules_seen = 0

    modules_success = 0

    ports_seen = 0

    endpoints_seen = 0

    llm_endpoints = 0


    start = time.time()


    with open(
        input_file,
        "r",
        encoding="utf-8"
    ) as f:


        for line in f:


            line = line.strip()


            if not line:
                continue


            try:

                obj = json.loads(
                    line
                )

            except json.JSONDecodeError:
                continue


            # ==================================================
            # IP
            # ==================================================

            ip = obj.get(
                "ip"
            )


            if not ip:
                continue


            try:

                ip_index = int(
                    ipaddress.ip_address(
                        ip
                    )
                )

            except ValueError:
                continue


            # ==================================================
            # 新版 data.llmPORT
            # ==================================================

            for (
                module_name,
                module_port,
                module_data
            ) in iter_llm_modules(obj):


                modules_seen += 1


                # 只处理 module success
                if (
                    module_data.get("status")
                    != "success"
                ):
                    continue


                modules_success += 1


                result = (
                    module_data.get("result")
                    or {}
                )


                if not isinstance(
                    result,
                    dict
                ):
                    continue


                ports = (
                    result.get("ports")
                    or []
                )


                if not isinstance(
                    ports,
                    list
                ):
                    continue


                # ==============================================
                # result.ports[]
                # ==============================================

                for p in ports:


                    if not isinstance(
                        p,
                        dict
                    ):
                        continue


                    port = p.get(
                        "port"
                    )


                    # 新数据正常情况下 result.ports[].port 存在。
                    # 若缺失，则使用 module 名字 llmXXXX 中的端口。
                    if port is None:

                        port = (
                            module_port
                        )


                    try:

                        port = int(
                            port
                        )

                    except (
                        TypeError,
                        ValueError
                    ):
                        continue


                    ports_seen += 1


                    endpoints = (
                        p.get("endpoints")
                        or []
                    )


                    if not isinstance(
                        endpoints,
                        list
                    ):
                        continue


                    # ==========================================
                    # endpoints[]
                    # ==========================================

                    for endpoint in endpoints:


                        if not isinstance(
                            endpoint,
                            dict
                        ):
                            continue


                        endpoints_seen += 1


                        r = (
                            extract_llm_http_banner(
                                endpoint
                            )
                        )


                        if not r:
                            continue


                        llm_endpoints += 1


                        service = (
                            f'{r["Scheme"]}-{port}'
                        )


                        state_key = (
                            ip,
                            service
                        )


                        # ======================================
                        # 建立 IP
                        # ======================================

                        entry = (
                            all_data.setdefault(
                                ip,
                                {
                                    "IP Index":
                                        ip_index,

                                    "Services":
                                        {},

                                    "Timestamp":
                                        int(
                                            datetime.now()
                                            .timestamp()
                                            * 1000
                                        )
                                }
                            )
                        )


                        services = entry[
                            "Services"
                        ]


                        # ======================================
                        # 第一个有效 endpoint
                        # ======================================

                        if (
                            service
                            not in services
                        ):


                            services[
                                service
                            ] = {

                                k: v

                                for k, v in {

                                    "Banner":
                                        r["Banner"],

                                    "Body Title":
                                        r["Body Title"],

                                    "Html Body":
                                        r["Html Body"],

                                    "Body sha256":
                                        r["Body sha256"],

                                }.items()

                                if (
                                    v is not None
                                    and v != ""
                                )
                            }


                            service_state[
                                state_key
                            ] = {

                                "status":
                                    r["Status"],

                                "server":
                                    r["Server"],

                                "ctype":
                                    r["ContentType"],

                                "frameworks":
                                    r["_frameworks"],

                                "reasons":
                                    r["_reasons"],
                            }


                        # ======================================
                        # 同 service 后续有效 endpoint
                        # ======================================

                        else:


                            state = (
                                service_state[
                                    state_key
                                ]
                            )


                            state[
                                "frameworks"
                            ] = merge_unique(

                                state[
                                    "frameworks"
                                ],

                                r[
                                    "_frameworks"
                                ]
                            )


                            state[
                                "reasons"
                            ] = merge_unique(

                                state[
                                    "reasons"
                                ],

                                r[
                                    "_reasons"
                                ]
                            )


                            if (
                                not state["server"]
                                and r["Server"]
                            ):

                                state["server"] = (
                                    r["Server"]
                                )


                            if (
                                not state["ctype"]
                                and r["ContentType"]
                            ):

                                state["ctype"] = (
                                    r["ContentType"]
                                )


                            services[
                                service
                            ][
                                "Banner"
                            ] = build_banner(

                                state[
                                    "status"
                                ],

                                state[
                                    "server"
                                ],

                                state[
                                    "ctype"
                                ],

                                state[
                                    "frameworks"
                                ],

                                state[
                                    "reasons"
                                ]
                            )


            records += 1


            # ==================================================
            # 进度
            # ==================================================

            if (
                log_every
                and
                records % log_every == 0
            ):


                elapsed = (
                    time.time()
                    - start
                )


                print(

                    f"[llm banner] "

                    f"records={records}, "

                    f"modules={modules_seen}, "

                    f"success_modules={modules_success}, "

                    f"ports={ports_seen}, "

                    f"endpoints={endpoints_seen}, "

                    f"llm={llm_endpoints}, "

                    f"assets={len(all_data)}, "

                    f"rate="
                    f"{records / elapsed if elapsed else 0:.1f}/s"
                )


    elapsed = (
        time.time()
        - start
    )


    print(

        f"[done] "

        f"records={records}, "

        f"modules={modules_seen}, "

        f"success_modules={modules_success}, "

        f"ports={ports_seen}, "

        f"endpoints={endpoints_seen}, "

        f"llm={llm_endpoints}, "

        f"assets={len(all_data)}, "

        f"elapsed={elapsed:.2f}s"
    )


    return all_data


# ============================================================
# IoT Banner 提取 / 设备识别
# ============================================================

def _header_value(headers, name):
    """zgrab2 HTTP headers: {name: [value, ...]}"""

    if not isinstance(headers, dict):
        return ""

    for key, value in headers.items():

        if str(key).lower() != name.lower():
            continue

        if isinstance(value, list):
            return ", ".join(str(x) for x in value)

        return str(value or "")

    return ""


def _html_title(body):

    match = re.search(
        r"<title[^>]*>(.*?)</title>",
        str(body or ""),
        re.I | re.S
    )

    if not match:
        return ""

    return re.sub(
        r"\s+",
        " ",
        match.group(1)
    ).strip()[:200]


def _xml_tag(text, tag):
    """提取 ONVIF / XML 标签文本"""

    match = re.search(
        rf"<(?:\w+:)?{re.escape(tag)}[^>]*>(.*?)</(?:\w+:)?{re.escape(tag)}>",
        str(text or ""),
        re.I | re.S
    )

    if not match:
        return ""

    return re.sub(
        r"\s+",
        " ",
        match.group(1)
    ).strip()[:256]


def _walk_strings(obj, out=None, limit=300):

    if out is None:
        out = []

    if len(out) >= limit:
        return out

    if isinstance(obj, dict):

        for value in obj.values():
            _walk_strings(value, out, limit)

    elif isinstance(obj, list):

        for value in obj:
            _walk_strings(value, out, limit)

    elif isinstance(obj, str):

        if obj.strip():
            out.append(obj)

    return out


# ONVIF Device Service 响应特征：
# 只有返回 SOAP/XML 设备信息才算命中，
# 普通 404 / 登录页（Web 服务的默认响应）不算。
_ONVIF_BODY_MARKERS = (
    "getdeviceinformationresponse",
    "getcapabilitiesresponse",
    "getservicesresponse",
    "<manufacturer",
    "<tds:manufacturer",
    "<tt:manufacturer",
)


def _onvif_response_hit(body, content_type, vendor, model):
    """
    判断 onvif 模块的返回是否真的是 ONVIF 设备服务响应。
    """

    if str(vendor or "").strip() or str(model or "").strip():
        return True

    text = str(body or "").strip().lower()

    if not text:
        return False

    for marker in _ONVIF_BODY_MARKERS:

        if marker in text:
            return True

    ctype = str(content_type or "").lower()

    if (
        ("soap+xml" in ctype or "text/xml" in ctype)
        and "<envelope" in text
    ):
        return True

    return False


def extract_iot_service_fields(service_proto, result):
    """
    把单个 IoT module 的 result 归一化为 banner service 字段。
    """

    if not isinstance(result, dict):
        return None

    proto = lower(service_proto)

    out = {}

    # ------------------------------------------------------
    # HTTP / HTTPS / ONVIF / 个人机 LLM 服务
    # ------------------------------------------------------
    if proto in ("http", "https", "onvif", "lmstudio", "koboldcpp"):

        response = result.get("response") or {}

        if not isinstance(response, dict):
            response = {}

        status = str(response.get("status_line") or "")
        headers = response.get("headers") or {}
        server = _header_value(headers, "server")
        ctype = _header_value(headers, "content-type")
        auth = _header_value(headers, "www-authenticate")
        body = response.get("body") or ""
        title = _html_title(body)
        sha = response.get("body_sha256")

        lines = [f"HTTP {status}".strip()]

        if server:
            lines.append(f"Server: {server}")

        if ctype:
            lines.append(f"Content-Type: {ctype}")

        if auth:
            lines.append(f"WWW-Authenticate: {auth}")

        if title:
            lines.append(f"Title: {title}")

        out["Banner"] = "\n".join(lines)

        if server:
            out["Server"] = server

        if title:
            out["Body Title"] = title

        if body:
            out["Html Body"] = body[:8192]

        if sha:
            out["Body sha256"] = str(sha)

        # LM Studio / KoboldCpp：只有真的拿到对应 API 响应才算 LLM 框架，
        # 普通 404 / nginx 首页不算（与 onvif 同样的误报防护）。
        if proto == "lmstudio":

            text = str(body or "").strip()

            if text.startswith("{") and '"data"' in text:
                out["LLM Framework"] = "LM Studio"
                out["LLM Framework Reason"] = (
                    "LM Studio /api/v0/models response"
                )

        elif proto == "koboldcpp":

            text = str(body or "").strip()

            if "kobold" in text.lower() and '"version"' in text:
                out["LLM Framework"] = "KoboldCpp"
                out["LLM Framework Reason"] = (
                    "KoboldCpp /api/extra/version response"
                )

        if proto == "onvif":

            manufacturer = _xml_tag(body, "Manufacturer")
            model = _xml_tag(body, "Model")
            serial = _xml_tag(body, "SerialNumber")
            firmware = _xml_tag(body, "FirmwareVersion")

            # 只有真的返回 ONVIF 设备信息才算命中，
            # 避免把 onvif 探测拿到的 404 / 登录页当成摄像头
            if _onvif_response_hit(body, ctype, manufacturer, model):

                out["ONVIF"] = True

                # ONVIF 识别结果写进 Banner（DB 只存 Banner）
                onvif_lines = ["ONVIF: true"]

                if manufacturer:
                    out["Vendor"] = manufacturer
                    onvif_lines.append(f"Vendor: {manufacturer}")

                if model:
                    out["Model"] = model
                    onvif_lines.append(f"Model: {model}")

                if serial:
                    out["Serial Number"] = serial
                    onvif_lines.append(f"Serial Number: {serial}")

                if firmware:
                    out["Firmware"] = firmware
                    onvif_lines.append(f"Firmware: {firmware}")

                out["Banner"] = (
                    out["Banner"] + "\n" + "\n".join(onvif_lines)
                )

        return out

    # ------------------------------------------------------
    # SSH
    # ------------------------------------------------------
    if proto == "ssh":

        server_id = result.get("server_id") or {}

        if not isinstance(server_id, dict):
            server_id = {}

        raw = (
            server_id.get("raw")
            or result.get("banner")
            or ""
        )

        comment = server_id.get("comment") or ""

        lines = [f"SSH Banner: {raw}"]

        # SSH Software 就是从 raw 里解析出来的，Banner 已包含原文；
        # Comment 单列一行。两者都不再单独存字段（DB 只存 Banner）
        if comment:
            lines.append(f"Comment: {comment}")

        out["Banner"] = "\n".join(lines)

        return out

    # ------------------------------------------------------
    # MQTT
    # ------------------------------------------------------
    if proto in ("mqtt", "mqtts"):

        response = result.get("response") or ""
        code = result.get("connect_return_code")

        lines = [
            f"MQTT CONNACK: return_code={code}"
        ]

        if response:
            lines.append(str(response)[:1024])

        if proto == "mqtts":
            lines.append("TLS: enabled")

        out["Banner"] = "\n".join(lines)
        out["MQTT Return Code"] = str(code)

        return out

    # ------------------------------------------------------
    # FTP / Telnet / RTSP / Dahua SDK / OPC UA / banner
    # ------------------------------------------------------
    if proto in ("ftp", "telnet", "rtsp", "dahua", "opcua"):

        banner = result.get("banner") or ""

        if isinstance(banner, str):
            banner = banner.strip()

        if banner:

            out["Banner"] = f"{proto.upper()} Banner:\n{banner}"
            out["Raw Banner"] = banner[:2048]

            # 返回内容不是标准 RTSP 响应时，保留原文并标注
            if proto == "rtsp" and "RTSP/" not in banner.upper():
                out["Banner"] = (
                    f"RTSP Banner (no RTSP/ status line):\n{banner}"
                )

        else:

            out["Banner"] = f"{proto.upper()} service responded"

        return out

    # ------------------------------------------------------
    # Modbus TCP
    # ------------------------------------------------------
    if proto == "modbus":

        lines = ["Modbus/TCP response"]

        for key in ("unit_id", "function_code", "exception_type"):
            if result.get(key) is not None:
                lines.append(f"{key}: {result.get(key)}")

        exception = result.get("exception_response") or {}

        if isinstance(exception, dict) and exception:
            lines.append(
                "Exception: "
                + ", ".join(
                    f"{k}={v}"
                    for k, v in exception.items()
                )
            )

        out["Banner"] = "\n".join(lines)
        out["Modbus Unit ID"] = str(result.get("unit_id") or "")

        return out

    # ------------------------------------------------------
    # EtherNet/IP
    # ------------------------------------------------------
    if proto == "enip":

        vendor = result.get("vendor") or ""
        device_type = result.get("device_type") or ""
        product = result.get("product_name") or ""
        revision = result.get("revision") or ""
        serial = result.get("serial") or ""

        lines = [
            "EtherNet/IP Identity",
            f"Vendor: {vendor}",
            f"Device Type: {device_type}",
            f"Product: {product}",
            f"Revision: {revision}",
            f"Serial: {serial}",
        ]

        out["Banner"] = "\n".join(lines)
        out["Device Type"] = device_type

        if vendor:
            out["Vendor"] = vendor

        if product:
            out["Model"] = product

        if revision:
            out["Firmware"] = revision

        if serial:
            out["Serial Number"] = serial

        return out

    # ------------------------------------------------------
    # TLS 证书
    # ------------------------------------------------------
    if proto == "tls":

        strings = _walk_strings(result)

        interesting = []

        for text in strings:

            if re.search(
                r"(CN=|O=|OU=|subject|issuer|certificate)",
                text,
                re.I
            ):
                interesting.append(text)

        banner = "TLS Certificate:\n" + "\n".join(
            interesting[:20]
        )

        # 证书只存 TLS Banner 字段（DB_asset 直接读这个字段），
        # Banner 只保留短描述，避免两份重复内容
        out["Banner"] = "TLS handshake OK"

        if interesting:
            out["TLS Banner"] = banner[:2048]

        return out

    # ------------------------------------------------------
    # SNMP
    # ------------------------------------------------------
    if proto == "snmp":

        fields = result.get("fields") or {}

        if not isinstance(fields, dict):
            fields = {}

        descr = str(
            fields.get("sys_descr")
            or result.get("banner")
            or ""
        ).strip()

        # prober 的 banner 可能已经是 "SNMP sysDescr: xxx" 整串
        if descr.lower().startswith("snmp sysdescr:"):
            descr = descr.split(":", 1)[1].strip()

        # "(no sysDescr)" 这类占位串不是有效的内容，按空处理
        if _is_placeholder(descr):
            descr = ""

        community = fields.get("community")

        # 响应内容结构化拆分（DB 只存 Banner）
        lines = [
            f"SNMP sysDescr: {descr}"
            if descr
            else "SNMP response (no sysDescr)"
        ]

        if descr:
            out["SNMP sysDescr"] = str(descr)

        if community:
            lines.append(f"SNMP Community: {community}")
            out["SNMP Community"] = str(community)

        out["Banner"] = "\n".join(lines)

        return out

    # ------------------------------------------------------
    # SSDP / UPnP
    # ------------------------------------------------------
    if proto == "ssdp":

        fields = result.get("fields") or {}

        if not isinstance(fields, dict):
            fields = {}

        # 响应内容结构化拆分（DB 只存 Banner）
        lines = []

        for key, label in (
            ("server", "Server"),
            ("st", "ST"),
            ("usn", "USN"),
            ("location", "Location"),
        ):

            if not fields.get(key):
                continue

            lines.append(f"{label}: {fields[key]}")
            out[f"SSDP {label}"] = str(fields[key])

        if lines:
            out["Banner"] = "SSDP response\n" + "\n".join(lines)
        else:
            out["Banner"] = (
                result.get("banner")
                or "SSDP/UPnP device responded"
            )

        return out

    # ------------------------------------------------------
    # mDNS
    # ------------------------------------------------------
    if proto == "mdns":

        fields = result.get("fields") or {}

        if not isinstance(fields, dict):
            fields = {}

        services = fields.get("services") or []

        out["Banner"] = (
            result.get("banner")
            or "mDNS service responded"
        )

        if services:
            out["mDNS Services"] = ", ".join(services)[:1024]

        return out

    # ------------------------------------------------------
    # CoAP
    # ------------------------------------------------------
    if proto == "coap":

        fields = result.get("fields") or {}

        if not isinstance(fields, dict):
            fields = {}

        payload = str(fields.get("payload") or "")

        if payload:

            out["Banner"] = (
                f"CoAP response code={fields.get('code')}\n"
                f"CoAP Payload: {payload[:1024]}"
            )
            out["CoAP Payload"] = payload[:2048]

        else:

            out["Banner"] = (
                result.get("banner")
                or f"CoAP code={fields.get('code')}"
            )

        return out

    # ------------------------------------------------------
    # BACnet/IP
    # ------------------------------------------------------
    if proto == "bacnet":

        fields = result.get("fields") or {}

        if not isinstance(fields, dict):
            fields = {}

        out["Banner"] = (
            result.get("banner")
            or "BACnet/IP device responded"
        )

        if fields.get("vendor_id") is not None:
            out["BACnet Vendor ID"] = str(fields["vendor_id"])

        if fields.get("device_object_id") is not None:
            out["BACnet Device Object ID"] = str(
                fields["device_object_id"]
            )

        return out

    # ------------------------------------------------------
    # 其他：保留原始字符串
    # ------------------------------------------------------
    strings = _walk_strings(result)

    if not strings:
        return None

    out["Banner"] = "\n".join(strings)[:2048]

    return out


def _merge_iot_service_fields(existing, new):

    if not new:
        return

    old_banner = existing.get("Banner") or ""
    new_banner = new.get("Banner") or ""

    # 真实 HTTP 响应优先保留，
    # 避免 "TLS handshake OK" / "xxx open (no fingerprint response)" 之类
    # 的占位 Banner 覆盖同端口的 HTTP Banner
    old_http = old_banner.startswith("HTTP")
    new_http = new_banner.startswith("HTTP")

    if new_banner and (
        not old_banner
        or (new_http and not old_http)
        or (
            old_http == new_http
            and len(new_banner) > len(old_banner)
        )
    ):
        existing["Banner"] = new_banner

    for key, value in new.items():

        if key == "Banner":
            continue

        if value in (None, "", [], {}):
            continue

        if key not in existing or existing.get(key) in (None, "", [], {}):
            existing[key] = value


# 真实响应里能直接作为 IoT 指纹的字段
# 注意：SSH Software / FTP 之类的通用服务字段不算，
# 只有设备专有的结构化字段（ONVIF、SSDP、mDNS、CoAP、SNMP、厂商/型号/固件）才算。
IOT_FINGERPRINT_SERVICE_FIELDS = (
    "Vendor",
    "Model",
    "Firmware",
    "SSDP Server",
    "mDNS Services",
    "CoAP Payload",
    "SNMP sysDescr",
)


def iot_service_reasons(service_name, service):
    """
    从单个服务的真实响应里提取 IoT 指纹证据。

    只用端口开放推断出来的协议 / 设备类型不算证据。
    """

    reasons = []

    if not isinstance(service, dict):
        return reasons

    if service.get("Port Only"):
        return reasons

    proto = str(service_name).rpartition("-")[0]

    # ONVIF 需要复核：老数据里 404 页面也被标了 ONVIF=True
    onvif_hit = False

    if service.get("ONVIF"):

        onvif_hit = _onvif_response_hit(
            service.get("Html Body"),
            service.get("ContentType") or "",
            service.get("Vendor"),
            service.get("Model"),
        )

        if onvif_hit:
            reasons.append("onvif")

    for key in IOT_FINGERPRINT_SERVICE_FIELDS:

        value = str(service.get(key) or "").strip()

        # 占位值（"(no sysDescr)" 等）不是证据
        if value and not _is_placeholder(_strip_label(value, key)):
            reasons.append(f"{key.lower()}: {value[:80]}")

    if proto in IOT_STRONG_PROTOCOLS:

        # 强协议必须拿到该协议的真实响应才算证据，
        # 否则（如 554 端口回的是 HTTP 400/503、OPC UA 无 ACKF、
        # mDNS 无任何服务记录）会被反代/占位响应刷出大量误报。
        if _protocol_response_is_real(proto, service, onvif_hit):
            reasons.append(f"protocol: {proto}")

    return reasons


def _protocol_response_is_real(proto, service, onvif_hit=False):
    """
    判断某个强协议的响应是否为该协议的真实响应。

    返回 False 时不计入证据，也不会留下 "protocol: xxx" 的 Reason。
    """

    banner = str(service.get("Banner") or "")
    low = banner.lower()

    if proto == "onvif":
        return bool(onvif_hit)

    if proto == "rtsp":
        # 必须有 RTSP 状态行，例如 "RTSP/1.0 200 OK"
        return "rtsp/" in low

    if proto == "opcua":
        # OPC UA Hello 的响应是 ACKF 报文
        return "ackf" in low

    if proto in ("mqtt", "mqtts"):
        return "connack" in low

    if proto == "mdns":
        # 必须解析出至少一个服务名
        if service.get("mDNS Services"):
            return True

        return "no service" not in low and "services:" in low

    if proto == "coap":
        return "payload=" in low or "coap payload:" in low

    if proto == "ssdp":
        return "ssdp response" in low or "server:" in low or "usn:" in low

    if proto == "snmp":
        # 拿到 sysDescr 才算完整响应；只有 community 应答也算真实 SNMP 服务
        if "no sysdescr" not in low:
            return True

        return bool(str(service.get("SNMP Community") or "").strip())

    # dnp3 / modbus / enip / bacnet 等：模块成功即视为拿到报文
    return True


def iot_fingerprint_reasons(services):
    """
    汇总一个 IP 下所有服务的 IoT 指纹证据。

    "IoT Device Reason" 为空就说明这条记录只是端口开着。
    """

    reasons = []

    for service_name, service in (services or {}).items():

        for reason in iot_service_reasons(service_name, service):

            if reason not in reasons:
                reasons.append(reason)

    # 去重并保序，避免 Reason 过长
    return reasons[:10]


EVIDENCE_LINE_PREFIX = (
    "IoT Device:",
    "IoT Device Reason:",
)

# 证据已写在服务 Banner 内，这些节点级字段不再保留
LEGACY_NODE_FIELDS = (
    "IoT",
    "Device Type",
    "Vendor",
    "IoT Device",
    "IoT Device Reason",
    "IoT Fingerprint",
    "Scan Time",
    "First Seen",
    "Last Seen",
    "IP First Seen",
)


def strip_legacy_node_fields(node):
    """
    删除节点级冗余字段（证据只在 Banner 里保留一份）。
    """

    if not isinstance(node, dict):
        return False

    changed = False

    for key in LEGACY_NODE_FIELDS:

        if key in node:
            node.pop(key, None)
            changed = True

    return changed


def strip_evidence_lines(text):
    """
    去掉 Banner 里的证据行，避免二次识别时把
    "IoT Device: 路由器 (D-Link)" 里的厂商名当成指纹。
    """

    if not isinstance(text, str) or not text:
        return ""

    kept = [
        line
        for line in text.splitlines()
        if not line.strip().startswith(EVIDENCE_LINE_PREFIX)
    ]

    return "\n".join(kept)


def _norm_newlines(text):
    """统一换行符，便于比较与去重。"""

    return str(text or "").replace("\r\n", "\n").replace("\r", "\n")


def _strip_cert_block(banner):
    """
    从 Banner 里摘出 "TLS Certificate:" 段。

    证书只保存在 "TLS Banner" 字段（DB_asset 直接读该字段），
    Banner 里保留短描述即可，避免同一份证书存两遍。

    返回 (去掉证书段的 Banner, 证书段文本)。
    """

    lines = _norm_newlines(banner).splitlines()

    kept = []
    cert_lines = []
    in_cert = False

    for line in lines:

        stripped = line.strip()

        if stripped.startswith("TLS Certificate"):

            in_cert = True
            cert_lines.append(line)
            continue

        if in_cert:

            if stripped.startswith(EVIDENCE_LINE_PREFIX):

                in_cert = False
                kept.append(line)
                continue

            cert_lines.append(line)
            continue

        kept.append(line)

    return "\n".join(kept).rstrip(), "\n".join(cert_lines).rstrip()


def insert_content_lines(banner, extra):
    """
    把返回内容插到证据行之前，保持 "返回信息 + 证据" 的顺序。
    """

    banner = str(banner or "")
    extra = str(extra or "").strip()

    if not extra:
        return banner

    if not banner:
        return extra

    lines = banner.splitlines()
    index = len(lines)

    for i, line in enumerate(lines):

        if line.strip().startswith(EVIDENCE_LINE_PREFIX):
            index = i
            break

    head = lines[:index]
    tail = lines[index:]

    return "\n".join(head + extra.splitlines() + tail)


def _strip_label(value, label):
    """
    去掉字段值里重复的 "label:" 前缀。
    老数据里 SNMP sysDescr 存过 "SNMP sysDescr: xxx" 这种整串。
    """

    text = str(value or "").strip()

    if text.lower().startswith(label.lower() + ":"):
        text = text.split(":", 1)[1].strip()

    return text


# 探针在没有拿到真实内容时会写入这些占位串，不能当作指纹证据
PLACEHOLDER_VALUES = {
    "",
    "-",
    "n/a",
    "na",
    "none",
    "null",
    "unknown",
    "(no sysdescr)",
    "no sysdescr",
    "(no response)",
    "no response",
}


def _is_placeholder(value):
    """占位值（如 "(no sysDescr)"）返回 True。"""

    return str(value or "").strip().lower() in PLACEHOLDER_VALUES


def structured_response_lines(service):
    """
    SNMP / SSDP 的响应部分按结构化字段拆成多行：
        SNMP sysDescr: ...
        SNMP Community: ...
        SSDP response
        Server: ...
        ST: ...
        USN: ...
        Location: ...

    没有对应字段时返回空列表（保持原 Banner 不变）。
    """

    if not isinstance(service, dict):
        return []

    # ---- SNMP ----
    descr = _strip_label(service.get("SNMP sysDescr"), "SNMP sysDescr")
    community = _strip_label(service.get("SNMP Community"), "SNMP Community")

    if descr or community:

        lines = [
            f"SNMP sysDescr: {descr}"
            if descr
            else "SNMP response (no sysDescr)"
        ]

        if community:
            lines.append(f"SNMP Community: {community}")

        return lines

    # ---- SSDP ----
    ssdp = []

    for field, label in (
        ("SSDP Server", "Server"),
        ("SSDP ST", "ST"),
        ("SSDP USN", "USN"),
        ("SSDP Location", "Location"),
    ):

        value = _strip_label(service.get(field), label)

        if value:
            ssdp.append(f"{label}: {value}")

    if ssdp:
        return ["SSDP response"] + ssdp

    return []


def normalize_service_content(service):
    """
    把结构化字段回填进 Banner，并统一字段名。

    背景：DB_asset 只存 Banner 文本，所以 CoAP payload、Raw Banner、
    TLS 证书、ONVIF 识别结果都必须出现在 Banner 里；同时 TLS 证书
    使用 DB_asset 认识的字段名 "TLS Banner"。

    内容插在证据行之前，保持 "返回信息 + 证据" 的顺序。
    幂等，可重复执行。返回是否有改动。
    """

    if not isinstance(service, dict):
        return False

    changed = False

    banner = _norm_newlines(service.get("Banner"))

    if banner != str(service.get("Banner") or ""):
        changed = True

    # ---- TLS 证书：只存 TLS Banner 字段，Banner 里不留全文 ----
    cert = str(
        service.get("TLS Banner")
        or service.get("TLS")
        or ""
    ).strip()

    if "TLS" in service and "TLS Banner" not in service:
        service.pop("TLS", None)
        changed = True

    banner, banner_cert = _strip_cert_block(banner)

    if banner_cert:
        changed = True

        if not cert:
            cert = banner_cert

    if cert:

        if not cert.startswith("TLS Certificate"):
            cert = "TLS Certificate:\n" + cert

        if service.get("TLS Banner") != cert[:2048]:
            service["TLS Banner"] = cert[:2048]
            changed = True

        if not banner.strip():
            banner = "TLS handshake OK"
            changed = True

    # ---- Raw Banner ----
    raw = _norm_newlines(service.get("Raw Banner")).strip()

    if raw:

        if raw not in banner:
            banner = insert_content_lines(banner, raw)
            changed = True

        elif banner.count(raw) > 1:

            # 历史迁移重复追加过，只保留第一份
            first = banner.find(raw)
            tail = banner[first + len(raw):].replace(raw, "")
            banner = (banner[:first + len(raw)] + tail).rstrip()
            changed = True

    # ---- CoAP payload ----
    payload = str(service.get("CoAP Payload") or "").strip()

    if payload and payload not in banner:
        banner = insert_content_lines(
            banner,
            f"CoAP Payload: {payload[:1024]}"
        )
        changed = True

    # ---- SNMP / SSDP：按结构化字段重建响应部分（保留证据行）----
    structured = structured_response_lines(service)

    if structured:

        evidence = [
            line
            for line in banner.splitlines()
            if line.strip().startswith(EVIDENCE_LINE_PREFIX)
        ]

        rebuilt = "\n".join(structured + evidence)

        if rebuilt != banner:
            banner = rebuilt
            changed = True

    # ---- ONVIF 识别结果 ----
    if service.get("ONVIF") and "ONVIF:" not in banner:

        onvif_lines = ["ONVIF: true"]

        for key in ("Vendor", "Model", "Serial Number", "Firmware"):
            value = str(service.get(key) or "").strip()
            if value:
                onvif_lines.append(f"{key}: {value}")

        banner = insert_content_lines(banner, "\n".join(onvif_lines))
        changed = True

    if banner != str(service.get("Banner") or ""):
        service["Banner"] = banner

    # 老数据里 SNMP 文本/证据带过双重前缀，顺手修正
    fixed = (
        str(service.get("Banner") or "")
        .replace("snmp sysdescr: SNMP sysDescr: ", "snmp sysdescr: ")
        .replace("SNMP sysDescr: SNMP sysDescr: ", "SNMP sysDescr: ")
    )

    if fixed != str(service.get("Banner") or ""):
        service["Banner"] = fixed
        changed = True

    # 保证结构始终是「返回信息 + 证据行」
    lines = str(service.get("Banner") or "").splitlines()

    if lines:

        content = [
            line for line in lines
            if not line.strip().startswith(EVIDENCE_LINE_PREFIX)
        ]

        evidence = [
            line for line in lines
            if line.strip().startswith(EVIDENCE_LINE_PREFIX)
        ]

        ordered = "\n".join(content + evidence)

        if ordered != str(service.get("Banner") or ""):
            service["Banner"] = ordered
            changed = True

    # ---- SSH 冗余字段（内容已在 Banner 里）----
    for key in ("SSH Software", "SSH Comment"):
        if key in service:
            service.pop(key, None)
            changed = True

    return changed


def _append_evidence_lines(service, label, reason):
    """
    把 IoT Device / IoT Device Reason 追加到服务 Banner 末尾，
    与 LLM 侧 Banner 里的 "LLM Framework: ..." 行保持对称。
    """

    if not isinstance(service, dict):
        return False

    banner = str(service.get("Banner") or "")

    if "IoT Device:" in banner:
        return False

    lines = []

    if label:
        lines.append(f"IoT Device: {label}")

    if reason:
        lines.append(f"IoT Device Reason: {reason}")

    if not lines:
        return False

    service["Banner"] = (
        (banner + "\n") if banner else ""
    ) + "\n".join(lines)

    return True


def attach_iot_evidence_to_banner(
    node,
    label=None,
    node_reason=None,
    evidence_service=None,
    refresh=False
):
    """
    把证据行写进「对应的服务」的 Banner：

        HTTP 200 OK
        Title: D-LINK
        IoT Device: 路由器 (D-Link)
        IoT Device Reason: protocol: mqtt

    每个有指纹的服务写自己的证据；命中厂商正则的那个服务
    补写完整证据（含 signature），其余情况回退到有真实响应的服务。

    refresh=True 时先清掉历史遗留的证据行，重新按当前规则写一遍
    （用于修掉早期版本挂错位置的证据行）。
    """

    if not isinstance(node, dict):
        return False

    services = node.get("Services")

    if not isinstance(services, dict) or not services:
        return False

    changed = False
    attached = 0

    if refresh:

        # 重新识别模式下先清掉所有历史证据行，
        # 再按当前规则重写；识别不出证据的记录会被过滤掉。
        for service in services.values():

            if not isinstance(service, dict):
                continue

            banner = str(service.get("Banner") or "")
            cleaned = strip_evidence_lines(banner)

            if cleaned != banner:
                service["Banner"] = cleaned
                changed = True

    label = str(
        label if label is not None else node.get("IoT Device") or ""
    ).strip()

    node_reason = str(
        node_reason
        if node_reason is not None
        else node.get("IoT Device Reason") or ""
    ).strip()

    if not label and not node_reason:
        return changed

    for service_name, service in services.items():

        reasons = iot_service_reasons(service_name, service)

        if not reasons:
            continue

        if _append_evidence_lines(
            service,
            label,
            "; ".join(list(dict.fromkeys(reasons)))
        ):
            changed = True
            attached += 1

    # 厂商正则命中的那个服务，补写完整证据（含 signature）
    evidence_target = services.get(str(evidence_service or ""))

    if isinstance(evidence_target, dict) and node_reason:

        if _append_evidence_lines(evidence_target, label, node_reason):
            changed = True
            attached += 1

    if attached or not node_reason:
        return changed

    # 服务级没有证据（厂商正则命中 blob 的情况）：写进有真实响应的服务
    candidates = [
        (len(str(service.get("Banner") or "")), service)
        for service in services.values()
        if isinstance(service, dict) and not service.get("Port Only")
    ]

    if not candidates:

        candidates = [
            (len(str(service.get("Banner") or "")), service)
            for service in services.values()
            if isinstance(service, dict)
        ]

    if candidates:

        _, service = max(candidates, key=lambda item: item[0])

        if _append_evidence_lines(service, label, node_reason):
            changed = True

    return changed


def identify_iot_device(services):
    """
    基于端口、协议与 banner 内容识别设备类型 / 厂商 / 型号。

    同时输出与 LLM 资产对称的证据字段：
        IoT Device         设备标签，例如 "摄像头 (Hikvision)"
        IoT Device Reason  真实指纹证据，例如 "signature: hikvision; protocol: onvif"
    没有真实指纹时两者为空字符串。
    """

    service_blobs = {}
    protocols = set()
    ports = set()

    for service_name, service in (services or {}).items():

        if not isinstance(service, dict):
            continue

        # 端口命中但没有指纹响应时，既不能把协议名当品牌证据，
        # 也不能用它推断设备类型（否则占位端口会把 CoAP 网关误判成摄像头）
        if service.get("Port Only"):
            service_blobs[service_name] = ""
            continue

        proto, _, port_text = str(service_name).rpartition("-")

        try:
            ports.add(int(port_text))
        except ValueError:
            pass

        if proto:
            protocols.add(proto)

        blob_parts = []

        # 指纹匹配只用「协议/头部/结构化字段」，不用网页正文：
        # HTTP 的 Raw Banner 就是完整响应（含 HTML），随便一段文字里出现
        # "d-link"、"alexa" 就会把 VPS 误判成路由器 / 智能家居。
        fingerprint_fields = [
            "Banner",
            "Body Title",
            "Server",
            "Vendor",
            "Model",
            "Firmware",
            "SSH Software",
            "SSH Comment",
            "SNMP sysDescr",
            "SSDP Server",
            "SSDP USN",
            "SSDP ST",
            "mDNS Services",
            "CoAP Payload",
        ]

        if proto not in ("http", "https"):
            # RTSP / FTP / SSH / Modbus 等协议的原始报文不含 HTML，可以参与匹配
            fingerprint_fields.append("Raw Banner")

        for key in fingerprint_fields:

            value = service.get(key)

            if isinstance(value, str) and value:

                # 去掉之前写入的证据行，避免 "IoT Device: 路由器 (D-Link)"
                # 里的厂商名被当成指纹再次命中
                blob_parts.append(strip_evidence_lines(value))

        if service.get("ONVIF"):
            protocols.add("onvif")

        service_blobs[service_name] = "\n".join(blob_parts)

    blob = "\n".join(
        text
        for text in service_blobs.values()
        if text
    )

    evidence = []

    # 与 LLM 的 "LLM Framework Reason" 对称的 IoT 证据
    device_reasons = []

    vendor = ""
    vendor_cn = ""
    device_type = ""
    vendor_service = ""

    for rule_vendor, rule_cn, rule_type, patterns in IOT_VENDOR_RULES:

        matched_service = ""
        matched_pattern = ""

        for service_name, service_blob in service_blobs.items():

            if not service_blob:
                continue

            for pattern in patterns:

                if re.search(pattern, service_blob, re.I):

                    matched_service = service_name
                    matched_pattern = pattern

                    break

            if matched_service:
                break

        if matched_service:

            vendor = rule_vendor
            vendor_cn = rule_cn
            device_type = rule_type
            vendor_service = matched_service

            evidence.append(f"signature: {matched_pattern}")
            device_reasons.append(f"signature: {matched_pattern}")

            break

    # 协议 / 端口回退判定
    if not device_type:

        if (
            "onvif" in protocols
            or "rtsp" in protocols
            or 554 in ports
        ):
            device_type = "摄像头"

        elif (
            protocols & {"modbus", "enip", "dnp3", "opcua"}
            or ports & {502, 44818, 2404, 4840}
        ):
            device_type = "工控设备"

        elif "bacnet" in protocols or 47808 in ports:
            device_type = "楼宇自控"

        elif protocols & {"ssdp", "mdns"}:
            device_type = "智能家居"

        elif (
            protocols & {"mqtt", "mqtts", "coap"}
            or ports & {1883, 8883, 5683}
        ):
            device_type = "物联网网关"

        elif ports & PERSONAL_MACHINE_PORTS:
            device_type = "个人机"

        elif protocols & {"ssh", "ftp", "telnet"}:
            device_type = "网络设备"

        else:
            device_type = "物联网设备"

    # 端口命中但无指纹时，使用端口默认设备类型
    if device_type == "物联网设备":

        for service in services.values():

            if not isinstance(service, dict):
                continue

            hint = service.get("Device Hint")

            if hint:
                device_type = str(hint)
                break

    # 从 service 显式字段补全厂商 / 型号 / 固件
    model = ""
    firmware = ""

    if not vendor:

        for service_name, service in services.items():

            if (
                isinstance(service, dict)
                and not service.get("Port Only")
                and service.get("Vendor")
            ):
                vendor = str(service["Vendor"]).strip()
                vendor_service = service_name
                break

    def take_from(name):

        nonlocal model, firmware

        service = services.get(name) or {}

        if not isinstance(service, dict):
            return

        if not model and service.get("Model"):
            model = str(service["Model"]).strip()

        if not firmware and service.get("Firmware"):
            firmware = str(service["Firmware"]).strip()

    if vendor_service:
        take_from(vendor_service)

    if not model or not firmware:

        for name in service_blobs:

            take_from(name)

            if model and firmware:
                break

    search_blob = service_blobs.get(vendor_service) or blob

    # 型号正则回退
    if not model:

        for pattern in (
            r"\bDS-[0-9A-Z]{3,}[-0-9A-Z]*",
            r"\bDH-[0-9A-Z]{3,}[-0-9A-Z]*",
            r"\bAXIS [0-9A-Z][0-9A-Z-]{2,}",
            r"\bIPC[0-9A-Z]{2,}",
            r"\bNVR[0-9A-Z]{2,}",
        ):

            match = re.search(pattern, search_blob, re.I)

            if match:
                model = match.group(0).upper()
                evidence.append(f"model: {model}")
                break

    if not firmware:

        match = re.search(
            r"(?:firmware|version)[^0-9a-z]{0,8}"
            r"([0-9]+(?:\.[0-9]+){1,4})",
            search_blob,
            re.I
        )

        if match:
            firmware = match.group(1)
            evidence.append(f"firmware: {firmware}")

    if not firmware:

        match = re.search(
            r"\b(?:lmstudio|koboldcpp|ollama)[/ ]v?"
            r"([0-9]+(?:\.[0-9]+){1,4})",
            search_blob,
            re.I
        )

        if match:
            firmware = match.group(1)
            evidence.append(f"firmware: {firmware}")

    if not firmware:

        match = re.search(
            r"\bV([0-9]+(?:\.[0-9]+){1,3})\b",
            search_blob,
            re.I
        )

        if match:
            firmware = match.group(1)
            evidence.append(f"firmware: {firmware}")

    # 置信度
    has_structured = any(
        (
            service.get("ONVIF")
            or service.get("Model")
            or service_name.startswith(("enip-", "snmp-"))
        )
        and not service.get("Port Only")
        for service_name, service in services.items()
        if isinstance(service, dict)
    )

    if has_structured or (vendor and model):
        confidence = "high"

    elif vendor:
        confidence = "medium"

    elif device_type != "物联网设备":
        confidence = "medium"

    else:
        confidence = "low"

    if any(
        isinstance(service, dict) and service.get("Port Only")
        for service in services.values()
    ) and not blob.strip():
        confidence = "low"

    evidence.extend(
        [
            f"protocol: {p}"
            for p in sorted(protocols)
        ]
    )

    evidence.extend(
        [
            f"port: {p}"
            for p in sorted(ports)
        ]
    )

    # 真实指纹证据（不含仅端口开放的推断）
    for reason in iot_fingerprint_reasons(services):

        if reason not in device_reasons:
            device_reasons.append(reason)

    device_reasons = device_reasons[:10]

    if device_reasons:

        iot_device = (
            f"{device_type} ({vendor})"
            if vendor
            else device_type
        )

    else:

        # 没有任何真实指纹：不写证据字段，后续会被过滤掉
        iot_device = ""

    return {
        "Device Type": device_type,
        "Vendor": vendor,
        "Vendor CN": vendor_cn,
        "Model": model,
        "Firmware": firmware,
        "Confidence": confidence,
        "IoT Device": iot_device,
        "IoT Device Reason": "; ".join(device_reasons),
        "Evidence Service": vendor_service,
        "Evidence": evidence[:30],
        "Ports": sorted(ports),
        "Protocols": sorted(protocols),
    }


def _iter_iot_port_file(port_file):

    if not port_file or not os.path.exists(port_file):
        return

    with open(
        port_file,
        "r",
        encoding="utf-8",
        errors="ignore"
    ) as f:

        for line in f:

            line = line.strip()

            if not line:
                continue

            parts = [
                x.strip()
                for x in line.split(",")
            ]

            if len(parts) < 2:
                continue

            ip = parts[0]

            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue

            port_fields = [p for p in parts[1:] if p]

            if not port_fields:
                continue

            try:
                port = int(port_fields[-1])
            except (TypeError, ValueError):
                continue

            yield ip, port

def iot_banner_extract_integrated(
    service_file,
    port_file=None,
    log_every=10000
):

    all_data = {}

    records = 0
    modules_seen = 0
    modules_success = 0
    services_seen = 0

    start = time.time()

    with open(
        service_file,
        "r",
        encoding="utf-8",
        errors="ignore"
    ) as f:

        for line in f:

            line = line.strip()

            if not line:
                continue

            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            ip = obj.get("ip")

            if not ip:
                continue

            try:
                ip_index = int(ipaddress.ip_address(ip))
            except ValueError:
                continue

            for (
                module_name,
                module_port,
                service_proto,
                module_data
            ) in iter_iot_modules(obj):

                modules_seen += 1

                if module_data.get("status") != "success":
                    continue

                modules_success += 1

                fields = extract_iot_service_fields(
                    service_proto,
                    module_data.get("result") or {}
                )

                if not fields:
                    continue

                entry = all_data.setdefault(
                    ip,
                    {
                        "IP Index": ip_index,
                        "Services": {},
                        "Timestamp": int(
                            datetime.now().timestamp() * 1000
                        ),
                    }
                )

                service_name = iot_service_key(
                    service_proto,
                    module_port
                )

                services = entry["Services"]

                if service_name in services:
                    _merge_iot_service_fields(
                        services[service_name],
                        fields
                    )
                else:
                    services[service_name] = fields
                    services_seen += 1

            records += 1

            if (
                log_every
                and records % log_every == 0
            ):

                elapsed = time.time() - start

                print(
                    f"[iot banner] records={records}, "
                    f"modules={modules_seen}, "
                    f"success={modules_success}, "
                    f"services={services_seen}, "
                    f"assets={len(all_data)}, "
                    f"rate="
                    f"{records / elapsed if elapsed else 0:.1f}/s"
                )

    # ------------------------------------------------------
    # 端口命中但指纹模块未成功的记录
    # ------------------------------------------------------
    port_only = 0

    for ip, port in _iter_iot_port_file(port_file):

        meta = IOT_PORT_META.get(port)

        if not meta:
            continue

        service_proto, default_type = meta

        entry = all_data.setdefault(
            ip,
            {
                "IP Index": int(ipaddress.ip_address(ip)),
                "Services": {},
                "Timestamp": int(datetime.now().timestamp() * 1000),
            }
        )

        services = entry["Services"]

        if any(name.endswith(f"-{port}") for name in services):
            continue

        services[iot_service_key(service_proto, port)] = {
            "Banner": (
                f"{service_proto.upper()}/{port} open "
                f"(no fingerprint response)"
            ),
            "Port Only": True,
            "Device Hint": default_type,
        }

        port_only += 1

    # ------------------------------------------------------
    # 设备识别：证据行写进对应服务的 Banner
    #
    # 与 LLM 侧一致，证据只存在于 Services[<协议>-<端口>].Banner：
    #     IoT Device: 摄像头 (Hikvision)
    #     IoT Device Reason: signature: hikvision; protocol: rtsp
    # ------------------------------------------------------
    for ip, node in all_data.items():

        iot = identify_iot_device(node.get("Services") or {})

        attach_iot_evidence_to_banner(
            node,
            iot.get("IoT Device"),
            iot.get("IoT Device Reason"),
            iot.get("Evidence Service")
        )

    elapsed = time.time() - start

    print(
        f"[done-iot] records={records}, "
        f"modules={modules_seen}, "
        f"success={modules_success}, "
        f"services={services_seen}, "
        f"port_only={port_only}, "
        f"assets={len(all_data)}, "
        f"elapsed={elapsed:.2f}s"
    )

    return all_data


# ============================================================
# 写 Banner
# ============================================================

def write_banner(
    filename,
    data
):

    with open(
        filename,
        "w",
        encoding="utf-8"
    ) as f:

        for ip, value in data.items():

            f.write(

                json.dumps(
                    {
                        ip:
                            value
                    },
                    ensure_ascii=False
                )

                + "\n"
            )


    print(
        f"[+] banner assets: {len(data)}"
    )

    print(
        f"[+] banner file: {filename}"
    )


# ============================================================
# 写 Asset
# ============================================================

def ip_sort_key(ip):

    try:

        addr = ipaddress.ip_address(
            ip
        )

        return (
            addr.version,
            int(addr)
        )

    except ValueError:

        return (
            99,
            str(ip)
        )


def write_assets(
    filename,
    data
):

    assets = sorted(
        data.keys(),
        key=ip_sort_key
    )


    with open(
        filename,
        "w",
        encoding="utf-8"
    ) as f:

        for ip in assets:

            f.write(
                ip + "\n"
            )


    print(
        f"[+] assets: {len(assets)}"
    )

    print(
        f"[+] asset file: {filename}"
    )


# ============================================================
# rDNS
# ============================================================

def extract_domain_and_ip(
    outf
):

    with open(
        outf,
        "r",
        encoding="utf-8",
        errors="ignore"
    ) as f:

        lines = (
            f.read()
            .splitlines()
        )


    pattern = re.compile(
        r'Nmap scan report for '
        r'([\w\.\-]+) '
        r'\(([\da-fA-F:]+)\)'
    )


    with tempfile.NamedTemporaryFile(
        delete=False,
        mode="w",
        encoding="utf-8",
        dir="."
    ) as temp_file:


        for line in lines:

            match = pattern.search(
                line
            )

            if not match:
                continue


            domain = match.group(
                1
            )

            ip_address = match.group(
                2
            )


            temp_file.write(
                f"{ip_address},{domain}\n"
            )


    shutil.move(
        temp_file.name,
        outf
    )


def rDNS_with_threads(
    inf,
    max_threads=10,
    family="-6"
):

    final_outf = inf.replace(
        "asset",
        "dns"
    )


    def run_rDNS(
        temp_in_file,
        temp_out_file
    ):

        command = (
            f"nmap {family} -R -sn -Pn "
            "--dns-servers 223.5.5.5 "
            f"-iL {temp_in_file} "
            f"-oN {temp_out_file}"
        )


        subprocess.run(
            command,
            shell=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )


    with open(
        inf,
        "r",
        encoding="utf-8"
    ) as f:

        ips = (
            f.read()
            .splitlines()
        )


    # 防止空 asset 文件
    if not ips:

        with open(
            final_outf,
            "w",
            encoding="utf-8"
        ):
            pass

        print(
            "[-] no assets for rDNS"
        )

        return


    chunk_size = (
        len(ips)
        // max_threads
        +
        (
            1
            if len(ips) % max_threads > 0
            else 0
        )
    )


    ip_chunks = [

        ips[
            i:i + chunk_size
        ]

        for i in range(
            0,
            len(ips),
            chunk_size
        )
    ]


    temp_in_files = []

    temp_out_files = []


    try:


        for chunk in ip_chunks:


            temp_in_file = (
                tempfile.NamedTemporaryFile(
                    delete=False,
                    mode="w",
                    encoding="utf-8",
                    dir="."
                )
            )


            temp_in_file.write(
                "\n".join(
                    chunk
                )
            )


            temp_in_file.close()


            temp_in_files.append(
                temp_in_file.name
            )


            temp_out_file = (
                tempfile.NamedTemporaryFile(
                    delete=False,
                    mode="w",
                    encoding="utf-8",
                    dir="."
                )
            )


            temp_out_file.close()


            temp_out_files.append(
                temp_out_file.name
            )


        with concurrent.futures.ThreadPoolExecutor(
            max_workers=max_threads
        ) as executor:


            futures = [

                executor.submit(
                    run_rDNS,
                    temp_in_files[i],
                    temp_out_files[i]
                )

                for i in range(
                    len(temp_in_files)
                )
            ]


            for future in (
                concurrent.futures
                .as_completed(
                    futures
                )
            ):

                try:

                    future.result()

                except Exception as exc:

                    print(
                        "rDNS generated "
                        f"an exception: {exc}"
                    )


        with open(
            final_outf,
            "w",
            encoding="utf-8"
        ) as final_out_file:


            for temp_out_file in temp_out_files:


                with open(
                    temp_out_file,
                    "r",
                    encoding="utf-8",
                    errors="ignore"
                ) as temp_file:


                    final_out_file.write(
                        temp_file.read()
                    )


    finally:


        for temp_in_file in temp_in_files:

            if os.path.exists(
                temp_in_file
            ):
                os.remove(
                    temp_in_file
                )


        for temp_out_file in temp_out_files:

            if os.path.exists(
                temp_out_file
            ):
                os.remove(
                    temp_out_file
                )


    os.system(
        "killall -9 nmap"
    )


    extract_domain_and_ip(
        final_outf
    )


# ============================================================
# GEO / ASN
# ============================================================

def RIPE_geoid():

    data = pd.read_csv(
        "./tools/data/RIPE-Country-IPv6.csv"
    )


    pyt = pytricia.PyTricia(
        128
    )


    for _, line in data.iterrows():

        if (
            line["prefixes"]
            != "prefixes"
        ):

            pyt.insert(
                line["prefixes"],
                line["country code"]
            )


    return pyt


def distribution_analysis(
    file_name,
    ipv4=False
):
    """
    统计每个 IP 的国家与 AS 信息，写入 Hhitlist-geo_* 文件。

    ipv6 用 RIPE 导出的 pytricia 前缀表，IPv4 用 MaxMind GeoLite2-Country。
    """

    outf = file_name.replace("asset", "geo")

    asn_dict = {}

    if ipv4:

        ccreader = geoip2.database.Reader(
            "./tools/data/GeoLite2-Country.mmdb"
        )

        def geo_of(ip):
            try:
                return ccreader.country(ip).country.iso_code
            except Exception:
                return "Unknown"

        asn_csv = IPV4_GEOLITE_ASN_CSV

    else:

        pyt = RIPE_geoid()

        def geo_of(ip):
            return pyt.get(ip)

        asn_csv = "./tools/data/GeoLite2-ASN-Blocks-IPv6.csv"

    with open(
        "./tools/data/CC-Country.json",
        "r",
        encoding="utf-8"
    ) as f:

        countries_dict = json.load(f)

        cc_dict = {key: [] for key in countries_dict.keys()}

    asndb = pyasn.pyasn(IPASN_DB)

    ASname_dict = {}

    data = pd.read_csv(asn_csv)

    for _, line in data.iterrows():
        ASname_dict[
            line["autonomous_system_number"]
        ] = line["autonomous_system_organization"]

    with open(outf, "w", encoding="utf-8") as outf_f:

        with open(file_name, "r", encoding="utf-8") as f:

            for ip in f.read().splitlines():

                geo = geo_of(ip)

                cc_dict.setdefault(geo, []).append(ip)

                asn, prefix = asndb.lookup(ip)

                if asn is None:

                    asn = "Unknown"
                    as_name = "Unknown"

                else:

                    as_name = ASname_dict.get(asn, "Unknown")

                    asn_dict.setdefault(asn, []).append(ip)

                outf_f.write(f"{ip},{geo},{asn},{as_name}\n")


# ============================================================
# Banner meta 合并
# ============================================================

def upsert_ip_meta(
    ip,
    fields,
    *,
    all_data,
    overwrite=True
):

    if ip not in all_data:
        return


    entry = all_data[
        ip
    ]


    for k, v in fields.items():


        if (
            k == "PoC"
            and isinstance(
                v,
                dict
            )
        ):


            poc_entry = (
                entry.setdefault(
                    "PoC",
                    {}
                )
            )


            new_score = (
                v.get(
                    "Severity",
                    0
                )
            )


            poc_entry[
                "Severity"
            ] = (
                poc_entry.get(
                    "Severity",
                    0
                )
                +
                new_score
            )


            for name, desc in v.items():

                if name != "Severity":

                    poc_entry[
                        name
                    ] = desc


        else:


            if (
                isinstance(
                    v,
                    dict
                )
                and isinstance(
                    entry.get(k),
                    dict
                )
            ):


                if overwrite:

                    entry[
                        k
                    ].update(
                        v
                    )

                else:

                    for kk, vv in v.items():

                        if (
                            kk
                            not in entry[k]
                        ):

                            entry[
                                k
                            ][
                                kk
                            ] = vv


            else:


                if (
                    overwrite
                    or k not in entry
                ):

                    entry[
                        k
                    ] = v


# ============================================================
# DNS merge
# ============================================================

def merge_dns_to_banner(
    all_data,
    data_folder="data/",
    dns_prefix="Hhitlist-dns_"
):

    closest_dns = (
        find_latest_file_with_date(
            prefix=dns_prefix,
            folder=data_folder
        )
    )


    if not closest_dns:

        print(
            "⚠️ 未找到匹配的 DNS 文件"
        )

        return


    print(
        f"📂 读取 DNS 文件: {closest_dns}"
    )


    count = 0


    with open(
        closest_dns,
        "r",
        encoding="utf-8"
    ) as f:


        for line in f:


            s = line.strip()


            if (
                not s
                or "," not in s
            ):
                continue


            ip, dns = (
                s.split(
                    ",",
                    1
                )
            )


            fields = {
                "Domain Name":
                    dns.strip()
            }


            upsert_ip_meta(

                ip.strip(),

                fields,

                all_data=all_data
            )


            count += 1


    print(
        f"✅ 已合并 {count} 条 DNS 记录到内存中"
    )


# ============================================================
# GEO merge
# ============================================================

def merge_geo_to_banner(
    all_data,
    data_folder="data/",
    geo_prefix="Hhitlist-geo_"
):

    closest_geo = (
        find_latest_file_with_date(
            prefix=geo_prefix,
            folder=data_folder
        )
    )


    if not closest_geo:

        print(
            "⚠️ 未找到匹配的 GEO 文件，"
            f"前缀: {geo_prefix}"
        )

        return


    print(
        f"📂 读取 GEO 文件: {closest_geo}"
    )


    count = 0


    with open(
        closest_geo,
        "r",
        encoding="utf-8"
    ) as f:


        for line in f:


            s = line.strip()


            if (
                not s
                or "," not in s
            ):
                continue


            parts = (
                s.split(
                    ",",
                    3
                )
            )


            if len(parts) < 4:
                continue


            ip, country, asn, as_name = [

                x.strip()

                for x in parts
            ]


            fields = {

                "Country":
                    country,

                "ASN":
                    asn,

                "AS Name":
                    as_name
            }


            upsert_ip_meta(

                ip,

                fields,

                all_data=all_data
            )


            count += 1


    print(
        f"✅ 已合并 {count} 条 GEO/ASN 记录到内存中"
    )


# ============================================================
# Banner JSONL 加载
# ============================================================

def load_banner_as_dict(banner_file):
    """读取 Banner jsonl 为 dict（坏行 / 非 dict 行直接跳过）。"""

    all_data, _ = load_banner_jsonl(banner_file, errors="strict")

    print(f"📥 已加载 {len(all_data)} 条 IP 记录")

    return all_data


# ============================================================
# DNS + GEO merge pipeline
# ============================================================

def dns_geo_merge_pipeline(
    data_folder="data/"
):

    banner_file = (
        find_latest_file_with_date(
            prefix="Hhitlist-banner_",
            folder=data_folder
        )
    )


    if not banner_file:

        print(
            "❌ 未找到 banner 文件"
        )

        return None


    print(
        "🚀 开始合并流程，"
        f"目标文件：{banner_file}"
    )


    all_data = (
        load_banner_as_dict(
            banner_file
        )
    )


    merge_dns_to_banner(
        all_data,
        data_folder=data_folder
    )


    merge_geo_to_banner(
        all_data,
        data_folder=data_folder
    )


    return all_data


# ============================================================
# Main
# ============================================================


# ============================================================
# IPv4 专用函数
# ============================================================

def port_scan_v4(part, rate=100000):
    """Scan one quarter of IPv4 /0 and write ZGrab multiple input as ip,,port."""

    if part not in IPV4_PARTS:
        raise ValueError("part must be one of 1, 2, 3, 4")

    # CLI uses 1..4, while HMap shard numbering is 0..3.
    shard = part - 1

    today = datetime.now().strftime("%Y-%m-%d")

    outf = os.path.join(
        IPV4_DATA_DIR,
        f"Hhitlist4-port_{today}"
    )

    os.makedirs(
        IPV4_DATA_DIR,
        exist_ok=True
    )

    # 清空输出文件
    with open(
        outf,
        "w",
        encoding="utf-8"
    ):
        pass

    print(f"[+] IPv4 part {part}")
    print(f"[+] HMap shard: {shard}/4")
    print(f"[+] HMap rate: {rate} packets/s")

    total_open = 0

    for port in IPV4_LLM_PORTS:

        tmp = tempfile.NamedTemporaryFile(
            mode="w+",
            encoding="utf-8",
            prefix=f"hmap-port{port}-",
            suffix=".csv",
            dir=IPV4_DATA_DIR,
            delete=False
        )

        tmp_name = tmp.name
        tmp.close()

        command = (
            f'hmap -4 '
            f'-R {rate} '
            f'-p {port} '
            f'-O csv '
            f'-f "saddr,sport" '
            f'-b /etc/hmap/blacklist4.conf '
            f'--ignore-filelist-error '
            f'-M tcp_syn '
            f'-o {tmp_name} '
            f'--shards=4 '
            f'--shard={shard} '
            f'--seed=42'
        )

        print("[+] Execute:", command)

        try:
            ret = os.system(command)

            if ret != 0:
                print(
                    f"[!] HMap failed: "
                    f"part={part}, shard={shard}, "
                    f"port={port}, return={ret}"
                )
                continue

            port_count = 0

            with open(
                tmp_name,
                "r",
                encoding="utf-8",
                errors="ignore"
            ) as src_file, open(
                outf,
                "a",
                encoding="utf-8"
            ) as dst:

                for line in src_file:
                    line = line.strip()

                    if not line:
                        continue

                    parts = [
                        x.strip()
                        for x in line.split(",")
                    ]

                    if len(parts) < 2:
                        continue

                    ip = parts[0]

                    # 跳过 CSV header 等非 IPv4 内容
                    try:
                        ipaddress.IPv4Address(ip)
                    except ipaddress.AddressValueError:
                        continue

                    try:
                        scanned_port = int(parts[1])
                    except (TypeError, ValueError):
                        scanned_port = port

                    # ZGrab multiple 输入格式
                    dst.write(
                        f"{ip},,{scanned_port}\n"
                    )

                    port_count += 1

            total_open += port_count

            print(
                f"[+] part={part} "
                f"shard={shard} "
                f"port={port} "
                f"open={port_count}"
            )

        finally:
            if os.path.exists(tmp_name):
                os.remove(tmp_name)

    print(
        f"[+] IPv4 port scan finished: {outf}"
    )

    print(
        f"[+] total open ip:port rows: {total_open}"
    )

    return outf


def service_detection_llm_v4(targets, part):
    today = datetime.now().strftime("%Y-%m-%d")
    output = os.path.join(IPV4_DATA_DIR, f"Hhitlist4-service_{today}")
    cmd = [
        ZGRAB_BIN, "multiple",
        "-c", "ZGrab/multiple_llm.ini",
        "-f", targets,
        "-o", output,
    ]
    print("[+] Execute:", " ".join(cmd))
    subprocess.run(cmd, check=True)
    print(f"[+] ZGrab IPv4 LLM detection finished: {output}")
    return output


def process_json_v4(grab_results):
    """仅保留至少一个 LLM module 成功的记录（IPv4）。"""
    return filter_successful_service(
        grab_results,
        grab_results.replace(
            "Hhitlist4-service_", "Hhitlist4-service-filter_", 1
        ),
        iter_llm_modules,
        "LLM"
    )


def rDNS_with_threads_v4(inf, max_threads=10):
    """IPv4 版本，复用 rDNS_with_threads。"""
    return rDNS_with_threads(inf, max_threads=max_threads, family="-4")


def distribution_analysis_v4(file_name):
    """IPv4 版本，复用 distribution_analysis。"""
    return distribution_analysis(file_name, ipv4=True)


def dns_geo_merge_pipeline_v4(data_folder=IPV4_DATA_DIR):
    banner_prefix = "Hhitlist4-banner_"
    dns_prefix = "Hhitlist4-dns_"
    geo_prefix = "Hhitlist4-geo_"

    banner_file = find_latest_file_with_date(
        prefix=banner_prefix,
        folder=data_folder
    )
    if not banner_file:
        print("❌ 未找到 IPv4 banner 文件")
        return None

    print(f"🚀 开始合并 IPv4 DNS/GEO，目标文件：{banner_file}")
    all_data = load_banner_as_dict(banner_file)
    merge_dns_to_banner(all_data, data_folder=data_folder, dns_prefix=dns_prefix)
    merge_geo_to_banner(all_data, data_folder=data_folder, geo_prefix=geo_prefix)
    return all_data



# ============================================================
# IPv6 主流程
# ============================================================

def run_llm_v6():

    # ========================================================
    # Step 1
    # IPv6 hitlist
    # ========================================================

    hitlist = (
        find_latest_file_with_date(
            "Hhitlist_",
            DATA_DIR
        )
    )


    if not hitlist:

        print(
            "[-] Hhitlist not found"
        )

        return


    print(
        "[+] Target:",
        hitlist
    )


    # ========================================================
    # Step 2
    # HMap 端口扫描
    # ========================================================

    port_scan(
        hitlist
    )


    Hhitlist_port = (
        find_latest_file_with_date(
            "Hhitlist-port_",
            DATA_DIR
        )
    )


    if not Hhitlist_port:

        print(
            "[-] Hhitlist-port not found"
        )

        return


    print(
        "[+] Port file:",
        Hhitlist_port
    )


    # ========================================================
    # Step 3
    # ZGrab multiple
    #
    # 输出结构：
    #
    # data.llm100
    # data.llm1337
    # ...
    # ========================================================

    service_file = (
        service_detection_llm(
            Hhitlist_port
        )
    )


    # 已有扫描结果调试时，可以改为：
    #
    # service_file = (
    #     find_latest_file_with_date(
    #         "Hhitlist-service_",
    #         DATA_DIR
    #     )
    # )


    if not service_file:

        print(
            "[-] Hhitlist-service not found"
        )

        return

    if not process_json(
        service_file
    ):

        return


    # ========================================================
    # Step 4
    # Framework 识别 + Banner
    # ========================================================

    banner_data = (
        llm_banner_extract_integrated(
            service_file
        )
    )


    banner_file = (
        service_file.replace(
            "Hhitlist-service_",
            "Hhitlist-banner_",
            1
        )
        + ".jsonl"
    )


    asset_file = (
        service_file.replace(
            "Hhitlist-service_",
            "Hhitlist-asset_",
            1
        )
    )


    write_banner(
        banner_file,
        banner_data
    )


    write_assets(
        asset_file,
        banner_data
    )


    del banner_data

    gc.collect()


    print(
        "[+] Complete IPv6 LLM service scan"
    )


    # ========================================================
    # Step 5
    # OS fingerprint + rDNS + Country / ASN
    # ========================================================

    Recog_process(
        banner_file
    )

    rDNS_with_threads(
        asset_file
    )

    distribution_analysis(
        asset_file
    )

    banner_data = (
        dns_geo_merge_pipeline(
            DATA_DIR
        )
    )


    if banner_data is not None:


        banner_data = (
            annotate_org_and_classify(
                banner_data
            )
        )


        write_banner(
            banner_file,
            banner_data
        )


        del banner_data

        gc.collect()


    print("[+] Complete IPv6 LLM pipeline")

    current_dir = (
        os.getcwd()
    )


    data_dir = os.path.join(
        current_dir,
        str(DATA_DIR)
    )


    old_files = (
        find_old_data(
            [
                current_dir,
                data_dir
            ]
        )
        or []
    )


    for old_file in old_files:

        try:

            os.remove(
                old_file
            )

            print(
                f"deleted: {old_file}"
            )

        except OSError:
            pass

    return banner_file


# ============================================================
# IPv4 主流程
# ============================================================


def run_llm_v4(
    part,
    rate=100000,
    reuse_port_file=False,
    reuse_service_file=False
):
    if part not in IPV4_PARTS:
        raise ValueError("IPv4 part must be 1, 2, 3, or 4")

    print(f"[+] IPv4 part {part}: {IPV4_PARTS[part]}")

    port_prefix = "Hhitlist4-port_"

    if reuse_port_file:
        port_file = find_latest_file_with_date(
            port_prefix,
            IPV4_DATA_DIR
        )
    else:
        port_file = port_scan_v4(
            part,
            rate=rate
        )

    if not port_file:
        print("[-] IPv4 port file not found")
        return

    print("[+] Port file:", port_file)

    service_prefix = "Hhitlist4-service_"

    if reuse_service_file:
        service_file = find_latest_file_with_date(
            service_prefix,
            IPV4_DATA_DIR
        )
    else:
        service_file = service_detection_llm_v4(
            port_file,
            part
        )

    if not service_file:
        print("[-] IPv4 service file not found")
        return

    if not process_json_v4(service_file):
        return

    banner_data = llm_banner_extract_integrated(
        service_file
    )

    banner_file = service_file.replace(
        "Hhitlist4-service_",
        "Hhitlist4-banner_",
        1
    ) + ".jsonl"

    asset_file = service_file.replace(
        "Hhitlist4-service_",
        "Hhitlist4-asset_",
        1
    )

    write_banner(
        banner_file,
        banner_data
    )

    write_assets(
        asset_file,
        banner_data
    )

    del banner_data
    gc.collect()

    print(f"[+] Complete IPv4 part {part} LLM service scan")

    Recog_process(
        banner_file
    )

    rDNS_with_threads_v4(
        asset_file
    )

    distribution_analysis_v4(
        asset_file
    )

    banner_data = dns_geo_merge_pipeline_v4(
        IPV4_DATA_DIR
    )

    if banner_data is not None:
        banner_data = annotate_org_and_classify(
            banner_data
        )

        write_banner(
            banner_file,
            banner_data
        )

        del banner_data
        gc.collect()

    print(f"[+] IPv4 part {part} LLM pipeline completed")

    return banner_file


# ============================================================
# IoT 主流程
# ============================================================

def run_iot_stage(
    port_file,
    data_dir,
    prefix,
    label,
    detect_services,
    rdns,
    distribution,
    reuse_service_file=False
):
    """
    IoT 探测公共流程（IPv6 / IPv4 共用）：

        1. 服务探测（TCP zgrab + UDP probe），只保留成功的记录
        2. Banner / 资产提取，只保留有 LLM / IoT 证据的资产
        3. OS + rDNS + Country/ASN + 组织分类，合并进统一 Banner

    prefix 用于拼文件名（Hhitlist-* / Hhitlist4-*），label 只用于日志。
    """

    today = datetime.now().strftime("%Y-%m-%d")

    standard_service = os.path.join(
        data_dir,
        f"{prefix}-service_{today}"
    )

    if reuse_service_file:

        latest_service = find_latest_file_with_date(
            f"{prefix}-service_",
            data_dir
        )

        if not latest_service:

            print(f"[-] {label}: service file not found")

            return

        service_file = os.path.join(
            data_dir,
            f".{prefix}-iot-service_{today}"
        )

        shutil.copyfile(latest_service, service_file)

    else:

        service_file = detect_services(port_file)

    if not service_file:

        print(f"[-] {label}: service file not found")

        return

    filtered_ok = process_json_iot(service_file)

    if filtered_ok and not reuse_service_file:
        merge_text_files(standard_service, [service_file])

    # ------------------------------------------------------
    # Banner / 资产
    # ------------------------------------------------------
    banner_data = iot_banner_extract_integrated(
        service_file,
        port_file
    )

    if banner_data:

        # 只保留有 LLM 框架或 IoT 指纹的资产，丢掉仅开放端口的主机
        banner_data = filter_llm_iot_assets(
            banner_data,
            label=f"{label} IoT"
        )

    if not banner_data:

        print(f"[-] {label}: no IoT assets identified")

        if service_file and os.path.exists(service_file):
            os.remove(service_file)

        return

    banner_file = os.path.join(data_dir, f"{prefix}-banner_{today}.jsonl")
    staging_file = os.path.join(data_dir, f".{prefix}-iot-staging_{today}.jsonl")
    asset_staging = os.path.join(data_dir, f".{prefix}-iot-asset_{today}")
    asset_target = os.path.join(data_dir, f"{prefix}-asset_{today}")

    dns_staging = asset_staging.replace("asset", "dns")
    geo_staging = asset_staging.replace("asset", "geo")

    dns_target = os.path.join(data_dir, f"{prefix}-dns_{today}")
    geo_target = os.path.join(data_dir, f"{prefix}-geo_{today}")

    write_assets(asset_staging, banner_data)

    merge_text_files(asset_target, [asset_staging])

    write_banner(staging_file, banner_data)

    del banner_data
    gc.collect()

    if service_file and os.path.exists(service_file):
        os.remove(service_file)

    print(f"[+] {label}: IoT fingerprinting done")

    # ------------------------------------------------------
    # OS + rDNS + Country/ASN + 组织分类
    # ------------------------------------------------------
    Recog_process(staging_file)

    rdns(asset_staging)

    distribution(asset_staging)

    banner_data = load_banner_as_dict(staging_file)

    merge_text_files(
        dns_target,
        [dns_staging],
        unique_by_first_field=True
    )

    merge_text_files(
        geo_target,
        [geo_staging],
        unique_by_first_field=True
    )

    merge_dns_to_banner(
        banner_data,
        data_folder=data_dir,
        dns_prefix=f"{prefix}-dns_"
    )

    merge_geo_to_banner(
        banner_data,
        data_folder=data_dir,
        geo_prefix=f"{prefix}-geo_"
    )

    banner_data = annotate_org_and_classify(banner_data)

    merge_banner_into_file(banner_file, banner_data)

    del banner_data
    gc.collect()

    for path in (staging_file, asset_staging, dns_staging, geo_staging):
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:
            pass

    print(f"[+] {label}: IoT pipeline completed")

    return banner_file


def run_iot_v6(
    reuse_port_file=False,
    reuse_service_file=False
):
    """IPv6 IoT 探测：主机发现结果 → 端口 → 服务 → 指纹 → 归属标注。"""

    hitlist = find_latest_file_with_date("Hhitlist_", DATA_DIR)

    if not hitlist:

        print("[-] Hhitlist not found")

        return

    print("[+] IoT target:", hitlist)

    if reuse_port_file:

        port_file = find_latest_file_with_date(
            "Hhitlist-port_",
            DATA_DIR
        )

    else:

        port_file = port_scan_iot(hitlist)

    if not port_file:

        print("[-] Hhitlist-port not found")

        return

    print("[+] IoT port file:", port_file)

    return run_iot_stage(
        port_file,
        DATA_DIR,
        "Hhitlist",
        "IPv6",
        service_detection_iot,
        rDNS_with_threads,
        distribution_analysis,
        reuse_service_file=reuse_service_file
    )


def run_iot_v4(
    part,
    rate=100000,
    reuse_port_file=False,
    reuse_service_file=False
):
    """IPv4 IoT 探测：按 /2 分段做端口发现，其余流程与 IPv6 相同。"""

    if part not in IPV4_PARTS:
        raise ValueError("IPv4 part must be 1, 2, 3, or 4")

    print(f"[+] IPv4 IoT part {part}: {IPV4_PARTS[part]}")

    if reuse_port_file:

        port_file = find_latest_file_with_date(
            "Hhitlist4-port_",
            IPV4_DATA_DIR
        )

    else:

        port_file = port_scan_iot_v4(part, rate=rate)

    if not port_file:

        print("[-] IPv4 port file not found")

        return

    print("[+] IoT port file:", port_file)

    return run_iot_stage(
        port_file,
        IPV4_DATA_DIR,
        "Hhitlist4",
        f"IPv4 part {part}",
        lambda pf: service_detection_iot_v4(pf, part),
        rDNS_with_threads_v4,
        distribution_analysis_v4,
        reuse_service_file=reuse_service_file
    )


# ============================================================
# 统一 PoC：按 Banner 自动匹配，不区分 LLM / IoT
# ============================================================

BANNER_EMPTY_VALUES = (None, "", [], {})


def banner_value_is_empty(value):

    return value in BANNER_EMPTY_VALUES


def banner_line_ip(line):
    """
    从 {"ip": {...}} 行里快速取出 IP 键。

    IP 中不含引号/转义，所以不必 JSON 解析整行，
    10GB+ 的 Banner 可以边读边写。
    """

    if not line.startswith('{"'):
        return None

    idx = line.find('": ', 2)

    if idx == -1:
        return None

    return line[2:idx]


def load_banner_jsonl(banner_file, errors="replace"):
    """
    读取 Banner jsonl 为 dict，返回 (data, bad_lines)。
    """

    data = {}

    bad = 0

    with open(
        banner_file,
        "r",
        encoding="utf-8",
        errors=errors
    ) as f:

        for line in f:

            s = line.strip()

            if not s:
                continue

            try:
                obj = json.loads(s)

            except Exception:

                bad += 1

                continue

            if isinstance(obj, dict):

                data.update(obj)

            else:

                bad += 1

    return data, bad


def merge_banner_node(dst, src):
    """
    把 src 节点合并进 dst 节点：dst 优先，只补空缺。

    Services 按 服务名 合并，同一服务内缺失的子字段从 src 补齐；
    其余字段（IoT / Device Type / Country / ASN ...）仅在 dst 为空时补入。

    返回 dst 是否发生变化。
    """

    if not isinstance(dst, dict) or not isinstance(src, dict):

        return False

    changed = False

    src_services = src.get("Services") or {}

    if isinstance(src_services, dict) and src_services:

        dst_services = dst.get("Services")

        if not isinstance(dst_services, dict):
            dst_services = {}
            dst["Services"] = dst_services
            changed = True

        for name, service in src_services.items():

            current = dst_services.get(name)

            if isinstance(current, dict) and isinstance(service, dict):

                for key, value in service.items():

                    if banner_value_is_empty(value):
                        continue

                    if banner_value_is_empty(current.get(key)):
                        current[key] = value
                        changed = True

            elif name not in dst_services:

                dst_services[name] = service
                changed = True

    for key, value in src.items():

        if key == "Services" or banner_value_is_empty(value):
            continue

        if banner_value_is_empty(dst.get(key)):
            dst[key] = value
            changed = True

    return changed


def merge_banner_files(
    base_file,
    extra_file,
    keep_backup=True,
    verbose=True,
    remove_extra=True
):
    """
    按 IP 流式合并两份 Banner jsonl。

    * base_file 为准，不覆盖已有非空值
    * extra_file 只用来补齐空缺字段 / 独有 IP
    * base_file 中不存在的 IP 追加到文件末尾
    * 未命中的行原样透传，内存只与 extra_file 的 IP 数相关
    * 合并成功后删除 extra_file，最终只保留一份合并后的 Banner

    写临时文件后原子替换 base_file。返回统计 dict。
    """

    if not os.path.exists(base_file):
        raise FileNotFoundError(f"base banner not found: {base_file}")

    if not os.path.exists(extra_file):
        raise FileNotFoundError(f"extra banner not found: {extra_file}")

    t0 = time.time()

    extra_data, extra_bad = load_banner_jsonl(extra_file)

    pending = dict(extra_data)

    stats = {
        "lines": 0,
        "matched": 0,
        "updated": 0,
        "passthrough": 0,
        "bad": 0,
        "appended": 0,
        "backup": None,
        "extra_removed": False,
        "seconds": 0.0,
    }

    if verbose:
        print(f"[+] merge banner base : {base_file}")
        print(f"[+] merge banner extra: {extra_file}")
        print(
            f"[+] extra IPs: {len(extra_data)} "
            f"(bad lines: {extra_bad})"
        )

    tmp_file = base_file + ".merge.tmp"

    out = open(tmp_file, "w", encoding="utf-8")

    try:

        with open(
            base_file,
            "r",
            encoding="utf-8",
            errors="replace"
        ) as f:

            for line in f:

                stats["lines"] += 1

                if not line.endswith("\n"):
                    line += "\n"

                ip = banner_line_ip(line)

                if ip is None or ip not in pending:

                    stats["passthrough"] += 1
                    out.write(line)

                else:

                    try:

                        obj = json.loads(line)

                    except Exception:

                        stats["bad"] += 1
                        out.write(line)

                    else:

                        stats["matched"] += 1

                        src_node = pending.pop(ip)

                        dst_node = obj.get(ip)

                        if (
                            isinstance(dst_node, dict)
                            and isinstance(src_node, dict)
                        ):
                            if merge_banner_node(dst_node, src_node):
                                stats["updated"] += 1
                        elif banner_value_is_empty(obj.get(ip)):
                            obj[ip] = src_node
                            stats["updated"] += 1

                        out.write(
                            json.dumps(obj, ensure_ascii=False) + "\n"
                        )

                if verbose and stats["lines"] % 500000 == 0:
                    print(
                        f"    ... {stats['lines']} lines, "
                        f"matched={stats['matched']}, "
                        f"extra leftover={len(pending)}"
                    )

        for ip, node in pending.items():

            out.write(
                json.dumps({ip: node}, ensure_ascii=False) + "\n"
            )

            stats["appended"] += 1

        out.flush()
        os.fsync(out.fileno())

    finally:

        out.close()

    if os.path.getsize(tmp_file) == 0:

        os.remove(tmp_file)

        raise RuntimeError("merged banner is empty, abort")

    if keep_backup:

        backup_file = base_file + ".bak"

        if os.path.exists(backup_file):
            os.remove(backup_file)

        os.replace(base_file, backup_file)
        os.replace(tmp_file, base_file)

        stats["backup"] = backup_file

    else:

        os.replace(tmp_file, base_file)

    stats["seconds"] = round(time.time() - t0, 1)

    # 合并完成，旧文件不再保留：最终只留一份合并后的 Banner
    if (
        remove_extra
        and os.path.exists(extra_file)
        and os.path.abspath(extra_file) != os.path.abspath(base_file)
    ):

        try:

            os.remove(extra_file)
            stats["extra_removed"] = True

        except OSError as exc:

            stats["extra_removed"] = False

            if verbose:
                print(f"[!] merged, but failed to remove {extra_file}: {exc}")

    if verbose:
        print(
            f"[+] merged: lines={stats['lines']} "
            f"matched={stats['matched']} "
            f"updated={stats['updated']} "
            f"appended={stats['appended']} "
            f"in {stats['seconds']}s"
        )

        if stats.get("extra_removed"):
            print(f"[+] removed old banner: {extra_file}")

    return stats


# ============================================================
# LLM / IoT 资产过滤
#
# 统一 Banner 里既有 LLM 探测结果也有 IoT 探测结果，两边用对称的证据字段：
#   LLM：Service.Banner 内含 "LLM Framework: <框架名>" 与 "LLM Framework Reason: ..."
#   IoT：IoT 节点 / 顶层的 "IoT Device" 与 "IoT Device Reason"（真实指纹才写）
# 只有带这些证据的记录才会保留下来，其余仅开放端口的记录一概丢弃，然后进入 PoC。
# ============================================================


def llm_service_frameworks(service):
    """
    从单个 Service 中提取 LLM 框架名（Banner 文本或显式字段）。
    """

    frameworks = []

    if not isinstance(service, dict):
        return frameworks

    value = service.get("LLM Framework")

    if isinstance(value, str) and value.strip():

        frameworks.append(value.strip())

    elif isinstance(value, list):

        for item in value:

            text = str(item).strip()

            if text:
                frameworks.append(text)

    banner = service.get("Banner")

    if isinstance(banner, str) and "LLM Framework:" in banner:

        for line in banner.splitlines():

            if not line.startswith("LLM Framework:"):
                continue

            for item in line.split(":", 1)[1].split(","):

                text = item.strip()

                if text and text not in frameworks:
                    frameworks.append(text)

    return frameworks


def node_llm_frameworks(node):
    """
    汇总一个 IP 记录里识别到的全部 LLM 框架。
    """

    frameworks = []

    for service in (node.get("Services") or {}).values():

        for framework in llm_service_frameworks(service):

            if framework not in frameworks:
                frameworks.append(framework)

    return frameworks


def node_iot_evidence(node):
    """
    返回 IoT 指纹证据列表；空列表表示没有任何真实指纹。

    证据只认可服务 Banner 里的 "IoT Device Reason: ..." 行（与 LLM 的
    "LLM Framework Reason: ..." 对称）；老数据没有证据行时，
    按真实响应重新判定；只开放端口（Port Only）的记录不产生证据。
    """

    reasons = []

    for service in (node.get("Services") or {}).values():

        if not isinstance(service, dict):
            continue

        for line in str(service.get("Banner") or "").splitlines():

            line = line.strip()

            if not line.startswith("IoT Device Reason:"):
                continue

            for item in line.split(":", 1)[1].split(";"):

                item = item.strip()

                if item and item not in reasons:
                    reasons.append(item)

    if reasons:
        return reasons

    # 老数据兜底：按真实响应重新判定
    return iot_fingerprint_reasons(node.get("Services") or {})


def annotate_iot_evidence(node, force=False):
    """
    老数据补齐：按当前规则重新识别设备，把 IoT Device / IoT Device Reason
    证据行写进对应服务的 Banner，并清掉已经淘汰的节点级冗余字段。

    识别只依赖 Services（与扫描时同一套逻辑），因此可重复执行、结果稳定。
    无法重新识别出指纹的记录保持原样，不会被误删证据。

    返回是否有改动。
    """

    if not isinstance(node, dict):
        return False

    services = node.get("Services")

    if not isinstance(services, dict) or not services:
        return strip_legacy_node_fields(node)

    changed = False

    # 先把结构化字段回填进 Banner（DB 侧只存 Banner）
    for service in services.values():

        if normalize_service_content(service):
            changed = True

    # 快速路径：已经有证据行且没有遗留字段，无需重复识别
    has_evidence = any(
        "IoT Device Reason:" in str(service.get("Banner") or "")
        for service in services.values()
        if isinstance(service, dict)
    )

    if (
        has_evidence
        and not force
        and not any(key in node for key in LEGACY_NODE_FIELDS)
    ):
        return changed

    iot = identify_iot_device(services)

    # 总是刷新：先清掉旧证据行，再按当前规则重写。
    # 识别不出证据的记录会变成"无证据"，随后被过滤掉。
    if attach_iot_evidence_to_banner(
        node,
        iot.get("IoT Device") or "",
        iot.get("IoT Device Reason") or "",
        iot.get("Evidence Service"),
        refresh=True
    ):
        changed = True

    # 证据已在 Banner 内，节点级冗余字段全部删除
    if strip_legacy_node_fields(node):
        changed = True

    return changed


def normalize_iot_service_keys(node):
    """
    把老的探测模块键归并成统一的「协议-端口」键。

        onvif-80       -> http-80      (+ ONVIF / Vendor / Model ...)
        lmstudio-1234  -> http-1234
        koboldcpp-5001 -> http-5001
        dahua-37777    -> http-37777
        tls-443        -> https-443    (+ TLS 证书字段)

    同端口的多个探测器结果合并到同一个服务键里，与 LLM 侧保持一致。
    返回是否有改动。
    """

    if not isinstance(node, dict):
        return False

    services = node.get("Services")

    if not isinstance(services, dict) or not services:
        return False

    changed = False

    for service_name in list(services.keys()):

        proto, _, port_text = str(service_name).rpartition("-")

        target_proto = IOT_SERVICE_ALIAS.get(proto)

        if not target_proto or not port_text.isdigit():
            continue

        target = f"{target_proto}-{port_text}"

        if target == service_name:
            continue

        service = services.pop(service_name)

        changed = True

        if not isinstance(service, dict):

            if target not in services:
                services[target] = service

            continue

        if proto == "tls":

            cert = str(
                service.get("TLS Banner")
                or service.get("TLS")
                or ""
            )

            cert = cert or ""

            if cert and not cert.startswith("TLS Certificate"):
                cert = "TLS Certificate:\n" + cert

            service = {"Banner": "TLS handshake OK"}

            if cert:
                service["Banner"] = "TLS handshake OK\n" + cert
                service["TLS Banner"] = cert[:2048]

        existing = services.get(target)

        if isinstance(existing, dict):

            _merge_iot_service_fields(existing, service)

        else:

            services[target] = service

    # 老数据的 ONVIF 标记普遍是误报（onvif 探测拿到 404 页面也置 True），
    # 归并时一并复核，不成立就去掉
    for service in services.values():

        if not isinstance(service, dict) or not service.get("ONVIF"):
            continue

        if _onvif_response_hit(
            service.get("Html Body"),
            service.get("ContentType") or "",
            service.get("Vendor"),
            service.get("Model"),
        ):
            continue

        service.pop("ONVIF", None)
        changed = True

    return changed


def is_llm_or_iot_asset(node):
    """
    判断一条 Banner 记录是否属于 LLM 或 IoT 资产。

    * Banner 里有 "LLM Framework" 证据    -> 保留（LLM 资产）
    * 有 "IoT Device Reason" 真实指纹证据 -> 保留（IoT 资产）

    既不是 LLM 也不是 IoT 的记录一律丢弃，即使命中了 PoC 也不保留
    （纯 PoC 记录）。
    """

    if not isinstance(node, dict):
        return False

    if node_llm_frameworks(node):
        return True

    if node_iot_evidence(node):
        return True

    return False


def node_asset_drop_reason(node):
    """
    分类被丢弃的原因，便于统计观察。
    """

    services = node.get("Services") or {}

    if not services:
        return "no_service"

    if all(
        isinstance(service, dict) and service.get("Port Only")
        for service in services.values()
    ):
        return "port_only"

    if node.get("PoC"):
        return "poc_only"

    return "no_fingerprint"


def filter_llm_iot_assets(all_data, label="banner", verbose=True):
    """
    就地过滤内存中的 Banner 数据，只保留 LLM / IoT 资产。

    返回过滤后的新 dict（原 dict 不被修改）。
    """

    kept = {}

    reasons = {}

    for ip, node in (all_data or {}).items():

        if is_llm_or_iot_asset(node):

            # 老数据补写 IoT Device / IoT Device Reason
            annotate_iot_evidence(node)

            # 老数据处理：探测模块键归并为协议-端口
            normalize_iot_service_keys(node)

            kept[ip] = node

            continue

        reason = node_asset_drop_reason(node)

        reasons[reason] = reasons.get(reason, 0) + 1

    if verbose:

        detail = ", ".join(
            f"{name}={count}"
            for name, count in sorted(reasons.items())
        )

        print(
            f"[+] {label} filter: kept={len(kept)} "
            f"dropped={len(all_data or {}) - len(kept)}"
            + (f" ({detail})" if detail else "")
        )

    return kept


def filter_banner_file(banner_file, keep_backup=False, verbose=True):
    """
    流式过滤 Banner 文件：只保留 LLM / IoT 资产，原子替换原文件。

    先做廉价的字符串预筛（不含 IoT / LLM Framework / PoC 的行直接丢弃），
    命中关键字才解析 JSON 做精确判定。
    """

    if not banner_file or not os.path.exists(banner_file):

        return {
            "lines": 0,
            "kept": 0,
            "dropped": 0,
            "bad": 0,
        }

    t0 = time.time()

    tmp_file = banner_file + ".filter.tmp"

    stats = {
        "lines": 0,
        "kept": 0,
        "dropped": 0,
        "bad": 0,
        "backup": None,
    }

    reasons = {}

    with open(
        banner_file,
        "r",
        encoding="utf-8",
        errors="replace"
    ) as src, open(
        tmp_file,
        "w",
        encoding="utf-8"
    ) as dst:

        for line in src:

            stats["lines"] += 1

            if not line.endswith("\n"):
                line += "\n"

            if (
                "LLM Framework" not in line
                and "IoT Device Reason:" not in line
            ):

                stats["dropped"] += 1
                reasons["no_fingerprint"] = (
                    reasons.get("no_fingerprint", 0) + 1
                )

                continue

            try:

                obj = json.loads(line)

            except Exception:

                stats["bad"] += 1
                dst.write(line)

                continue

            if not isinstance(obj, dict) or len(obj) != 1:

                stats["bad"] += 1
                dst.write(line)

                continue

            node = next(iter(obj.values()))

            if is_llm_or_iot_asset(node):

                stats["kept"] += 1

                # 老数据补写 IoT Device / IoT Device Reason（幂等）
                annotate_iot_evidence(node)

                # 老数据处理：探测模块键归并为协议-端口
                normalize_iot_service_keys(node)

                dst.write(
                    json.dumps(obj, ensure_ascii=False) + "\n"
                )

            else:

                stats["dropped"] += 1

                reason = node_asset_drop_reason(node)

                reasons[reason] = reasons.get(reason, 0) + 1

        dst.flush()
        os.fsync(dst.fileno())

    if stats["kept"] == 0:

        os.remove(tmp_file)

        raise RuntimeError(
            "banner filter would remove every record, aborted"
        )

    if keep_backup:

        backup_file = banner_file + ".bak"

        if os.path.exists(backup_file):
            os.remove(backup_file)

        os.replace(banner_file, backup_file)
        os.replace(tmp_file, banner_file)

        stats["backup"] = backup_file

    else:

        os.replace(tmp_file, banner_file)

    stats["seconds"] = round(time.time() - t0, 1)

    if verbose:

        detail = ", ".join(
            f"{name}={count}"
            for name, count in sorted(reasons.items())
        )

        print(
            f"[+] banner filter: lines={stats['lines']} "
            f"kept={stats['kept']} dropped={stats['dropped']}"
            + (f" ({detail})" if detail else "")
            + f" in {stats['seconds']}s"
        )

    return stats


def unify_stage_banners(
    first_banner,
    second_banner,
    keep_backup=False
):
    """
    LLM 阶段与 IoT 阶段的 Banner 落在不同日期文件时（扫描跨零点），
    按 IP 合并到较新的那个文件，只保留一份可用 Banner。

    返回后续 PoC / 后续阶段应使用的 Banner 文件。
    """

    first_ok = bool(first_banner) and os.path.exists(first_banner)
    second_ok = bool(second_banner) and os.path.exists(second_banner)

    if not first_ok and not second_ok:
        return first_banner or second_banner

    if not first_ok:
        return second_banner

    if not second_ok:
        return first_banner

    if os.path.abspath(first_banner) == os.path.abspath(second_banner):
        return second_banner

    if os.path.getmtime(first_banner) > os.path.getmtime(second_banner):
        base_file, extra_file = first_banner, second_banner
    else:
        base_file, extra_file = second_banner, first_banner

    print(
        "[!] stage banners differ, merging by IP: "
        f"{base_file} <- {extra_file}"
    )

    try:

        merge_banner_files(
            base_file,
            extra_file,
            keep_backup=keep_backup
        )

    except Exception as exc:

        print(f"[-] banner merge failed: {exc}")

        return base_file

    return base_file


def merge_banner_into_file(banner_file, new_data):
    """
    将 IoT 识别结果合并进统一 Banner（LLM + IoT）。
    """

    if os.path.exists(banner_file):
        merged = load_banner_as_dict(banner_file)
    else:
        merged = {}

    for ip, node in (new_data or {}).items():

        if not isinstance(node, dict):
            continue

        if ip not in merged:
            merged[ip] = node
            continue

        dst = merged[ip]

        # 服务级：dst 优先，只补空缺
        merge_banner_node(dst, node)

        # 公共字段仅在缺失时补齐
        for key in (
            "IP Index",
            "Timestamp",
            "OS",
            "Org",
            "Country",
            "ASN",
            "AS Name",
            "Domain Name",
        ):
            if not dst.get(key) and node.get(key):
                dst[key] = node[key]

    write_banner(banner_file, merged)

    return merged


def run_poc(banner_file, data_dir, batches, merge, label):
    """对统一 Banner（LLM + IoT）执行 PoC。"""

    if not banner_file or not os.path.exists(banner_file):
        print(f"[-] {label}: no banner file for PoC")
        return

    print(f"complete {label} scanning, start PoC detection.")

    nuclei_summary("./Nuclei/nuclei-templates")

    nuclei_targets(banner_file, str(data_dir))

    batches()

    banner_data = load_banner_as_dict(banner_file)

    merge(banner_data, data_folder=str(data_dir))

    write_banner(banner_file, banner_data)

    del banner_data
    gc.collect()


def run_poc_v6(banner_file):
    """IPv6 PoC。"""
    run_poc(
        banner_file,
        DATA_DIR,
        run_nuclei_batches,
        merge_poc_to_banner,
        "IPv6"
    )


def run_poc_v4(banner_file, part):
    """IPv4 PoC。"""
    run_poc(
        banner_file,
        IPV4_DATA_DIR,
        run_nuclei_batches_v4,
        merge_poc_to_banner_v4,
        f"IPv4 part {part}"
    )


# ============================================================
# 统一主流程：LLM + IoT
# ============================================================

# ============================================================
# IPv6 前置阶段：种子收集 + 主机发现（移植自 runner.py step 1 / 2）
# ============================================================

def hitlist_for_today(day=None):
    """当天主机发现结果的文件路径。"""
    day = day or datetime.now().strftime("%Y-%m-%d")

    return os.path.join(str(DATA_DIR), f"Hhitlist_{day}")


def download_seed_sources():
    """
    下载 Gasser et al. 的 hitlist 与 alias prefix，并移动到 data/。

    等价于 runner.py 的 download()，但只搬 Ghitlist_* / GaliasPrefix_*，
    避免把工作目录下其它以 G 开头的文件一起移走。
    """

    for module in ("hitlist", "aliasPrefix"):

        try:
            subprocess.run(
                ["hmap", "-D", module],
                check=False
            )

        except FileNotFoundError:
            print("[-] hmap not found, skip seed download")
            return

    for pattern in ("Ghitlist_*", "GaliasPrefix_*"):

        for path in glob.glob(pattern):

            target = os.path.join(str(DATA_DIR), os.path.basename(path))

            try:
                shutil.move(path, target)
                print(f"[+] downloaded: {target}")

            except OSError as exc:
                print(f"[-] move {path} failed: {exc}")


def merge_discovery_results(day=None):
    """
    合并 TGA 与 traceroute 结果，产出 data/Hhitlist_<day>。

    等价于 runner.py 的 merge_results()，但不使用会无限重试的 shell 循环：
    缺少 TGA-APD / trace 文件时直接跳过对应部分。
    """

    tga_files = sorted(
        glob.glob(os.path.join(str(DATA_DIR), "TGA-APD*"))
    )

    trace_file = find_latest_file_with_date(
        "Hhitlist-trace_",
        DATA_DIR
    )

    if not tga_files and not trace_file:
        print("[-] no TGA / trace result, host discovery aborted")
        return None

    hitlist = hitlist_for_today(day)
    tmp = hitlist + ".tmp"

    seen = set()
    count = 0

    try:

        with open(tmp, "w", encoding="utf-8") as out:

            sources = ([trace_file] if trace_file else []) + tga_files

            for src in sources:

                with open(src, "r", encoding="utf-8", errors="replace") as f:

                    for line in f:

                        ip = line.strip()

                        if not ip or ip.startswith("#") or ip in seen:
                            continue

                        seen.add(ip)
                        out.write(ip + "\n")
                        count += 1

        if count == 0:
            os.remove(tmp)
            print("[-] host discovery produced no address")
            return None

        os.replace(tmp, hitlist)

    finally:

        if os.path.exists(tmp):
            os.remove(tmp)

    # 清理中间文件，避免下次误用
    for pattern in ("TGA*", "Seeds*"):

        for path in glob.glob(os.path.join(str(DATA_DIR), pattern)):

            try:
                os.remove(path)

            except OSError:
                pass

    print(f"[+] host discovery: {hitlist} ({count:,} addresses)")

    return hitlist


def prepare_v6_targets():
    """
    IPv6 探测前置：种子收集 → 主机发现 → data/Hhitlist_<today>。

    对应 runner.py 的 step 1 / step 2：

        1. 下载 Ghitlist / GaliasPrefix（Gasser et al.）
        2. APM 剔除 alias 前缀 → Gseeds
        3. hmap -U low 低速扩种 → Hhitlist-low
        4. organize_seeds 切分 → Seeds0_* / Hseeds_*
        5. hmap -U tga 主机发现 → TGA*，再用 APD/APM 迭代剔除 alias
        6. yarrp traceroute 补充路由器侧地址 → Hhitlist-trace_*
        7. 合并去重 + 剔除非全局地址 → Hhitlist_<today>

    当天结果已存在时直接复用，因此可以重复执行 / 断点续跑。
    """

    hitlist = hitlist_for_today()

    if os.path.exists(hitlist) and os.path.getsize(hitlist) > 0:
        print(f"[+] reuse today's hitlist: {hitlist}")
        return hitlist

    print("[+] seed step 1/7: download Ghitlist / GaliasPrefix")
    download_seed_sources()

    Ghitlist = find_latest_file_with_date("Ghitlist_", DATA_DIR)
    GaliasPrefix = find_latest_file_with_date("GaliasPrefix_", DATA_DIR)

    if not Ghitlist or not GaliasPrefix:
        print("[-] Ghitlist / GaliasPrefix not found, skip host discovery")
        return find_latest_file_with_date("Hhitlist_", DATA_DIR)

    print(f"[+] Ghitlist    : {Ghitlist}")
    print(f"[+] GaliasPrefix: {GaliasPrefix}")

    print("[+] seed step 2/7: remove alias prefixes (APM)")
    Gseeds = APM(Ghitlist, GaliasPrefix)

    if not Gseeds or not os.path.exists(Gseeds):
        print("[-] Gseeds not generated, skip host discovery")
        return find_latest_file_with_date("Hhitlist_", DATA_DIR)

    prefixes32 = os.path.join(str(DATA_DIR), "prefixes32")

    print("[+] seed step 3/7: low-rate seed collection (hmap -U low)")

    if os.path.exists(prefixes32):
        get_Hhitlist_low(GaliasPrefix)
    else:
        print(f"[!] {prefixes32} missing, skip hmap -U low")

    Hhitlist_low = find_latest_file_with_date("Hhitlist-low_", DATA_DIR)

    print("[+] seed step 4/7: organize seeds")
    seed_files = organize_seeds(Gseeds, Hhitlist_low or Gseeds)

    if not seed_files:
        print("[-] no seed file generated, skip host discovery")
        return find_latest_file_with_date("Hhitlist_", DATA_DIR)

    print(f"[+] seed step 5/7: host discovery (TGA) x {len(seed_files)}")

    for seed_file in seed_files:
        TGA(seed_file, GaliasPrefix)

    for name in get_files_with_tga_prefix(str(DATA_DIR)):
        loop_remove_alias(os.path.join(str(DATA_DIR), name), GaliasPrefix)

    Hseeds = find_latest_file_with_date("Hseeds_", DATA_DIR)

    print("[+] seed step 6/7: traceroute (yarrp)")

    if Hseeds:
        yarrp_trace(Hseeds)
    else:
        print("[-] Hseeds not found, skip yarrp")

    print("[+] seed step 7/7: merge results + drop non-global addresses")
    hitlist = merge_discovery_results()

    if not hitlist:
        return find_latest_file_with_date("Hhitlist_", DATA_DIR)

    try:
        rm_invalid_IP(hitlist)

    except Exception as exc:
        print(f"[-] rm_invalid_IP failed: {exc}")

    if os.path.getsize(hitlist) == 0:
        print("[-] hitlist empty after filtering")
        return find_latest_file_with_date("Hhitlist_", DATA_DIR)

    return hitlist


def run_v6(
    reuse_iot_port_file=False,
    reuse_iot_service_file=False
):
    """
    IPv6 全流程：

        1. 种子收集 + 主机发现（runner.py step 1 / 2）→ data/Hhitlist_<today>
        2. LLM 识别
        3. IoT 识别（结果并入同一份 Banner）
        4. 过滤掉既非 LLM 也非 IoT 的资产，再对统一 Banner 做 PoC
    """

    print("=" * 60)
    print("[+] IPv6 stage 1: seed collection + host discovery")
    print("=" * 60)

    prepare_v6_targets()

    print("=" * 60)
    print("[+] IPv6 stage 2: LLM detection")
    print("=" * 60)

    llm_banner = run_llm_v6()

    print("=" * 60)
    print("[+] IPv6 stage 3: IoT detection")
    print("=" * 60)

    iot_banner = run_iot_v6(
        reuse_port_file=reuse_iot_port_file,
        reuse_service_file=reuse_iot_service_file
    )

    # 跨零点时两个阶段会落到不同日期的 Banner，按 IP 合并成一份
    banner_file = unify_stage_banners(
        llm_banner,
        iot_banner
    )

    # 过滤明显既不是 LLM 也不是 IoT 的资产，再交给 PoC
    try:
        filter_banner_file(banner_file)
    except Exception as exc:
        print(f"[-] banner filter failed: {exc}")

    run_poc_v6(banner_file)


def run_v4(
    part,
    rate=100000,
    reuse_port_file=False,
    reuse_service_file=False,
    reuse_iot_port_file=False,
    reuse_iot_service_file=False
):
    """
    IPv4 统一流程：
        1. LLM 识别
        2. IoT 识别（结果并入同一份 Banner）
        3. 过滤掉既非 LLM 也非 IoT 的资产，再对统一 Banner 做 PoC
    """

    llm_banner = run_llm_v4(
        part=part,
        rate=rate,
        reuse_port_file=reuse_port_file,
        reuse_service_file=reuse_service_file
    )

    iot_banner = run_iot_v4(
        part=part,
        rate=rate,
        reuse_port_file=reuse_iot_port_file,
        reuse_service_file=reuse_iot_service_file
    )

    # 跨零点时两个阶段会落到不同日期的 Banner，按 IP 合并成一份
    banner_file = unify_stage_banners(
        llm_banner,
        iot_banner
    )

    # 过滤明显既不是 LLM 也不是 IoT 的资产，再交给 PoC
    try:
        filter_banner_file(banner_file)
    except Exception as exc:
        print(f"[-] banner filter failed: {exc}")

    run_poc_v4(banner_file, part)


# ============================================================
# 参数入口
# ============================================================


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Unified IPv6/IPv4 LLM + IoT scanner. "
            "-6 runs the full IPv6 flow: seed collection + host discovery "
            "(runner.py step 1/2) -> LLM detection -> IoT detection -> "
            "cross-day banner merge -> evidence filter -> PoC. "
            "-4 -part N runs the IPv4 flow."
        )
    )

    family = parser.add_mutually_exclusive_group(
        required=False
    )

    family.add_argument(
        "-6",
        "--ipv6",
        action="store_true",
        help="Run IPv6 LLM + IoT scanning."
    )

    family.add_argument(
        "-4",
        "--ipv4",
        action="store_true",
        help="Run IPv4 LLM + IoT scanning."
    )

    parser.add_argument(
        "-part",
        "--part",
        type=int,
        choices=(1, 2, 3, 4),
        help=(
            "IPv4 part: "
            "1=0.0.0.0/2, "
            "2=64.0.0.0/2, "
            "3=128.0.0.0/2, "
            "4=192.0.0.0/2"
        )
    )

    parser.add_argument(
        "--rate",
        type=int,
        default=100000,
        help="IPv4 HMap rate, default 100000 packets/s."
    )

    parser.add_argument(
        "--reuse-port-file",
        action="store_true",
        help="IPv4 only: reuse latest port scan file."
    )

    parser.add_argument(
        "--reuse-service-file",
        action="store_true",
        help="IPv4 only: reuse latest ZGrab service file."
    )

    parser.add_argument(
        "--reuse-iot-port-file",
        action="store_true",
        help="Reuse latest IoT port scan file."
    )

    parser.add_argument(
        "--reuse-iot-service-file",
        action="store_true",
        help="Reuse latest IoT ZGrab service file."
    )

    args = parser.parse_args()

    if not args.ipv6 and not args.ipv4:
        parser.error("one of -6 / -4 is required")

    if args.ipv6:
        if args.part is not None:
            parser.error("-part can only be used together with -4")

        if args.reuse_port_file or args.reuse_service_file:
            parser.error(
                "--reuse-port-file and --reuse-service-file "
                "are IPv4-only options"
            )

        print("[+] Scan mode: IPv6")
        run_v6(
            reuse_iot_port_file=args.reuse_iot_port_file,
            reuse_iot_service_file=args.reuse_iot_service_file
        )
        return

    if args.part is None:
        parser.error("-4 requires -part {1,2,3,4}")

    print(f"[+] Scan mode: IPv4 part {args.part}")

    run_v4(
        part=args.part,
        rate=args.rate,
        reuse_port_file=args.reuse_port_file,
        reuse_service_file=args.reuse_service_file,
        reuse_iot_port_file=args.reuse_iot_port_file,
        reuse_iot_service_file=args.reuse_iot_service_file
    )


if __name__ == "__main__":
    main()
