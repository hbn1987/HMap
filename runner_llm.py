#!/usr/bin/env python3

import gc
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

IPV4_RIPE_COUNTRY_CSV = "./tools/data/RIPE-Country-IPv4.csv"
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

def process_json(grab_results):
    """
    仅保留至少一个新版 LLM module 成功的记录。

    新结构：

        data.llm100.status
        data.llm1337.status
        data.llm3000.status
        ...

    不检查旧：

        data.llm
    """

    filtered = grab_results.replace(
        "Hhitlist-service_",
        "Hhitlist-service-filter_",
        1
    )

    count = 0

    valid_modules = 0

    try:

        with open(
            grab_results,
            "r",
            encoding="utf-8"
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

                    obj = json.loads(
                        line
                    )

                except json.JSONDecodeError:
                    continue


                success = False


                for (
                    module_name,
                    module_port,
                    module_data
                ) in iter_llm_modules(obj):

                    if (
                        module_data.get("status")
                        == "success"
                    ):

                        success = True

                        valid_modules += 1

                        break


                if not success:
                    continue


                # 保留原始完整 JSON
                dst.write(
                    line + "\n"
                )

                count += 1


        if count == 0:

            if os.path.exists(
                filtered
            ):
                os.remove(
                    filtered
                )

            print(
                "[-] no successful LLM zgrab results"
            )

            return False


        # filter 原子替换 service
        os.replace(
            filtered,
            grab_results
        )


        print(
            f"[+] successful zgrab records: {count}"
        )

        print(
            f"[+] successful LLM modules: {valid_modules}"
        )

        print(
            f"[+] service file replaced: {grab_results}"
        )


        return True


    except Exception:

        if os.path.exists(
            filtered
        ):
            os.remove(
                filtered
            )

        raise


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
        f"[+] LLM assets: {len(assets)}"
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
    max_threads=10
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
            "nmap -6 -R -sn -Pn "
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
    file_name
):

    outf = file_name.replace(
        "asset",
        "geo"
    )


    asn_dict = {}


    pyt = RIPE_geoid()


    with open(
        "./tools/data/CC-Country.json",
        "r",
        encoding="utf-8"
    ) as f:


        countries_dict = (
            json.load(f)
        )


        cc_dict = {

            key: []

            for key
            in countries_dict.keys()
        }


    asndb = pyasn.pyasn(
        "./tools/data/ipasn_20221212.dat"
    )


    ASname_dict = {}


    data = pd.read_csv(
        "./tools/data/"
        "GeoLite2-ASN-Blocks-IPv6.csv"
    )


    for _, line in data.iterrows():

        ASname_dict[
            line[
                "autonomous_system_number"
            ]
        ] = line[
            "autonomous_system_organization"
        ]


    with open(
        outf,
        "w",
        encoding="utf-8"
    ) as outf_f:


        with open(
            file_name,
            "r",
            encoding="utf-8"
        ) as f:


            lines = (
                f.read()
                .splitlines()
            )


            for ip in lines:


                geo = pyt.get(
                    ip
                )


                if geo in cc_dict:

                    cc_dict[
                        geo
                    ].append(
                        ip
                    )

                else:

                    cc_dict[
                        geo
                    ] = [
                        ip
                    ]


                asn, prefix = (
                    asndb.lookup(
                        ip
                    )
                )


                if asn is None:

                    asn = (
                        "Unknown"
                    )

                    as_name = (
                        "Unknown"
                    )

                else:

                    as_name = (
                        ASname_dict.get(
                            asn,
                            "Unknown"
                        )
                    )


                    if (
                        asn
                        in asn_dict
                    ):

                        asn_dict[
                            asn
                        ].append(
                            ip
                        )

                    else:

                        asn_dict[
                            asn
                        ] = [
                            ip
                        ]


                outf_f.write(

                    f"{ip},"
                    f"{geo},"
                    f"{asn},"
                    f"{as_name}\n"
                )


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

def load_banner_as_dict(
    banner_file
):

    all_data = {}


    with open(
        banner_file,
        "r",
        encoding="utf-8"
    ) as f:


        for line in f:


            s = line.strip()


            if not s:
                continue


            try:

                obj = json.loads(
                    s
                )


                if isinstance(
                    obj,
                    dict
                ):

                    all_data.update(
                        obj
                    )


            except Exception:

                continue


    print(
        f"📥 已加载 {len(all_data)} 条 IP 记录"
    )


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


def write_banner_from_dict(
    banner_file,
    all_data
):

    write_banner(
        banner_file,
        all_data
    )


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
    """
    仅保留至少一个新版 LLM module 成功的记录。

    新结构：

        data.llm100.status
        data.llm1337.status
        data.llm3000.status
        ...

    不检查旧：

        data.llm
    """

    filtered = grab_results.replace(
        "Hhitlist4-service_",
        "Hhitlist4-service-filter_",
        1
    )

    count = 0

    valid_modules = 0

    try:

        with open(
            grab_results,
            "r",
            encoding="utf-8"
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

                    obj = json.loads(
                        line
                    )

                except json.JSONDecodeError:
                    continue


                success = False


                for (
                    module_name,
                    module_port,
                    module_data
                ) in iter_llm_modules(obj):

                    if (
                        module_data.get("status")
                        == "success"
                    ):

                        success = True

                        valid_modules += 1

                        break


                if not success:
                    continue


                # 保留原始完整 JSON
                dst.write(
                    line + "\n"
                )

                count += 1


        if count == 0:

            if os.path.exists(
                filtered
            ):
                os.remove(
                    filtered
                )

            print(
                "[-] no successful LLM zgrab results"
            )

            return False


        # filter 原子替换 service
        os.replace(
            filtered,
            grab_results
        )


        print(
            f"[+] successful zgrab records: {count}"
        )

        print(
            f"[+] successful LLM modules: {valid_modules}"
        )

        print(
            f"[+] service file replaced: {grab_results}"
        )


        return True


    except Exception:

        if os.path.exists(
            filtered
        ):
            os.remove(
                filtered
            )

        raise


def rDNS_with_threads_v4(
    inf,
    max_threads=10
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
            "nmap -4 -R -sn -Pn "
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


# def RIPE_geoid_v4():

#     data = pd.read_csv(
#         IPV4_RIPE_COUNTRY_CSV
#     )


#     pyt = pytricia.PyTricia(
#         32
#     )


#     for _, line in data.iterrows():

#         if (
#             line["prefixes"]
#             != "prefixes"
#         ):

#             pyt.insert(
#                 line["prefixes"],
#                 line["country code"]
#             )


#     return pyt


def distribution_analysis_v4(
    file_name
):

    outf = file_name.replace(
        "asset",
        "geo"
    )


    asn_dict = {}


    ccreader = geoip2.database.Reader('./tools/data/GeoLite2-Country.mmdb')


    with open(
        "./tools/data/CC-Country.json",
        "r",
        encoding="utf-8"
    ) as f:


        countries_dict = (
            json.load(f)
        )


        cc_dict = {

            key: []

            for key
            in countries_dict.keys()
        }


    asndb = pyasn.pyasn(
        IPASN_DB
    )


    ASname_dict = {}


    data = pd.read_csv(
        IPV4_GEOLITE_ASN_CSV
    )


    for _, line in data.iterrows():

        ASname_dict[
            line[
                "autonomous_system_number"
            ]
        ] = line[
            "autonomous_system_organization"
        ]


    with open(
        outf,
        "w",
        encoding="utf-8"
    ) as outf_f:


        with open(
            file_name,
            "r",
            encoding="utf-8"
        ) as f:


            lines = (
                f.read()
                .splitlines()
            )


            for ip in lines:


                try:
                    response = ccreader.country(ip)            
                    geo = response.country.iso_code
                except Exception:
                    geo = 'Unknown'


                if geo in cc_dict:

                    cc_dict[
                        geo
                    ].append(
                        ip
                    )

                else:

                    cc_dict[
                        geo
                    ] = [
                        ip
                    ]


                asn, prefix = (
                    asndb.lookup(
                        ip
                    )
                )


                if asn is None:

                    asn = (
                        "Unknown"
                    )

                    as_name = (
                        "Unknown"
                    )

                else:

                    as_name = (
                        ASname_dict.get(
                            asn,
                            "Unknown"
                        )
                    )


                    if (
                        asn
                        in asn_dict
                    ):

                        asn_dict[
                            asn
                        ].append(
                            ip
                        )

                    else:

                        asn_dict[
                            asn
                        ] = [
                            ip
                        ]


                outf_f.write(

                    f"{ip},"
                    f"{geo},"
                    f"{asn},"
                    f"{as_name}\n"
                )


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

def run_v6():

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


    # ========================================================
    # Step 6
    # Nuclei PoC
    # ========================================================

    print(
        "complete IPv6 asset scanning, "
        "start PoC detection."
    )


    nuclei_summary(
        "./Nuclei/nuclei-templates"
    )


    nuclei_targets(
        banner_file,
        str(DATA_DIR)
    )


    run_nuclei_batches()

    banner_data = (
        load_banner_as_dict(
            banner_file
        )
    )


    merge_poc_to_banner(
        banner_data,
        data_folder=str(
            DATA_DIR
        )
    )


    write_banner(
        banner_file,
        banner_data
    )


    del banner_data

    gc.collect()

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


# ============================================================
# IPv4 主流程
# ============================================================


def run_v4(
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

    print(
        f"complete IPv4 part {part} asset scanning, "
        "start PoC detection."
    )

    nuclei_summary(
        "./Nuclei/nuclei-templates"
    )

    nuclei_targets(
        banner_file,
        str(IPV4_DATA_DIR)
    )

    run_nuclei_batches_v4()

    banner_data = load_banner_as_dict(
        banner_file
    )

    merge_poc_to_banner_v4(
        banner_data,
        data_folder=str(IPV4_DATA_DIR)
    )

    write_banner(
        banner_file,
        banner_data
    )

    del banner_data
    gc.collect()

    print(f"[+] IPv4 part {part} pipeline completed")


# ============================================================
# 参数入口
# ============================================================


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Unified IPv6/IPv4 LLM scanner. "
            "Use -6 for IPv6, or -4 -part N for IPv4."
        )
    )

    family = parser.add_mutually_exclusive_group(
        required=True
    )

    family.add_argument(
        "-6",
        "--ipv6",
        action="store_true",
        help="Run IPv6 LLM scanning."
    )

    family.add_argument(
        "-4",
        "--ipv4",
        action="store_true",
        help="Run IPv4 LLM scanning."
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

    args = parser.parse_args()

    if args.ipv6:
        if args.part is not None:
            parser.error("-part can only be used together with -4")

        if args.reuse_port_file or args.reuse_service_file:
            parser.error(
                "--reuse-port-file and --reuse-service-file "
                "are IPv4-only options"
            )

        print("[+] Scan mode: IPv6")
        run_v6()
        return

    if args.part is None:
        parser.error("-4 requires -part {1,2,3,4}")

    print(f"[+] Scan mode: IPv4 part {args.part}")

    run_v4(
        part=args.part,
        rate=args.rate,
        reuse_port_file=args.reuse_port_file,
        reuse_service_file=args.reuse_service_file
    )


if __name__ == "__main__":
    main()
