#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
- 读取 JSONL：每行一个 { "<ip>": { "Services": {...} } }
- 使用 Rapid7 Recog XML 指纹库（--xml-dir 指向 recog/xml）
- 加载阶段（仅 HW/OS）：
  * 仅保留包含 hw.vendor+hw.product 或 os.vendor+os.product 成对字段的指纹
  * 丢弃静态 value="0" 的成对字段
  * 去锚 + 容错修复：移除首/尾锚；若结尾为孤立 '\' 则移除；若非法以 '?(' 开头则前置 '(?:)'
  * 指纹按 HW > OS 排序
- 候选提取与顺序：
  * 按输入中 Services 的出现顺序逐项处理，先遇到哪个服务就先用哪个服务的候选
  * 对于 TLS-like(https/mysql) 的单个服务内部，候选顺序：
        1) tls.jarm
        2) x509.subject
        3) x509.issuer
        4) tls.banner
        5) apache_os（仅 http/https，基于 Server: Apache）
        6) http_header.server
        7) html_title / http_header.cookie / http_header.wwwauth
  * 其它明文协议（ftp/ssh/smtp/imap/pop3/telnet/mysql …）直接用其 banner（ssh 用首行）
  * SMB 另提取 “Native OS / LAN Manager” 两种候选
- 日志：
  * --log-level：DEBUG/INFO/WARNING/ERROR（默认 INFO）
  * --debug-sample N：仅对前 N 行打印候选/匹配细节
  * Debug 时每个命中 group 打印一次【命中正则 + banner 示例 + 服务名称】
  * 统计各服务命中次数：处理结束时输出每个 service 命中数量（仅 debug 模式或设置了 --debug-sample）
"""

import json
import logging
import os
import re
import sys
import xml.etree.ElementTree as ET
from glob import glob
from typing import Any, Dict, List, Optional, Tuple, Mapping
from collections import Counter
import tempfile

from .Firmware import Firmware_detection


log = logging.getLogger("pyrecog")

# ---------- Regex flags ----------
FLAG_MAP = {
    "REG_ICASE": re.IGNORECASE,
    "REG_MULTILINE": re.MULTILINE,
    "REG_DOTALL": re.DOTALL,
    "i": re.IGNORECASE,
    "m": re.MULTILINE,
    "s": re.DOTALL,
}

def relax_anchors(pattern: str) -> str:
    if not pattern:
        return pattern
    p = pattern.strip()
    # leading anchors
    while True:
        changed = False
        if p.startswith("^"):
            p = p[1:]; changed = True
        if p.startswith(r"\A"):
            p = p[2:]; changed = True
        if not changed:
            break
    # trailing anchors
    while True:
        changed = False
        if p.endswith("$"):
            p = p[:-1]; changed = True
        if p.endswith(r"\Z") or p.endswith(r"\z"):
            p = p[:-2]; changed = True
        if not changed:
            break
    return p

def preprocess_pattern_for_python(pattern: str) -> str:
    """
    使 Recog/Ruby 风格的 regex 更适配 Python re：
      - 去锚
      - 尾部孤立反斜杠（bad escape at end）：去掉末尾 '\'
      - 非法开头 '?('（nothing to repeat）：前置一个空的非捕获组 '(?:)'
    """
    p = relax_anchors(pattern or "")
    # 去掉末尾孤立反斜杠
    if p.endswith("\\"):
        p = p[:-1]
    # 修复非法 '?(' 开头
    if p.startswith("?") and not p.startswith(("?:", "?=", "?!", "?P<", "?<")):
        p = "(?:)" + p
    return p

def compile_regex(pattern: str, flags: Optional[str]) -> Tuple[re.Pattern, str]:
    """
    返回 (compiled_regex, fixed_pattern_str)
    """
    fixed = preprocess_pattern_for_python(pattern)
    f = 0
    if flags:
        for token in re.split(r"[|,\s]+", flags.strip()):
            if token in FLAG_MAP:
                f |= FLAG_MAP[token]
    try:
        return re.compile(fixed, f), fixed
    except re.error as e:
        log.warning("regex compile failed: %r flags=%r err=%s", fixed, flags, e)
        return re.compile(r"(?!)"), fixed  # 永不匹配，仍回传 fixed 供 debug 打印

# ---------- 身份优先级与筛选（HW > OS） ----------
PRIO_PAIRS = [
    ("hw.vendor", "hw.product"),   # 更高优先级
    ("os.vendor", "os.product"),
]

def infer_identity_priority(params: List[Dict[str, Any]]) -> Optional[int]:
    """
    仅保留含有 hw.* 或 os.* 的指纹：
      1: hw.vendor+hw.product
      2: os.vendor+os.product
      None: 其它（包括 service.*）
    """
    names = {p.get("name") for p in params if isinstance(p, dict)}
    if {"hw.vendor", "hw.product"} <= names:
        return 1
    if {"os.vendor", "os.product"} <= names:
        return 2
    return None

def static_zero_pair_exists(params: List[Dict[str, Any]]) -> bool:
    stat = {p.get("name"): p.get("value") for p in params if "name" in p and "value" in p}
    for a, b in PRIO_PAIRS:
        va, vb = stat.get(a), stat.get(b)
        if va is not None and vb is not None:
            if str(va).strip() == "0" or str(vb).strip() == "0":
                return True
    return False

def pick_vendor_product(res: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """
    仅从 HW/OS 层提取 vendor/product，优先 HW，再 OS
    """
    def ok(v: str, p: str) -> bool:
        return bool(v) and bool(p) and v != "0" and p != "0"

    v, p = str(res.get("hw.vendor", "")).strip(), str(res.get("hw.product", "")).strip()
    if ok(v, p):
        return v, p

    v, p = str(res.get("os.vendor", "")).strip(), str(res.get("os.product", "")).strip()
    if ok(v, p):
        return v, p

    return None

def pick_device(res: Dict[str, Any]) -> Optional[str]:
    """
    设备优先级：hw.device → os.device；要求非空且不为 '0'
    """
    for k in ("hw.device", "os.device"):
        val = str(res.get(k, "")).strip()
        if val and val != "0":
            return val
    return None

# ---------- 指纹与数据库 ----------
class Fingerprint:
    __slots__ = ("regex", "pattern_str", "params", "identity_priority")
    def __init__(self, regex: re.Pattern, pattern_str: str, params: List[Dict[str, Any]], identity_priority: int):
        self.regex = regex
        self.pattern_str = pattern_str  # 供 debug 打印的修复后正则
        self.params = params or []
        self.identity_priority = identity_priority

    def match(self, s: str) -> Optional[Dict[str, Any]]:
        m = self.regex.search(s)
        if not m:
            return None
        groups = m.groups()
        out: Dict[str, Any] = {}
        for p in self.params:
            name = p.get("name")
            if not name:
                continue
            if "value" in p:
                val = str(p["value"])
            else:
                try:
                    pos = int(p.get("pos", 0))
                except Exception:
                    pos = 0
                val = m.group(0) if pos == 0 else (groups[pos - 1] if 1 <= pos <= len(groups) else "")
            out[name] = val

        def interp(v: str) -> str:
            def repl(mo: re.Match) -> str:
                key = mo.group(1)
                return str(out.get(key, "-"))
            return re.sub(r"\{([^}]+)\}", repl, v)

        for k, v in list(out.items()):
            if isinstance(v, str) and "{" in v and "}" in v:
                out[k] = interp(v)
        return out

class FingerprintDB:
    def __init__(self, path: str):
        self.path = path
        self.matches: str = ""
        self.fingerprints: List[Fingerprint] = []

    def load(self):
        tree = ET.parse(self.path)
        root = tree.getroot()
        self.matches = root.attrib.get("matches", "") or os.path.splitext(os.path.basename(self.path))[0]

        kept: List[Fingerprint] = []
        for fp in root.findall("fingerprint"):
            pattern = fp.attrib.get("pattern", "")
            flags = fp.attrib.get("flags", "")
            regex, fixed = compile_regex(pattern, flags)

            params: List[Dict[str, Any]] = []
            for pm in fp.findall("param"):
                d: Dict[str, Any] = dict(pm.attrib)
                if "pos" in d:
                    try:
                        d["pos"] = int(d["pos"])
                    except Exception:
                        pass
                params.append(d)

            prio = infer_identity_priority(params)  # 仅 HW/OS
            if prio is None:
                continue
            if static_zero_pair_exists(params):
                continue

            kept.append(Fingerprint(regex, fixed, params, prio))

        kept.sort(key=lambda f: f.identity_priority)  # hw(1) > os(2)
        self.fingerprints = kept

def load_all_dbs(xml_dir: str) -> List[FingerprintDB]:
    xml_paths = sorted(glob(os.path.join(xml_dir, "**", "*.xml"), recursive=True))
    dbs: List[FingerprintDB] = []
    for p in xml_paths:
        try:
            db = FingerprintDB(p)
            db.load()
            if db.fingerprints:
                dbs.append(db)
        except Exception as e:
            log.warning("failed to load XML %s: %s", p, e)
    log.info("loaded %d non-empty XML databases from %s", len(dbs), xml_dir)
    return dbs

# ---------- 候选提取 ----------
PROTO_MATCHES_MAP = {
    "ftp": "ftp.banner",
    "ssh": "ssh.banner",
    "smtp": "smtp.banner",
    "imap": "imap4.banner",
    "pop3": "pop3.banner",
    "telnet": "telnet.banner",
    "mysql": "mysql.banner",
    # http/https 单独处理（但不改变服务总体顺序）
}

# SMB “Native OS / LAN Manager” 字段匹配器
SMB_NATIVE_OS_RE = re.compile(
    r"^\s*(?:Native\s+OS|OS)\s*:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE
)
SMB_NATIVE_LM_RE = re.compile(
    r"^\s*Native\s+(?:LAN\s+Manager|LM)\s*:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE
)

def extract_smb_native_fields(banner: str):
    os_m = SMB_NATIVE_OS_RE.search(banner or "")
    lm_m = SMB_NATIVE_LM_RE.search(banner or "")
    os_val = os_m.group(1).strip() if os_m else None
    lm_val = lm_m.group(1).strip() if lm_m else None
    return os_val, lm_val

SERVER_HDR_RE = re.compile(r"^Server:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
SUBJECT_RE   = re.compile(r"^\s*Subject:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
ISSUER_RE    = re.compile(r"^\s*Issuer:\s*(.+?)\s*$",  re.IGNORECASE | re.MULTILINE)
COOKIE_RE = re.compile(r"^Set-Cookie:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
WWWAUTH_RE = re.compile(r"^WWW-Authenticate:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)

TPLink_Router_RE = re.compile(
    r"web-static/js/su/su\.js",
    re.IGNORECASE | re.MULTILINE
)

ZLD_Router_RE = re.compile(
    r"ext-js/app/common/zld_product_spec\.js",
    re.IGNORECASE | re.MULTILINE
)

def match_builtin_http_body(s: str, svcname: str) -> Optional[Dict[str, str]]:
    """
    Built-in HTTP/HTTPS body fingerprints.
    Return a recog-like result:
      {"vendor": ..., "product": ..., "service": ..., "device": ...}
    """
    if not isinstance(s, str) or not s:
        return None

    if TPLink_Router_RE.search(s):
        return {
            "vendor": "TP-Link",
            "product": "TP-Link",
            "service": svcname,
            "device": "Router"
        }

    if ZLD_Router_RE.search(s):
        return {
            "vendor": "Zyxel",
            "product": "Zyxel",
            "service": svcname,
            "device": "Firewall"
        }

    return None

def extract_server_header(s: str) -> Optional[str]:
    m = SERVER_HDR_RE.search(s or "")
    return m.group(1).strip() if m else None

def extract_x509_subject(s: str) -> Optional[str]:
    m = SUBJECT_RE.search(s or "")
    return m.group(1).strip() if m else None

def extract_x509_issuer(s: str) -> Optional[str]:
    m = ISSUER_RE.search(s or "")
    return m.group(1).strip() if m else None

def extract_set_cookie_values(s: str):
    return [m.group(1).strip() for m in COOKIE_RE.finditer(s or "")]

def extract_www_auth_values(s: str):
    return [m.group(1).strip() for m in WWWAUTH_RE.finditer(s or "")]

def extract_body_title(svc_obj: dict) -> Optional[str]:
    key = "Body Title"
    v = svc_obj.get(key)
    if isinstance(v, str) and v.strip():
        return v.strip()
    return None

def first_line(s: str) -> str:
    return s.splitlines()[0].strip() if s else ""

# 仅把 https 和 mysql 视为 TLS-like 协议
def is_tls_like(proto: str) -> bool:
    TLS_LIKE = {"https", "mysql"}
    return proto in TLS_LIKE

# https: 从服务对象的 "TLS Banner"
def get_tls_banner_https(svc_obj: Dict[str, Any]) -> Optional[str]:
    if not isinstance(svc_obj, dict):
        return None
    for key in svc_obj.keys():
        if isinstance(key, str) and key.lower() == "tls banner":
            v = svc_obj.get(key)
            if isinstance(v, str) and v.strip():
                return v
    return None

# mysql: 从 Banner 中 "SSL Certificate:" 之后整段
_TLS_CERT_SPLIT_RE = re.compile(r"SSL Certificate\s*:\s*", re.IGNORECASE)
def get_tls_banner_mysql_from_banner(banner: str) -> Optional[str]:
    if not isinstance(banner, str) or not banner:
        return None
    m = _TLS_CERT_SPLIT_RE.split(banner, maxsplit=1)
    if len(m) == 2:
        tail = m[1].strip()
        return tail if tail else None
    return None


TARGET_PROBE_VENDORS = {
    "FortiGate",
    "MikroTik",
    "TP-LINK",
    "Juniper",
    "Zyxel",
}


def extract_http_like_ports(doc: Dict[str, Any]) -> List[int]:
    """
    从当前 IP 的 Services 中提取 http-like 服务端口：
      http-80   -> 80
      https-443 -> 443
      http-8080 -> 8080
      https-8443 -> 8443

    只返回 proto 为 http 或 https 的端口。
    """
    ports: List[int] = []

    if not isinstance(doc, dict):
        return ports

    services = doc.get("Services") or {}
    if not isinstance(services, dict):
        return ports

    for svc_name in services.keys():
        if not isinstance(svc_name, str):
            continue

        parts = svc_name.split("-", 1)
        proto = parts[0].lower().strip()

        if proto not in {"http", "https"}:
            continue

        if len(parts) != 2:
            continue

        try:
            port = int(parts[1])
        except Exception:
            continue

        ports.append(port)

    # 去重并保持原始顺序
    seen = set()
    uniq_ports: List[int] = []

    for port in ports:
        if port in seen:
            continue
        seen.add(port)
        uniq_ports.append(port)

    return uniq_ports


def collect_probe_targets(ip: str, doc: Dict[str, Any], rec: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    如果 rec["vendor"] 属于目标 vendor 集合，
    则基于当前 IP 的 Services 提取所有 http/https 端口，返回：

      [
        {"vendor": vendor, "ip": ip, "port": 80},
        {"vendor": vendor, "ip": ip, "port": 443}
      ]

    注意：不改变 TARGET_PROBE_VENDORS。
    """
    if not isinstance(rec, dict):
        return []

    vendor = rec.get("vendor")

    if vendor not in TARGET_PROBE_VENDORS:
        return []

    ports = extract_http_like_ports(doc)

    targets: List[Dict[str, Any]] = []

    for port in ports:
        targets.append({
            "vendor": vendor,
            "ip": ip,
            "port": port,
        })

    return targets


def iter_candidates_from_services(
    doc: Dict[str, Any],
    debug: bool = False,
    line_no: int = 0
) -> List[Tuple[str, str, str]]:
    """
    返回 [(matches_key, string, service_name), ...]
    不解析 port。
    """
    cands: List[Tuple[str, str, str]] = []

    services = (doc.get("Services") or {}) if isinstance(doc, dict) else {}

    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            continue

        parts = str(svc_name).split("-", 1)
        proto = parts[0].lower().strip()

        banner = svc.get("Banner") or ""

        # --- SMB：Native OS / LAN Manager ---
        if proto == "smb" and banner:
            os_val, lm_val = extract_smb_native_fields(banner)

            if os_val:
                cands.append(("smb.native_os", os_val, "smb"))
                cands.append(("smb_native_os", os_val, "smb"))

            if lm_val:
                cands.append(("smb.native_lm", lm_val, "smb"))
                cands.append(("smb_native_lm", lm_val, "smb"))

        # --- 明文协议 ---
        if proto in PROTO_MATCHES_MAP and banner:
            mkey = PROTO_MATCHES_MAP[proto]
            candidate = first_line(banner) if proto == "ssh" else banner

            if candidate.strip():
                cands.append((mkey, candidate.strip(), proto))

        # --- TLS-like 协议：https/mysql ---
        if is_tls_like(proto):
            jarm = svc.get("Jarm") or svc.get("JARM") or svc.get("jarm")
            if isinstance(jarm, str) and jarm.strip():
                cands.append(("tls.jarm", jarm.strip(), proto))

            tls_banner = None
            if proto == "https":
                tls_banner = get_tls_banner_https(svc)
            elif proto == "mysql":
                tls_banner = get_tls_banner_mysql_from_banner(banner)

            if isinstance(tls_banner, str) and tls_banner.strip():
                subj = extract_x509_subject(tls_banner)
                if subj:
                    cands.append(("x509.subject", subj, proto))

                iss = extract_x509_issuer(tls_banner)
                if iss:
                    cands.append(("x509.issuer", iss, proto))

                cands.append(("tls.banner", tls_banner, proto))

        # --- HTTP/HTTPS Banner / Header / Title / Cookie / Auth ---
        if proto in ("http", "https"):
            if isinstance(banner, str) and banner.strip():
                cands.append(("http_body.banner", banner, proto))

            server_hdr = extract_server_header(banner)
            if server_hdr:
                sh = server_hdr.strip()

                if "apache" in sh.lower():
                    cands.append(("apache_os", sh, proto))

                cands.append(("http_header.server", sh, proto))

            title_val = extract_body_title(svc)
            if title_val:
                cands.append(("html_title", title_val, proto))

            for cookie_val in extract_set_cookie_values(banner):
                cands.append(("http_header.cookie", cookie_val, proto))

            for auth_val in extract_www_auth_values(banner):
                cands.append(("http_header.wwwauth", auth_val, proto))

    return cands

# ---------- 匹配器 ----------
class Matcher:
    def __init__(self, dbs: List[FingerprintDB]):
        self.index: Dict[str, List[Fingerprint]] = {}

        for db in dbs:
            self.index.setdefault(db.matches, []).extend(db.fingerprints)

        groups = sorted(self.index.keys())
        for g in groups:
            log.info("group %-22s count=%d", g, len(self.index[g]))

        self.service_hit_counter = Counter()

    def match_first(
        self,
        candidates: List[Tuple[str, str, str]],
        debug: bool = False,
        line_no: int = 0
    ) -> Optional[Dict[str, Any]]:
        seen = set()

        for mkey, s, svcname in candidates:
            key = (mkey, s, svcname)
            if key in seen:
                continue

            seen.add(key)

            # 内置 HTTP body 指纹，例如 TP-Link / Zyxel
            if mkey == "http_body.banner":
                res = match_builtin_http_body(s, svcname)
                if res:
                    self.service_hit_counter[svcname] += 1
                    return res

            fps = self.index.get(mkey, [])

            for fp in fps:
                res = fp.match(s)
                if not res:
                    continue

                vp = pick_vendor_product(res)
                if not vp:
                    continue

                vendor, product = vp

                out: Dict[str, Any] = {
                    "vendor": vendor,
                    "product": product,
                    "service": svcname,
                }

                dev = pick_device(res)
                if dev:
                    out["device"] = dev

                self.service_hit_counter[svcname] += 1

                return out

        return None

def build_os_fields_from_match(rec: Dict[str, str]) -> Dict[str, Any]:
    """
    输入 {"vendor": "...", "product": "...", "service": "...", "device"?: "..."}
    输出:
      {"OS": {"Device Type": device_type, "OS": os_info}}
    规则：
      - Device Type 写入时 **device 优先**，若无 device 则用 product
      - OS 写 vendor
    """
    vendor = (rec.get("vendor") or "").strip()
    product = (rec.get("product") or "").strip()
    device = (rec.get("device") or "").strip()

    device_type = device if device else product
    device_type = device_type[:1].upper() + device_type[1:]
    if device_type in {"RouterOS", "Broadband Router", "Broadband router"}:
        device_type = "Router"
    os_info = vendor
    if os_info == "Microsoft":
        os_info = "Microsoft Windows"

    return {"OS": {"Device Type": device_type or "Unknown", "OS": os_info or "Unknown"}}

def Recog_process(
    input_path: str,
    *,
    recog_batch_size: int = 1_000_000,
    probe_concurrency: int = 100,
    probe_timeout: float = 8.0,
    probe_retries: int = 1,
    show_probe_progress: bool = True,
) -> list[str]:
    """
    读取 JSONL 文件，执行 Recog 识别和固件主动探测，并原地更新文件。

    每处理完成 1,000,000 条 Recog 记录后：
      1. 对本批次收集到的目标执行一次 Firmware_detection；
      2. 固件探测成功时覆盖 doc["OS"]["OS"]；
      3. 固件探测失败时保留 Recog 的基础 OS；
      4. 将当前批次内容写入临时文件。

    文件结束时，不足 1,000,000 条的剩余记录也会执行一次探测。

    返回：
        未被 Recog 规则命中的 IP 列表。
    """

    xml_dir = "tools/data/recog_xml"
    log_level = "INFO"

    logging.basicConfig(
        level=getattr(
            logging,
            log_level.upper(),
            logging.INFO,
        ),
        format=(
            "%(asctime)s.%(msecs)03d "
            "[%(levelname)s] %(message)s"
        ),
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )

    logging.Formatter.converter = (
        lambda *args: __import__("time").localtime()
    )

    log = logging.getLogger()

    dbs = load_all_dbs(xml_dir)
    matcher = Matcher(dbs)

    abs_path = os.path.abspath(input_path)
    input_dir = os.path.dirname(abs_path) or "."

    fd, tmp_path = tempfile.mkstemp(
        prefix=".tmp_pyrecog_",
        dir=input_dir,
        text=True,
    )
    os.close(fd)

    unmatched_ips: list[str] = []

    n_in = 0
    n_hit = 0
    n_unmatched = 0
    n_probe_batches = 0
    n_probe_targets = 0
    n_probe_success = 0
    n_probe_failed = 0

    processed_since_flush = 0

    pending_items: list[dict[str, Any]] = []
    pending_probe_targets: list[Dict[str, Any]] = []

    pending_probe_target_keys: set[
        tuple[str, str, int]
    ] = set()

    def add_probe_targets(
        targets: Any,
    ) -> set[str]:
        nonlocal n_probe_targets

        target_ips: set[str] = set()

        if not targets:
            return target_ips

        for target in targets:
            vendor = str(
                target.get("vendor") or ""
            ).strip()

            ip = str(
                target.get("ip") or ""
            ).strip()

            port = int(
                target.get("port")
            )

            key = (
                vendor.lower(),
                ip,
                port,
            )

            target_ips.add(ip)

            if key in pending_probe_target_keys:
                continue

            pending_probe_target_keys.add(key)

            pending_probe_targets.append({
                "vendor": vendor,
                "ip": ip,
                "port": port,
            })

            n_probe_targets += 1

        return target_ips

    def flush_batch(
        ftmp: Any,
    ) -> None:
        nonlocal processed_since_flush
        nonlocal n_probe_batches
        nonlocal n_probe_success
        nonlocal n_probe_failed

        if not pending_items:
            return

        firmware_map: dict[str, str] = {}

        if pending_probe_targets:
            n_probe_batches += 1

            log.info(
                "[firmware batch]: "
                "batch=%d, "
                "recog_processed=%d, "
                "documents=%d, "
                "targets=%d",
                n_probe_batches,
                processed_since_flush,
                len(pending_items),
                len(pending_probe_targets),
            )

            try:
                firmware_map = Firmware_detection(
                    pending_probe_targets,
                    concurrency=probe_concurrency,
                    timeout=probe_timeout,
                    retries=probe_retries,
                    show_progress=show_probe_progress,
                )

                if not isinstance(
                    firmware_map,
                    dict,
                ):
                    firmware_map = {}

            except Exception:
                log.exception(
                    "Firmware_detection failed for "
                    "batch %d; keeping Recog OS results",
                    n_probe_batches,
                )

                firmware_map = {}

        for item in pending_items:
            ip = item["ip"]
            doc = item["doc"]

            firmware_version = str(
                firmware_map.get(ip) or ""
            ).strip()

            if firmware_version:
                doc.setdefault("OS", {})

                if not isinstance(
                    doc["OS"],
                    dict,
                ):
                    doc["OS"] = {}

                doc["OS"]["OS"] = firmware_version
                n_probe_success += 1

            elif item["has_probe_target"]:
                n_probe_failed += 1

            ftmp.write(
                json.dumps(
                    {ip: doc},
                    ensure_ascii=False,
                )
                + "\n"
            )

        pending_items.clear()
        pending_probe_targets.clear()
        pending_probe_target_keys.clear()

        processed_since_flush = 0

    try:
        with open(
            abs_path,
            "r",
            encoding="utf-8",
            errors="ignore",
        ) as fin, open(
            tmp_path,
            "w",
            encoding="utf-8",
        ) as ftmp:

            for line in fin:
                n_in += 1
                processed_since_flush += 1

                one = json.loads(
                    line
                )

                ip, doc = next(
                    iter(one.items())
                )

                candidates = (
                    iter_candidates_from_services(
                        doc
                    )
                )

                rec = matcher.match_first(
                    candidates
                )

                has_probe_target = False

                if rec:
                    fields = (
                        build_os_fields_from_match(
                            rec
                        )
                    )

                    doc.setdefault(
                        "OS",
                        {},
                    )

                    if not isinstance(
                        doc["OS"],
                        dict,
                    ):
                        doc["OS"] = {}

                    doc["OS"]["Device Type"] = (
                        fields["OS"]["Device Type"]
                    )

                    doc["OS"]["OS"] = (
                        fields["OS"]["OS"]
                    )

                    targets = collect_probe_targets(
                        ip,
                        doc,
                        rec,
                    )

                    if targets:
                        target_ips = add_probe_targets(
                            targets
                        )

                        has_probe_target = (
                            ip in target_ips
                        )

                    n_hit += 1

                else:
                    unmatched_ips.append(
                        ip
                    )

                    n_unmatched += 1

                pending_items.append({
                    "ip": ip,
                    "doc": doc,
                    "has_probe_target": (
                        has_probe_target
                    ),
                })

                if (
                    processed_since_flush
                    >= recog_batch_size
                ):
                    log.info(
                        "[recog progress]: "
                        "processed=%d, "
                        "matched=%d, "
                        "unmatched=%d, "
                        "pending_targets=%d",
                        n_in,
                        n_hit,
                        n_unmatched,
                        len(pending_probe_targets),
                    )

                    flush_batch(ftmp)

            if pending_items:
                log.info(
                    "[recog final batch]: "
                    "processed=%d, "
                    "pending_recog=%d, "
                    "pending_targets=%d",
                    n_in,
                    processed_since_flush,
                    len(pending_probe_targets),
                )

                flush_batch(ftmp)

            ftmp.flush()
            os.fsync(
                ftmp.fileno()
            )

        os.replace(
            tmp_path,
            abs_path,
        )

        log.info(
            "inplace written: %s",
            abs_path,
        )

        log.info(
            "[done recog progress]: "
            "processed=%d, "
            "matched=%d, "
            "unmatched=%d, "
            "probe_batches=%d, "
            "probe_targets=%d, "
            "firmware_success=%d, "
            "firmware_failed=%d",
            n_in,
            n_hit,
            n_unmatched,
            n_probe_batches,
            n_probe_targets,
            n_probe_success,
            n_probe_failed,
        )

        return unmatched_ips

    except Exception:
        log.exception(
            "Recog_process failed; "
            "the original input file was not replaced"
        )
        raise

    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(
                    tmp_path
                )
            except OSError as exc:
                log.warning(
                    "failed to remove temporary "
                    "file %s: %s",
                    tmp_path,
                    exc,
                )

if __name__ == "__main__":
    
    banner_file = "data/Hhitlist-banner_test.jsonl"
    unmatched_ips = Recog_process(banner_file)
    print("[+] unmatched ip count:", len(unmatched_ips))
