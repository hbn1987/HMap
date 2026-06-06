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

import argparse
import json
import logging
import os
import re
import sys
import traceback
import xml.etree.ElementTree as ET
from glob import glob
from typing import Any, Dict, List, Optional, Tuple
from collections import Counter
import tempfile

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

def iter_candidates_from_services(doc: Dict[str, Any], debug: bool=False, line_no: int=0) -> List[Tuple[str, str, str]]:
    """
    返回 [(matches_key, string, service_name), ...]
    候选整体严格按 Services 的出现顺序逐个服务生成；
    仅在“单个 TLS-like 服务内部”采用如下候选顺序：
      tls.jarm → x509.subject → x509.issuer → tls.banner → apache_os(仅 http/https) → http_header.server
      （附加：html_title / http_header.cookie / http_header.wwwauth）
    """
    cands: List[Tuple[str, str, str]] = []

    services = (doc.get("Services") or {}) if isinstance(doc, dict) else {}
    # Python 3.7+ 字典保持插入顺序；json.loads 也会保留对象成员顺序
    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            continue

        parts = svc_name.split("-", 1)
        proto = parts[0].lower()
        banner = svc.get("Banner") or ""

        # --- SMB：追加 Native OS / LAN Manager 候选（按服务出现顺序插入） ---
        if proto == "smb" and banner:
            os_val, lm_val = extract_smb_native_fields(banner)
            if os_val:
                cands.append(("smb.native_os", os_val, "smb"))
                cands.append(("smb_native_os", os_val, "smb"))  # 兼容无 matches 的文件名派生
                if debug:
                    log.debug("[line %d] +candidate SMB(native_os): %s", line_no, os_val[:200])
            if lm_val:
                cands.append(("smb.native_lm", lm_val, "smb"))
                cands.append(("smb_native_lm", lm_val, "smb"))
                if debug:
                    log.debug("[line %d] +candidate SMB(native_lm): %s", line_no, lm_val[:200])

        # --- 明文协议（ftp/ssh/smtp/imap/pop3/telnet/mysql 等；HTTP/HTTPS 另行处理） ---
        if proto in PROTO_MATCHES_MAP and banner:
            mkey = PROTO_MATCHES_MAP[proto]
            candidate = first_line(banner) if proto == "ssh" else banner
            if candidate.strip():
                cands.append((mkey, candidate.strip(), proto))
                if debug:
                    log.debug("[line %d] +candidate %s: %s", line_no, mkey, first_line(candidate))

        # --- TLS-like（仅 https / mysql）：在“同一服务内部”施加顺序 ---
        if is_tls_like(proto):
            # 1) JARM（最先）
            jarm = svc.get("Jarm") or svc.get("JARM") or svc.get("jarm")
            if isinstance(jarm, str) and jarm.strip():
                cands.append(("tls.jarm", jarm.strip(), proto))
                if debug:
                    log.debug("[line %d] +candidate tls.jarm: %s", line_no, jarm.strip())

            # 2) 获取 TLS Banner（https: TLS Banner 字段；mysql: Banner 中 SSL Certificate: 之后）
            tls_banner = None
            if proto == "https":
                tls_banner = get_tls_banner_https(svc)
            elif proto == "mysql":
                tls_banner = get_tls_banner_mysql_from_banner(banner)

            # 3) 从 TLS Banner 派生 x509.subject / x509.issuer，然后再追加 tls.banner 本体
            if isinstance(tls_banner, str) and tls_banner.strip():
                subj = extract_x509_subject(tls_banner)
                if subj:
                    cands.append(("x509.subject", subj, proto))
                    if debug:
                        log.debug("[line %d] +candidate x509.subject: %s", line_no, subj)

                iss = extract_x509_issuer(tls_banner)
                if iss:
                    cands.append(("x509.issuer", iss, proto))
                    if debug:
                        log.debug("[line %d] +candidate x509.issuer: %s", line_no, iss)

                cands.append(("tls.banner", tls_banner, proto))
                if debug:
                    log.debug("[line %d] +candidate tls.banner: %s", line_no, first_line(tls_banner))

            # 4) 仅 http/https：apache_os → http_header.server
            if proto in ("http", "https"):
                server_hdr = extract_server_header(banner)
                if server_hdr:
                    sh = server_hdr.strip()
                    if "apache" in sh.lower():
                        cands.append(("apache_os", sh, proto))
                        if debug:
                            log.debug("[line %d] +candidate apache_os: %s", line_no, sh)
                    cands.append(("http_header.server", sh, proto))
                    if debug:
                        log.debug("[line %d] +candidate http_header.server: %s", line_no, sh)

                # 附加 HTTP 线索（顺序置后）
                title_val = extract_body_title(svc)
                if title_val:
                    cands.append(("html_title", title_val, proto))
                    if debug:
                        log.debug("[line %d] +candidate html_title: %s", line_no, title_val[:200])

                for cookie_val in extract_set_cookie_values(banner):
                    cands.append(("http_header.cookie", cookie_val, proto))
                    if debug:
                        log.debug("[line %d] +candidate http_header.cookie: %s", line_no, cookie_val[:200])

                for auth_val in extract_www_auth_values(banner):
                    cands.append(("http_header.wwwauth", auth_val, proto))
                    if debug:
                        log.debug("[line %d] +candidate http_header.wwwauth: %s", line_no, auth_val[:200])

    if debug:
        log.debug("[line %d] total candidates: %d (service-order)", line_no, len(cands))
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

        # 统计各服务命中次数
        self.service_hit_counter = Counter()

    def match_first(self, candidates: List[Tuple[str, str, str]], debug: bool=False, line_no: int=0) -> Optional[Dict[str, str]]:
        seen = set()
        reported_groups: set = set()

        for mkey, s, svcname in candidates:
            key = (mkey, s)
            if key in seen:
                continue
            seen.add(key)

            fps = self.index.get(mkey, [])
            if debug:
                log.debug("[line %d] try group '%s' (fingerprints=%d)", line_no, mkey, len(fps))

            for i, fp in enumerate(fps):
                res = fp.match(s)
                if not res:
                    continue

                vp = pick_vendor_product(res)  # 仅 HW/OS
                if not vp:
                    if debug:
                        log.debug("[line %d]   matched but no HW/OS vendor/product extracted (skip)", line_no)
                    continue

                if debug and mkey not in reported_groups:
                    sample = s if len(s) <= 200 else (s[:200] + " …")
                    log.debug("[line %d]  GROUP '%s' HIT example: regex=%r | service=%s | banner=%r",
                              line_no, mkey, fp.pattern_str, svcname, sample)
                    reported_groups.add(mkey)

                vendor, product = vp
                out = {"vendor": vendor, "product": product, "service": svcname}
                dev = pick_device(res)  # 优先 HW，再 OS
                if dev:
                    out["device"] = dev

                # 记录命中次数
                self.service_hit_counter[svcname] += 1

                if debug:
                    log.debug("[line %d]  => EMIT %s", line_no, out)
                return out

            if debug:
                log.debug("[line %d] group '%s' no usable match", line_no, mkey)
        if debug:
            log.debug("[line %d] no match at all", line_no)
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

# ---------- 主流程 ----------
def process_stream(args):
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s.%(msecs)03d [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )
    logging.Formatter.converter = lambda *x: __import__('time').localtime()

    dbs = load_all_dbs(args.xml_dir)
    matcher = Matcher(dbs)

    fin = sys.stdin if args.input == "-" else open(args.input, "r", encoding="utf-8", errors="ignore")
    fout = sys.stdout if args.output == "-" else open(args.output, "w", encoding="utf-8")
    funm = None
    if args.unmatched_output:
        funm = open(args.unmatched_output, "w", encoding="utf-8")

    n_in = n_out = n_unm = 0
    try:
        for line_no, line in enumerate(fin, start=1):
            n_in += 1
            raw = line.rstrip("\n")
            s = raw.strip()
            if not s:
                continue

            debug_line = args.debug_sample > 0 and line_no <= args.debug_sample

            try:
                one = json.loads(s)
            except Exception:
                if funm:
                    funm.write(raw + "\n"); n_unm += 1
                if debug_line:
                    log.debug("[line %d] JSON parse failed; sent to unmatched", line_no)
                continue

            if not isinstance(one, dict) or len(one) != 1:
                if funm:
                    funm.write(raw + "\n"); n_unm += 1
                if debug_line:
                    log.debug("[line %d] not single-key dict; sent to unmatched", line_no)
                continue

            ip, doc = next(iter(one.items()))
            if not isinstance(doc, dict):
                if funm:
                    funm.write(raw + "\n"); n_unm += 1
                if debug_line:
                    log.debug("[line %d] value not dict; sent to unmatched", line_no)
                continue

            candidates = iter_candidates_from_services(doc, debug=debug_line, line_no=line_no)
            rec = matcher.match_first(candidates, debug=debug_line, line_no=line_no)
            if rec:
                fields = build_os_fields_from_match(rec)

                fout.write(json.dumps({"ip": ip, "fields": fields}, ensure_ascii=False) + "\n")
                n_out += 1
            else:
                if funm:
                    funm.write(raw + "\n")
                    n_unm += 1

            if n_in % 10000 == 0:
                log.info("progress: processed=%d, emitted=%d, unmatched=%d", n_in, n_out, n_unm)
    finally:
        if fin is not sys.stdin:
            fin.close()
        if fout is not sys.stdout:
            fout.close()
        if funm:
            funm.close()

        # 输出命中统计（仅在 DEBUG 或 --debug-sample>0 时）
        if args.log_level.upper() == "DEBUG" or args.debug_sample > 0:
            log.info("---- Per-service match count ----")
            for svc, cnt in sorted(matcher.service_hit_counter.items(), key=lambda x: -x[1]):
                log.info("%-10s  %d", svc, cnt)

        log.info("done: processed=%d, emitted=%d, unmatched=%d", n_in, n_out, n_unm)

def Recog_process(input_path: str) -> list[str]:
    """
    读取 input JSONL 文件并逐行匹配：
      - 若命中：回写 {"OS": {"Device Type": ..., "OS": ...}} 到该 IP 节点
      - 若未命中：保持原样
    结束后原子替换原始 input 文件。
    返回：未命中 IP 的 list（仅包含格式正确且能解析出 IP 的行）

    """
    # 固定配置
    xml_dir = "tools/data/recog_xml"
    log_level = "INFO"
    debug_sample = 0

    logging.basicConfig(
        level=getattr(logging, log_level.upper(), logging.INFO),
        format="%(asctime)s.%(msecs)03d [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )
    logging.Formatter.converter = lambda *x: __import__('time').localtime()
    log = logging.getLogger()

    dbs = load_all_dbs(xml_dir)
    matcher = Matcher(dbs)

    abs_path = os.path.abspath(input_path)
    in_dir = os.path.dirname(abs_path)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp_pyrecog_", dir=in_dir, text=True)
    os.close(fd)

    unmatched_ips: list[str] = []

    n_in = n_hit = n_unm = 0
    try:
        with open(abs_path, "r", encoding="utf-8", errors="ignore") as fin, \
             open(tmp_path, "w", encoding="utf-8") as ftmp:
            for line_no, line in enumerate(fin, start=1):
                n_in += 1
                raw = line.rstrip("\n")
                s = raw.strip()
                if not s:
                    ftmp.write(raw + "\n")
                    continue

                debug_line = debug_sample > 0 and line_no <= debug_sample

                # 尝试解析 JSON
                try:
                    one = json.loads(s)
                except Exception:
                    ftmp.write(raw + "\n")
                    continue

                if not isinstance(one, dict) or len(one) != 1:
                    ftmp.write(raw + "\n")
                    continue

                ip, doc = next(iter(one.items()))
                if not isinstance(doc, dict):
                    ftmp.write(raw + "\n")
                    continue

                # 匹配识别
                candidates = iter_candidates_from_services(doc, debug=debug_line, line_no=line_no)
                rec = matcher.match_first(candidates, debug=debug_line, line_no=line_no)

                if rec:
                    fields = build_os_fields_from_match(rec)
                    doc.setdefault("OS", {})
                    if not isinstance(doc["OS"], dict):
                        doc["OS"] = {}
                    doc["OS"]["Device Type"] = fields["OS"]["Device Type"]
                    doc["OS"]["OS"] = fields["OS"]["OS"]
                    n_hit += 1
                else:
                    unmatched_ips.append(ip)
                    n_unm += 1


                # 写回
                ftmp.write(json.dumps({ip: doc}, ensure_ascii=False) + "\n")

                if n_in % 10000 == 0:
                    log.info("[recog progress]: processed=%d, matched=%d, unmatched=%d", n_in, n_hit, n_unm)

        # 原子替换
        os.replace(tmp_path, abs_path)
        log.info("inplace written: %s", abs_path)
        log.info("[done recog progress]: processed=%d, matched=%d, unmatched=%d", n_in, n_hit, n_unm)

        return unmatched_ips

    except Exception as e:
        log.error("error: %s", e)
        try:
            os.remove(tmp_path)
        except Exception:
            pass
        raise



# def main():
#     ap = argparse.ArgumentParser(description="Recog-like matcher (HW>OS; anchors removed; service-order candidates; HTTPS-like only https/mysql; x509 from TLS; debug logging; per-service hit stats)")
#     ap.add_argument("--xml-dir", required=True, help="Path to Rapid7 recog/xml directory")
#     ap.add_argument("--input", required=True, help="Input JSONL file; use '-' for stdin")
#     ap.add_argument("--output", required=True, help="Output JSONL file; use '-' for stdout")
#     ap.add_argument("--unmatched-output", required=True, help="Output JSONL file for unmatched raw lines")
#     ap.add_argument("--log-level", default="INFO", help="Logging level: DEBUG, INFO, WARNING, ERROR (default: INFO)")
#     ap.add_argument("--debug-sample", type=int, default=0, help="Print detailed candidate/match logs for first N lines (default: 0)")
#     args = ap.parse_args()
#     process_stream(args)

if __name__ == "__main__":
    # try:
    #     main()
    # except KeyboardInterrupt:
    #     pass
    # except Exception:
    #     traceback.print_exc()
    #     sys.exit(1)
    ips = Recog_process()
    print(ips[:10])  # 仅打印前 100 个未命中 IP
