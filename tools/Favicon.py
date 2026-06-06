#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
异步提取 favicon 并写回已有 dict
输入: data = { "ip": { "Services": {...}, ... }, ... }
输出: 修改原 dict，在 http(s)-like 服务下添加 "Favicon Hash"
"""

import asyncio
import aiohttp
import uvloop
import base64
import re
import ssl
import logging
import mmh3
import time
from typing import Dict, Any, List, Optional, Tuple

# ---------- 默认参数 ----------
DEFAULT_CONCURRENCY = 3000
DEFAULT_CONN_LIMIT = 3000
DEFAULT_TIMEOUT_TOTAL = 5.0
DEFAULT_TIMEOUT_CONNECT = 1.5
DEFAULT_TIMEOUT_READ = 3.0
HTTP_LIKE_PREFIXES = ("http-", "https-")
PORT_RE = re.compile(r".*-(\d+)$")
LOG_EVERY = 100000  # 每多少个 IP 打印一次进度

asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())

# ---------- 工具函数 ----------
def wrap_host(ip: str) -> str:
    return f"[{ip}]" if ":" in ip and not ip.startswith("[") else ip

def mmh3_shodan(raw: bytes) -> int:
    b64 = base64.b64encode(raw).decode("ascii", errors="ignore")
    return mmh3.hash(b64) & 0xFFFFFFFF

def list_http_like_targets(meta: Dict[str, Any]) -> List[Tuple[str, int, str]]:
    """提取 http(s)-like 服务"""
    services = meta.get("Services", {}) or {}
    targets = []
    for sname in services.keys():
        if not isinstance(sname, str):
            continue
        low = sname.lower()
        if low.startswith(HTTP_LIKE_PREFIXES):
            m = PORT_RE.match(low)
            port = int(m.group(1)) if m else (443 if low.startswith("https-") else 80)
            scheme = "https" if low.startswith("https-") else "http"
            targets.append((scheme, port, sname))
    return targets

# ---------- 抓取 favicon ----------
async def fetch_favicon_hash(session: aiohttp.ClientSession, ip: str, scheme: str, port: int,
                             timeout: aiohttp.ClientTimeout) -> Optional[int]:
    host = wrap_host(ip)
    url = f"{scheme}://{host}:{port}/favicon.ico"
    try:
        async with session.get(url, timeout=timeout, ssl=False, allow_redirects=True) as resp:
            if 200 <= resp.status < 300:
                raw = await resp.read()
                if raw:
                    return mmh3_shodan(raw)
    except Exception:
        return None
    return None

async def process_one(sema: asyncio.Semaphore,
                      session: aiohttp.ClientSession,
                      ip: str, meta: Dict[str, Any],
                      timeout: aiohttp.ClientTimeout,
                      counter: dict):
    async with sema:
        counter["total"] += 1
        targets = list_http_like_targets(meta)
        for scheme, port, svc_name in targets:
            h = await fetch_favicon_hash(session, ip, scheme, port, timeout)
            if h is not None:
                meta.setdefault("Services", {}).setdefault(svc_name, {})["Favicon Hash"] = str(h)
                counter["success"] += 1
                break
        if counter["total"] % LOG_EVERY == 0:
            elapsed = time.time() - counter["t0"]
            rate = counter["total"] / elapsed if elapsed > 0 else 0.0
            print(f"[fetch favicon] done={counter['total']}/{counter['total_ips']} success={counter['success']} rate~{rate:.1f}/s")

async def runner_dict(data: Dict[str, Any]):
    """异步运行 favicon 探测并写回 dict"""
    connector = aiohttp.TCPConnector(limit=DEFAULT_CONN_LIMIT, ttl_dns_cache=300, force_close=False)
    timeout = aiohttp.ClientTimeout(total=DEFAULT_TIMEOUT_TOTAL,
                                    sock_connect=DEFAULT_TIMEOUT_CONNECT,
                                    sock_read=DEFAULT_TIMEOUT_READ)
    sema = asyncio.Semaphore(DEFAULT_CONCURRENCY)

    counter = {"total": 0, "success": 0, "t0": time.time(), "total_ips": len(data)}

    async with aiohttp.ClientSession(
        connector=connector,
        headers={"Connection": "keep-alive", "Accept": "*/*", "User-Agent": "fav-async/1.0"}
    ) as session:
        tasks = []
        for ip, meta in data.items():
            tasks.append(process_one(sema, session, ip, meta, timeout, counter))
        await asyncio.gather(*tasks, return_exceptions=True)

    elapsed = time.time() - counter["t0"]
    print(f"[done fetch favicon] total={counter['total']} success={counter['success']} elapsed={elapsed:.2f}s")

# ---------- 自定义异常处理 ----------
def loop_exception_handler(loop, context):
    exc = context.get("exception")
    msg = context.get("message", "")

    # 忽略 SSL 握手、SNI、TLS fatal error
    if isinstance(exc, ssl.SSLError):
        if "UNRECOGNIZED_NAME" in str(exc).upper():
            return
        if "SSLV3_ALERT_HANDSHAKE_FAILURE" in str(exc).upper():
            return
        if "TLSV1_ALERT_UNKNOWN_CA" in str(exc).upper():
            return
    # 忽略连接被重置/断开类异常
    if isinstance(exc, ConnectionResetError):
        return
    if "Fatal error on SSL protocol" in msg:
        return
    if "SSL error in data received" in msg:
        return
    if "exception was never retrieved" in msg:
        return

    # 其它异常按默认处理
    loop.default_exception_handler(context)

# ---------- 可调用函数 ----------
def fetch_favicons_in_dict(data: Dict[str, Any]) -> Dict[str, Any]:
    """
    并发探测每个 IP 的 http(s) 服务 favicon，
    若成功则写入 data[ip]["Services"][svc]["Favicon Hash"]。
    返回修改后的原 dict（原内容保留）。
    """
    logging.getLogger("asyncio").setLevel(logging.ERROR)
    logging.getLogger("aiohttp").setLevel(logging.ERROR)
    logging.getLogger("uvloop").setLevel(logging.ERROR)

    loop = asyncio.new_event_loop()
    loop.set_exception_handler(loop_exception_handler)
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(runner_dict(data))
    finally:
        loop.close()
    return data
