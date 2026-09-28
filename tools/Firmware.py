#!/usr/bin/env python3
"""Unified firmware probing API for network-device vendors.

Supported vendors
-----------------
- FortiGate
- MikroTik
- TP-Link
- Juniper
- Zyxel

Input record
------------
    {"vendor": "MikroTik", "ip": "2001:db8::1", "port": 80}

Public APIs
-----------
- probe_firmware_details_async(...): rich per-target results, including errors.
- probe_firmware_details(...): synchronous wrapper for rich results.
- probe_firmware_versions_async(...): compact ``{ip: firmware}`` mapping.
- probe_firmware_versions(...): synchronous compact mapping wrapper.
- probe_firmware_map(...): explicit external-call alias returning ``{ip: firmware}``.

Extension model
---------------
To add a vendor, implement ``VendorProbe`` and register it with
``@register_vendor("Canonical Name", "alias", ...)``. No dispatcher changes are
needed. See the comments above ``VendorProbe`` and the existing implementations.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import ipaddress
import json
import re
import sys
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
import email.utils
from urllib.parse import urljoin, urlsplit
import time

import aiohttp

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

FIRMWARE_LIB_DIR = HERE / "data" / "firmware_lib"

TPLINK_FINGERPRINT_FILE = (
    FIRMWARE_LIB_DIR / "tplink_fingerprint.json"
)

JUNIPER_FINGERPRINT_FILE = (
    FIRMWARE_LIB_DIR / "juniper_fingerprint.json"
)

ZYXEL_FINGERPRINT_FILE = (
    FIRMWARE_LIB_DIR / "zyxel_fingerprint.json"
)

FORTIGATE_FINGERPRINT_FILE = (
    FIRMWARE_LIB_DIR / "fortigate_fingerprint.json"
)

def load_json_library(path: Path) -> dict[str, Any]:
    """Load and minimally validate one local fingerprint library."""
    if not path.is_file():
        raise FileNotFoundError(f"fingerprint library not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"invalid fingerprint JSON: {path}: line {exc.lineno}, "
            f"column {exc.colno}: {exc.msg}"
        ) from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"fingerprint library root must be an object: {path}")
    return data


def nested_mapping(library: Mapping[str, Any], *path: str) -> dict[str, Any]:
    """Return a nested mapping as a plain dict, or an empty dict."""
    value: Any = library
    for key in path:
        if not isinstance(value, Mapping):
            return {}
        value = value.get(key)
    return dict(value) if isinstance(value, Mapping) else {}


def library_mapping(
    library: Mapping[str, Any],
    *names: str,
) -> dict[str, Any]:
    """兼容 JSON 中大写、下划线及小写字段名称。"""
    for name in names:
        value = library.get(name)
        if isinstance(value, dict):
            return dict(value)
    return {}


# =============================================================================
# Common target/URL helpers
# =============================================================================

HTTPS_PORT_PATTERN = re.compile(r"443")


def scheme_for_port(port: int) -> str:
    """Apply the requested rule: ports containing ``443`` use HTTPS."""
    return "https" if HTTPS_PORT_PATTERN.search(str(port)) else "http"


def normalize_ip(value: str) -> str:
    """Return an unbracketed IPv4/IPv6 address and reject malformed input."""
    raw = str(value or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    return str(ipaddress.ip_address(raw))


def url_host(ip: str) -> str:
    """Format an address for an RFC-compliant URL authority component."""
    addr = ipaddress.ip_address(normalize_ip(ip))
    return f"[{addr}]" if addr.version == 6 else str(addr)


def build_url(scheme: str, ip: str, port: int, path: str = "") -> str:
    """Build a valid IPv4/IPv6 URL."""
    if path and not path.startswith("/"):
        path = "/" + path
    return f"{scheme}://{url_host(ip)}:{int(port)}{path}"


def candidate_schemes(port: int, allow_fallback: bool) -> tuple[str, ...]:
    """Try the port-derived scheme first; optionally try the alternate scheme."""
    first = scheme_for_port(port)
    if not allow_fallback:
        return (first,)
    second = "http" if first == "https" else "https"
    return (first, second)


@dataclass(frozen=True, slots=True)
class Target:
    vendor: str
    ip: str
    port: int

    @classmethod
    def from_mapping(cls, row: Mapping[str, Any]) -> "Target":
        vendor = str(row.get("vendor") or "").strip()
        if not vendor:
            raise ValueError("missing vendor")
        ip = normalize_ip(str(row.get("ip") or ""))
        try:
            port = int(row.get("port"))
        except (TypeError, ValueError) as exc:
            raise ValueError("missing or invalid port") from exc
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range: {port}")
        return cls(vendor=vendor, ip=ip, port=port)


@dataclass(slots=True)
class ProbeContext:
    session: aiohttp.ClientSession
    semaphore: asyncio.Semaphore
    timeout: float
    retries: int
    allow_scheme_fallback: bool
    fortigate_max_days: float
    fortigate_top_k: int
    include_security: bool

    async def fetch(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Shared retrying HTTP GET used by all asynchronous adapters."""
        last_error = ""
        for attempt in range(self.retries + 1):
            try:
                async with self.semaphore:
                    async with self.session.get(
                        url,
                        headers=dict(headers or {}),
                        timeout=aiohttp.ClientTimeout(total=self.timeout),
                        allow_redirects=True,
                    ) as response:
                        if max_bytes is None:
                            body = await response.read()
                        else:
                            body = await response.content.read(max_bytes)
                        return {
                            "url": str(response.url),
                            "status": response.status,
                            "headers": dict(response.headers),
                            "body": body,
                            "error": "",
                        }
            except Exception as exc:  # network failures are result data, not fatal
                last_error = f"{type(exc).__name__}: {exc}"[:300]
                if attempt < self.retries:
                    await asyncio.sleep(min(0.25 * (attempt + 1), 1.0))
        return {"url": url, "status": None, "headers": {}, "body": b"", "error": last_error}


# =============================================================================
# Extensible vendor registry
# =============================================================================

class VendorProbe(ABC):
    """Base class for a vendor adapter.

    New-vendor checklist:
      1. subclass ``VendorProbe``;
      2. decorate it with ``@register_vendor(...)``;
      3. implement ``probe`` and return a rich result dictionary;
      4. implement ``firmware_label`` to produce the compact display string.

    The generic batch dispatcher, IPv4/IPv6 handling, concurrency, validation,
    deduplication and CLI then work automatically.
    """

    canonical_vendor: str = ""

    @abstractmethod
    async def probe(self, target: Target, ctx: ProbeContext) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def firmware_label(self, result: Mapping[str, Any]) -> str:
        raise NotImplementedError


_VENDOR_REGISTRY: dict[str, type[VendorProbe]] = {}


def _vendor_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.lower())


def register_vendor(canonical: str, *aliases: str):
    """Class decorator that registers a probe without modifying the dispatcher."""
    def decorator(cls: type[VendorProbe]) -> type[VendorProbe]:
        cls.canonical_vendor = canonical
        for name in (canonical, *aliases):
            _VENDOR_REGISTRY[_vendor_key(name)] = cls
        return cls
    return decorator


# =============================================================================
# MikroTik: preserve both WebFig endpoints and mismatch reporting
# =============================================================================

_MIKROTIK_VERSION_RE = re.compile(r'version:\s*"([^"]+)"')


@register_vendor("MikroTik", "RouterOS", "MicroTik")
class MikroTikProbe(VendorProbe):
    endpoints = {
        "roteros": "/webfig/roteros.info",
        "icons": "/webfig/icons.info",
    }

    async def probe(self, target: Target, ctx: ProbeContext) -> dict[str, Any]:
        details: dict[str, Any] = {
            "vendor": self.canonical_vendor,
            "ip": target.ip,
            "port": target.port,
            "scheme": scheme_for_port(target.port),
            "roteros_version": "",
            "icons_version": "",
            "final_version": "",
            "endpoint_results": {},
            "reachable": False,
            "error": "",
        }
        errors: list[str] = []
        for scheme in candidate_schemes(target.port, ctx.allow_scheme_fallback):
            endpoint_results: dict[str, Any] = {}
            for name, path in self.endpoints.items():
                response = await ctx.fetch(build_url(scheme, target.ip, target.port, path))
                text = response["body"].decode("utf-8", errors="replace")
                match = _MIKROTIK_VERSION_RE.search(text)
                version = match.group(1).strip() if match else ""
                endpoint_results[name] = {
                    "url": response["url"],
                    "status": response["status"],
                    "version": version,
                    "error": response["error"],
                }
                if response["status"] is not None:
                    details["reachable"] = True
                if response["error"]:
                    errors.append(f"{name}@{scheme}: {response['error']}")
                if name == "roteros" and version:
                    details["roteros_version"] = version
                if name == "icons" and version:
                    details["icons_version"] = version
            details["endpoint_results"].update(endpoint_results)
            if details["roteros_version"] or details["icons_version"]:
                details["scheme"] = scheme
                break

        rv, iv = details["roteros_version"], details["icons_version"]
        if rv and iv:
            details["final_version"] = rv if rv == iv else f"{rv} (roteros!={iv})"
        else:
            details["final_version"] = rv or iv
        details["error"] = "; ".join(errors)
        return details

    def firmware_label(
        self,
        result: Mapping[str, Any],
    ) -> str:
        """Return the primary RouterOS version for compact output."""

        version = str(
            result.get("roteros_version")
            or result.get("icons_version")
            or ""
        ).strip()

        return (
            f"MikroTik RouterOS {version}"
            if version
            else ""
        )

# =============================================================================
# TP-Link: preserve every original evidence/hash/model/OS output field
# =============================================================================

try:
    TPLINK_LIBRARY = load_json_library(
        TPLINK_FINGERPRINT_FILE
    )
    _TPLINK_LIBRARY_ERROR = ""
except Exception as exc:
    TPLINK_LIBRARY = {}
    _TPLINK_LIBRARY_ERROR = (
        f"{type(exc).__name__}: {exc}"
    )


# The normalized TP-Link JSON stores hashes under ``hash_indexes`` and
# resource paths under ``files``.  Keep legacy fallbacks for older libraries.
_hash_indexes = nested_mapping(TPLINK_LIBRARY, "hash_indexes")
ADVANCED_MENU_HASH = dict(
    _hash_indexes.get("advanced_menu_sha256")
    or library_mapping(TPLINK_LIBRARY, "ADVANCED_MENU_HASH", "advanced_menu_hash")
)
SU_JS_HASH = dict(
    _hash_indexes.get("su_js_sha256")
    or library_mapping(TPLINK_LIBRARY, "SU_JS_HASH", "su_js_hash")
)
SMBUI_APP_HASH = dict(
    _hash_indexes.get("smbui_app_sha256")
    or library_mapping(TPLINK_LIBRARY, "SMBUI_APP_HASH", "smbui_app_hash")
)
MODEL_OS_INFO = dict(
    TPLINK_LIBRARY.get("model_os_info")
    or library_mapping(TPLINK_LIBRARY, "MODEL_OS_INFO", "models")
)

_DEFAULT_TPLINK_PATHS = {
    "login": "/login.htm",
    "mobile_login": "/mobile_login.htm",
    "advanced_menu": (
        "/web-static/data/advanced.menu.json"
    ),
    "su_js": "/web-static/js/su/su.js",
    "smbui_app": (
        "/web-static/smbui/js/app.js"
    ),
}

json_paths: dict[str, str] = {}
for key, item in nested_mapping(TPLINK_LIBRARY, "files").items():
    if isinstance(item, Mapping) and item.get("path"):
        json_paths[str(key)] = str(item["path"])
if not json_paths:
    legacy_paths = TPLINK_LIBRARY.get("paths") or TPLINK_LIBRARY.get("PATHS")
    if isinstance(legacy_paths, Mapping):
        json_paths = {str(k): str(v) for k, v in legacy_paths.items() if v}
TPLINK_PATHS = {**_DEFAULT_TPLINK_PATHS, **json_paths}


_DEFAULT_TPLINK_FIELDS = [
    "url",
    "is_tplink_slp",
    "model",
    "model_source",
    "firmware_guess",
    "os_guess",
    "luci_guess",
    "kernel_guess",
    "libc_guess",
    "inference_source",
    "build_random",
    "login_status",
    "advanced_menu_status",
    "advanced_menu_model_field",
    "advanced_menu_sha256",
    "advanced_menu_hash_model",
    "su_js_status",
    "su_js_sha256",
    "su_js_family",
    "smbui_app_status",
    "smbui_app_sha256",
    "smbui_app_model",
    "evidence",
    "errors",
]

json_fields = (
    TPLINK_LIBRARY.get("output_fields")
    or TPLINK_LIBRARY.get("field_names")
    or TPLINK_LIBRARY.get("FIELD_NAMES")
)

if isinstance(json_fields, list):
    TPLINK_FIELD_NAMES = [
        str(item)
        for item in json_fields
        if item
    ]
else:
    TPLINK_FIELD_NAMES = (
        _DEFAULT_TPLINK_FIELDS
    )

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _first_regex(pattern: str, text: str) -> str:
    match = re.search(pattern, text, re.I | re.S)
    return match.group(1).strip() if match else ""


@register_vendor("TP-Link", "TP-LINK", "TPLINK")
class TPLinkProbe(VendorProbe):
    async def probe(self, target: Target, ctx: ProbeContext) -> dict[str, Any]:
        # Keep the exact original output schema and add common target metadata.
        result: dict[str, Any] = {key: "" for key in TPLINK_FIELD_NAMES}
        result.update({
            "vendor": self.canonical_vendor,
            "ip": target.ip,
            "port": target.port,
            "scheme": scheme_for_port(target.port),
            "reachable": False,
        })
        evidence: list[str] = []
        errors: list[str] = []

        if _TPLINK_LIBRARY_ERROR:
            errors.append(
                "fingerprint_library: "
                f"{_TPLINK_LIBRARY_ERROR}"
            )
        elif not (ADVANCED_MENU_HASH or SU_JS_HASH or SMBUI_APP_HASH):
            errors.append("fingerprint_library: TP-Link hash indexes are empty")

        for scheme in candidate_schemes(target.port, ctx.allow_scheme_fallback):
            base = build_url(scheme, target.ip, target.port, "/")
            result["url"] = base

            async def get(path: str) -> dict[str, Any]:
                return await ctx.fetch(urljoin(base, path.lstrip("/")))

            # 1. login.htm: SLP marker, model and build random value.
            response = await get(TPLINK_PATHS["login"])
            result["login_status"] = str(response["status"] or "error")
            result["reachable"] |= response["status"] is not None
            if response["error"]:
                errors.append(f"login@{scheme}: {response['error']}")
            if response["body"]:
                text = response["body"].decode("utf-8", errors="replace")
                if 'data-interface-type="SLP"' in text or "data-interface-type='SLP'" in text:
                    result["is_tplink_slp"] = "true"; evidence.append("/login.htm SLP marker")
                if "web-static/js/su/su.js" in text:
                    result["is_tplink_slp"] = "true"; evidence.append("/login.htm su.js ref")
                model = _first_regex(r'var\s+model\s*=\s*"([^"]*)"', text)
                if model and "<%=" not in model:
                    result["model"] = model
                    result["model_source"] = "/login.htm var model"
                    evidence.append(f"model={model}")
                random_values = sorted(set(re.findall(r"random=([0-9]{14})", text)))
                if random_values:
                    result["build_random"] = ",".join(random_values[:8])
                    evidence.append(f"random={result['build_random']}")

            # 2. mobile_login.htm: secondary TP-Link/build evidence.
            response = await get(TPLINK_PATHS["mobile_login"])
            result["reachable"] |= response["status"] is not None
            if response["body"]:
                text = response["body"].decode("utf-8", errors="replace")
                if "TP-LINK" in text.upper():
                    result["is_tplink_slp"] = "true"; evidence.append("mobile TP-LINK")
                if not result.get("build_random"):
                    random_values = sorted(set(re.findall(r"random=([0-9]{14})", text)))
                    if random_values:
                        result["build_random"] = ",".join(random_values[:8])

            # 3. advanced.menu.json: body hash and optional model field.
            response = await get(TPLINK_PATHS["advanced_menu"])
            result["advanced_menu_status"] = str(response["status"] or "error")
            if response["status"] == 200 and response["body"]:
                digest = _sha256(response["body"])
                result["advanced_menu_sha256"] = digest
                text = response["body"].decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(text)
                    adv_model = parsed.get("model", "") if isinstance(parsed, dict) else ""
                except Exception:
                    adv_model = _first_regex(r'"model"\s*:\s*"([^"]+)"', text)
                if adv_model:
                    result["advanced_menu_model_field"] = adv_model
                    evidence.append(f"adv model={adv_model}")
                    if not result.get("model"):
                        result["model"] = adv_model
                        result["model_source"] = "advanced.menu.json model"
                hash_model = ADVANCED_MENU_HASH.get(digest, "")
                if hash_model:
                    result["advanced_menu_hash_model"] = hash_model
                    result["model"] = hash_model
                    result["model_source"] = "advanced.menu.json sha256"
                    result["is_tplink_slp"] = "true"
                    evidence.append(f"adv hash={hash_model}")

            # 4. su.js family hash.
            response = await get(TPLINK_PATHS["su_js"])
            result["su_js_status"] = str(response["status"] or "error")
            if response["status"] == 200 and response["body"]:
                digest = _sha256(response["body"])
                result["su_js_sha256"] = digest
                family = SU_JS_HASH.get(digest, "")
                if family:
                    result["su_js_family"] = family
                    result["is_tplink_slp"] = "true"
                    evidence.append(f"su.js={family}")

            # 5. SMBUI app.js exact-model hash.
            response = await get(TPLINK_PATHS["smbui_app"])
            result["smbui_app_status"] = str(response["status"] or "error")
            if response["status"] == 200 and response["body"]:
                digest = _sha256(response["body"])
                result["smbui_app_sha256"] = digest
                model = SMBUI_APP_HASH.get(digest, "")
                if model:
                    result["smbui_app_model"] = model
                    result["is_tplink_slp"] = "true"
                    evidence.append(f"smbui={model}")
                    if result.get("model_source") != "advanced.menu.json sha256":
                        result["model"] = model
                        result["model_source"] = "smbui app.js sha256"

            # Preserve original firmware/OS/LuCI/kernel/libc inference.
            model = str(result.get("model") or "")

            trusted_model_sources = {
                "advanced.menu.json sha256",
                "smbui app.js sha256",
            }
            if model in MODEL_OS_INFO and result.get("model_source") in trusted_model_sources:
                info = MODEL_OS_INFO[model]

                if isinstance(info, Mapping):
                    result["firmware_confidence"] = "high"
                    result["firmware_guess"] = str(
                        info.get("fw")
                        or info.get("firmware")
                        or info.get("firmware_version")
                        or ""
                    )
                    result["os_guess"] = str(
                        info.get("os")
                        or info.get("operating_system")
                        or ""
                    )
                    result["luci_guess"] = str(
                        info.get("luci")
                        or info.get("luci_version")
                        or ""
                    )
                    result["kernel_guess"] = str(
                        info.get("kernel")
                        or info.get("kernel_version")
                        or ""
                    )
                    result["libc_guess"] = str(
                        info.get("libc")
                        or info.get("libc_version")
                        or ""
                    )
                    result["inference_source"] = (
                        "tplink_fingerprint.json"
                    )

            if result.get("firmware_guess") or result.get("model") or result.get("is_tplink_slp") == "true":
                result["scheme"] = scheme
                break

        result["evidence"] = "; ".join(evidence)
        result["errors"] = "; ".join(errors)
        return result

    def firmware_label(self, result: Mapping[str, Any]) -> str:
        firmware = str(result.get("firmware_guess") or "").strip()
        if not firmware:
            return ""
        model = str(result.get("model") or "").strip()
        prefix = f"TP-Link {model}" if model else "TP-Link"
        return f"{prefix} Firmware {firmware}"


# =============================================================================
# Juniper: preserve model, ETag timestamp, Last-Modified, status and error
# =============================================================================

try:
    JUNIPER_LIBRARY = load_json_library(
        JUNIPER_FINGERPRINT_FILE
    )
    _JUNIPER_LIBRARY_ERROR = ""
except Exception as exc:
    JUNIPER_LIBRARY = {}
    _JUNIPER_LIBRARY_ERROR = (
        f"{type(exc).__name__}: {exc}"
    )


_DEFAULT_JUNIPER_PATHS = {
    "css": "/assets/css/login.css",
    "gc": "/assets/js/conf/global_config.js",
    "js": (
        "/assets/js/conf/navigation/"
        "jwebschema.js"
    ),
    "cp": "/javascript/CacheParserWorker.js",
}


def _juniper_paths() -> dict[str, str]:
    files = JUNIPER_LIBRARY.get("files")

    if not isinstance(files, dict):
        return dict(_DEFAULT_JUNIPER_PATHS)

    key_mapping = {
        "css": "login.css",
        "gc": "global_config.js",
        "js": "jwebschema.js",
        "cp": "CacheParserWorker.js",
    }

    paths = dict(_DEFAULT_JUNIPER_PATHS)

    for short_name, file_name in key_mapping.items():
        item = files.get(file_name)

        if isinstance(item, Mapping):
            path = item.get("path")
            if path:
                paths[short_name] = str(path)

    return paths


JUNIPER_PATHS = _juniper_paths()

_JUNIPER_BASE_URL_RE = re.compile(
    r"""baseUrl\s*[:=]\s*
        ["']([^"']*jweb-srx\d+\.\d+[^"']*)["']
    """,
    re.I | re.X,
)

_JUNIPER_PRODUCT_RE = re.compile(r"window\.productVersion\s*=\s*'([^']+)'")
_JUNIPER_ETAG_RE = re.compile(r"^\d{10}$")

def _juniper_base_url(text: str) -> str:
    """从 global_config.js 提取 jweb-srx 主版本。"""
    match = _JUNIPER_BASE_URL_RE.search(text)

    if not match:
        # 兼容 JSON 或不同变量格式。
        match = re.search(
            r"(jweb-srx\d+\.\d+)",
            text,
            re.I,
        )

    if not match:
        return ""

    value = match.group(1)

    version_match = re.search(
        r"jweb-srx\d+\.\d+",
        value,
        re.I,
    )

    return (
        version_match.group(0).lower()
        if version_match
        else ""
    )


def _juniper_match_fingerprint(
    observed: Mapping[str, str],
) -> dict[str, Any]:
    """使用静态资源 SHA-256 组合匹配 Junos/J-Web 版本。

    匹配策略：
    1. 已获取且数据库中存在的字段必须相同；
    2. 每个相同字段累计分数；
    3. 更具区分度的 jwebschema/CacheParserWorker 权重更高；
    4. 分数相同时保留所有候选，避免伪造唯一版本。
    """
    fingerprints = JUNIPER_LIBRARY.get(
        "fingerprints",
        [],
    )

    if not isinstance(fingerprints, list):
        return {
            "status": "library_error",
            "identified_as": "",
            "versions": [],
            "score": 0,
            "candidates": [],
            "reason": (
                "fingerprints must be a list"
            ),
        }

    weights = {"css": 4, "gc": 5, "js": 6, "cp": 7, "baseUrl": 3}
    prefix_weights = {"css": 2, "gc": 2, "js": 3, "cp": 3}

    candidates: list[dict[str, Any]] = []

    for entry in fingerprints:
        if not isinstance(entry, Mapping):
            continue

        score = 0
        matched: list[str] = []
        conflict = False

        for key, weight in weights.items():
            actual = str(
                observed.get(key) or ""
            ).strip()
            expected = str(
                entry.get(key) or ""
            ).strip()

            if not actual:
                continue

            # A downloaded resource is positive evidence.  An entry that explicitly
            # lacks that resource cannot be an exact candidate.
            if expected:
                if actual.lower() != expected.lower():
                    prefix = str(entry.get(f"{key}_prefix") or "").lower()
                    if prefix and actual.lower().startswith(prefix):
                        score += prefix_weights.get(key, 1)
                        matched.append(f"{key}_prefix")
                        continue
                    conflict = True
                    break
                score += weight
                matched.append(key)
            else:
                prefix = str(entry.get(f"{key}_prefix") or "").lower()
                if prefix and actual.lower().startswith(prefix):
                    score += prefix_weights.get(key, 1)
                    matched.append(f"{key}_prefix")
                else:
                    conflict = True
                    break

        if conflict or score < 3:
            continue

        candidates.append({
            "identified_as": str(
                entry.get("identified_as") or ""
            ),
            "versions": list(
                entry.get("versions") or []
            ),
            "score": score,
            "matched_fields": matched,
        })

    if not candidates:
        return {
            "status": "no_match",
            "identified_as": "",
            "versions": [],
            "score": 0,
            "candidates": [],
            "reason": (
                "no matching static-resource "
                "fingerprint"
            ),
        }

    candidates.sort(
        key=lambda item: (
            int(item["score"]),
            len(item["matched_fields"]),
        ),
        reverse=True,
    )

    best_score = int(candidates[0]["score"])
    best = [
        item
        for item in candidates
        if int(item["score"]) == best_score
    ]

    # 多条记录可能属于同一个主版本标签。
    labels = list(dict.fromkeys(
        str(item["identified_as"])
        for item in best
        if item["identified_as"]
    ))

    versions = list(dict.fromkeys(
        str(version)
        for item in best
        for version in item["versions"]
    ))

    uses_prefix = any(
        any(str(field).endswith("_prefix") for field in item.get("matched_fields", []))
        for item in best
    )
    if len(labels) == 1:
        status = "unique" if len(versions) == 1 and not uses_prefix else "family"
        identified_as = labels[0]
    else:
        status = "ambiguous"
        identified_as = " / ".join(labels)

    return {
        "status": status,
        "identified_as": identified_as,
        "versions": versions,
        "score": best_score,
        "candidates": best,
        "reason": (
            "matched Juniper static-resource "
            "fingerprint library"
        ),
    }

@register_vendor(
    "Juniper",
    "J-Web",
    "Juniper Networks",
)
class JuniperProbe(VendorProbe):

    async def probe(
        self,
        target: Target,
        ctx: ProbeContext,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {
            "vendor": self.canonical_vendor,
            "ip": target.ip,
            "port": target.port,
            "scheme": scheme_for_port(target.port),
            "url": "",
            "host": target.ip,
            "model": "",
            "product_version": "",
            "fingerprint_version": "",
            "candidate_versions": [],
            "match_status": "",
            "match_score": 0,
            "matched_fields": [],
            "etag": "",
            "etag_utc": "",
            "last_modified": "",
            "status": 0,
            "reachable": False,
            "fingerprints": {},
            "resource_results": {},
            "library_file": str(
                JUNIPER_FINGERPRINT_FILE
            ),
            "library_error": (
                _JUNIPER_LIBRARY_ERROR
            ),
            "error": "",
        }

        errors: list[str] = []

        for scheme in candidate_schemes(
            target.port,
            ctx.allow_scheme_fallback,
        ):
            base = build_url(
                scheme,
                target.ip,
                target.port,
            )

            # 先访问根页面，保留旧版本直接暴露的
            # window.productVersion、ETag 等信息。
            root = await ctx.fetch(
                base + "/",
                headers={
                    "Accept": (
                        "text/html,"
                        "application/xhtml+xml,*/*"
                    )
                },
            )

            result["url"] = root["url"]
            result["status"] = (
                root["status"] or 0
            )
            result["reachable"] = (
                root["status"] is not None
            )

            if root["error"]:
                errors.append(
                    f"root@{scheme}: "
                    f"{root['error']}"
                )

            root_text = root["body"].decode(
                "utf-8",
                errors="replace",
            )

            product_match = (
                _JUNIPER_PRODUCT_RE.search(
                    root_text
                )
            )

            if product_match:
                product_version = (
                    product_match.group(1).strip()
                )
                result["model"] = product_version
                result["product_version"] = (
                    product_version
                )

            etag_raw = (
                root["headers"]
                .get("ETag", "")
                .strip('"')
                .strip("'")
            )

            result["etag"] = etag_raw
            result["last_modified"] = (
                root["headers"].get(
                    "Last-Modified",
                    "",
                )
            )

            if _JUNIPER_ETAG_RE.match(
                etag_raw
            ):
                result["etag_utc"] = (
                    datetime.fromtimestamp(
                        int(etag_raw),
                        tz=timezone.utc,
                    ).strftime(
                        "%Y-%m-%d %H:%M:%S UTC"
                    )
                )

            observed = {
                "css": "",
                "gc": "",
                "js": "",
                "cp": "",
                "baseUrl": "",
            }

            # 下载四个无需认证的静态指纹资源。
            for key, path in (
                JUNIPER_PATHS.items()
            ):
                response = await ctx.fetch(
                    base + path,
                    max_bytes=4 * 1024 * 1024,
                )

                resource = {
                    "path": path,
                    "url": response["url"],
                    "status": response["status"],
                    "sha256": "",
                    "size": len(
                        response["body"]
                    ),
                    "etag": (
                        response["headers"].get(
                            "ETag",
                            "",
                        )
                    ),
                    "last_modified": (
                        response["headers"].get(
                            "Last-Modified",
                            "",
                        )
                    ),
                    "error": response["error"],
                }

                if (
                    response["status"] == 200
                    and response["body"]
                ):
                    digest = _sha256(
                        response["body"]
                    )
                    observed[key] = digest
                    resource["sha256"] = digest

                    if key == "gc":
                        gc_text = (
                            response["body"].decode(
                                "utf-8",
                                errors="replace",
                            )
                        )
                        observed["baseUrl"] = (
                            _juniper_base_url(
                                gc_text
                            )
                        )

                elif response["error"]:
                    errors.append(
                        f"{key}@{scheme}: "
                        f"{response['error']}"
                    )

                result[
                    "resource_results"
                ][key] = resource

            result["fingerprints"] = observed

            match = _juniper_match_fingerprint(
                observed
            )

            result["fingerprint_match"] = (
                match
            )
            result["fingerprint_version"] = (
                match.get(
                    "identified_as",
                    "",
                )
            )
            result["candidate_versions"] = (
                match.get("versions", [])
            )
            result["match_status"] = (
                match.get("status", "")
            )
            result["match_score"] = (
                match.get("score", 0)
            )

            best_candidates = (
                match.get("candidates") or []
            )

            result["matched_fields"] = (
                best_candidates[0].get(
                    "matched_fields",
                    [],
                )
                if best_candidates
                else []
            )

            # 优先使用根页面直接暴露的精确版本；
            # 否则使用组合静态指纹得到的主版本。
            if result["product_version"]:
                result["model"] = (
                    result["product_version"]
                )
            elif result[
                "fingerprint_version"
            ]:
                result["model"] = (
                    result[
                        "fingerprint_version"
                    ]
                )

            if (
                result["model"]
                or match["status"]
                != "no_match"
            ):
                result["scheme"] = scheme
                break

        result["error"] = "; ".join(
            dict.fromkeys(errors)
        )

        return result

    def firmware_label(
        self,
        result: Mapping[str, Any],
    ) -> str:
        # 根页面直接暴露的版本优先级最高。
        version = str(
            result.get("product_version")
            or result.get(
                "fingerprint_version"
            )
            or ""
        ).strip()

        if not version:
            return ""

        return f"Juniper Junos {version}"


# =============================================================================
# Zyxel: preserve the original three-layer fusion, conflict and CVE/risk fields
# =============================================================================

_ZYXEL_TS_RE = re.compile(r"\?v=(\d{12})")
_ZYXEL_JS_VERSION_RE = re.compile(
    r"ZLDCONFIG_CLOUD_HELP_VERSION\s*=\s*[\"']?([\d.]+)[\"']?"
)
_ZYXEL_BOARD_RE = re.compile(
    r"ZLDSYSPARM_BOARD_(\w+)\s*="
)


def _extract_zyxel_timeline(
    library: Any,
) -> list[dict[str, Any]]:
    """从 zyxel_fingerprint.json 中提取时间线记录。

    支持以下 JSON 根结构：

    1. 直接列表：

       [
         {
           "build_ts": "230101",
           "official_version": "5.35"
         }
       ]

    2. entries 字段：

       {
         "entries": [...]
       }

    3. timeline 字段：

       {
         "timeline": [...]
       }

    4. fingerprints 字段：

       {
         "fingerprints": [...]
       }
    """

    if isinstance(library, dict):
        entries = (
            library.get("entries")
            or library.get("timeline")
            or library.get("fingerprints")
            or []
        )
    elif isinstance(library, list):
        entries = library
    else:
        raise RuntimeError(
            "Zyxel fingerprint library root must be "
            "a JSON object or JSON list"
        )

    if not isinstance(entries, list):
        raise RuntimeError(
            "Zyxel fingerprint library must contain "
            "an entries/timeline/fingerprints list"
        )

    valid_entries: list[dict[str, Any]] = []

    for entry in entries:
        if not isinstance(entry, dict):
            continue

        build_ts = str(
            entry.get("build_ts") or ""
        ).strip()

        if not build_ts:
            continue

        normalized = dict(entry)
        normalized["build_ts"] = build_ts
        valid_entries.append(normalized)

    return sorted(
        valid_entries,
        key=lambda item: str(item["build_ts"]),
    )


try:
    ZYXEL_LIBRARY = load_json_library(
        ZYXEL_FINGERPRINT_FILE
    )

    _ZYXEL_TIMELINE = _extract_zyxel_timeline(
        ZYXEL_LIBRARY
    )

    _ZYXEL_LIBRARY_ERROR = ""

except Exception as exc:
    ZYXEL_LIBRARY = {}
    _ZYXEL_TIMELINE = []
    _ZYXEL_LIBRARY_ERROR = (
        f"{type(exc).__name__}: {exc}"
    )


def _zyxel_timeline_lookup(
    prefix: str,
) -> dict[str, Any] | None:
    """查找不晚于指定构建时间的最近一条时间线记录。

    prefix 通常是 YYMMDD，例如：
        230101
        240215

    时间线按 build_ts 升序排列，因此依次覆盖 matched，
    最后得到最接近且不大于 prefix 的记录。
    """

    prefix = str(prefix or "").strip()

    if not prefix:
        return None

    matched: dict[str, Any] | None = None

    for entry in _ZYXEL_TIMELINE:
        build_ts = str(
            entry.get("build_ts") or ""
        ).strip()

        if not build_ts:
            continue

        if prefix >= build_ts:
            matched = entry
        else:
            break

    return matched


def _zyxel_risk(
    cves: Sequence[str],
) -> str:
    """根据 CVE 列表返回最高风险等级。"""

    critical = {
        "CVE-2023-28771",
        "CVE-2022-30525",
        "CVE-2023-33009",
        "CVE-2023-33010",
        "CVE-2022-0342",
    }

    high = {
        "CVE-2023-6397",
        "CVE-2023-6401",
        "CVE-2023-37923",
        "CVE-2023-37924",
        "CVE-2024-40890",
        "CVE-2024-40891",
        "CVE-2024-11667",
        "CVE-2023-27991",
    }

    medium = {
        "CVE-2024-38476",
    }

    values = {
        str(item).strip()
        for item in cves
        if str(item).strip()
    }

    if values & critical:
        return "critical"

    if values & high:
        return "high"

    if values & medium:
        return "medium"

    return "low"


def _zyxel_normalize_cves(
    value: Any,
) -> list[str]:
    """规范化时间线中的 CVE 字段。"""

    if isinstance(value, list):
        return [
            str(item).strip()
            for item in value
            if str(item).strip()
        ]

    if isinstance(value, str):
        return [
            item.strip()
            for item in re.split(
                r"[,;\s]+",
                value,
            )
            if item.strip()
        ]

    return []


def _zyxel_versions_compatible(
    left: Any,
    right: Any,
) -> bool:
    """判断设备 JS 版本与时间线版本是否基本一致。

    兼容例如：
        5.35
        V5.35
        5.35(ABAR.0)
        ZLD 5.35
    """

    left_text = str(left or "").strip().lower()
    right_text = str(right or "").strip().lower()

    if not left_text or not right_text:
        return False

    if left_text == right_text:
        return True

    if left_text in right_text:
        return True

    if right_text in left_text:
        return True

    left_version = re.search(
        r"\d+(?:\.\d+)+",
        left_text,
    )
    right_version = re.search(
        r"\d+(?:\.\d+)+",
        right_text,
    )

    if not left_version or not right_version:
        return False

    return (
        left_version.group(0)
        == right_version.group(0)
    )


@register_vendor(
    "Zyxel",
    "ZyWALL",
    "USG FLEX",
    "ZLD",
)
class ZyxelProbe(VendorProbe):

    async def probe(
        self,
        target: Target,
        ctx: ProbeContext,
    ) -> dict[str, Any]:

        result: dict[str, Any] = {
            "vendor": self.canonical_vendor,
            "ip": target.ip,
            "port": target.port,

            # 网络状态
            "reachable": False,
            "proto_used": None,
            "port_used": None,
            "root_url": None,
            "root_status": None,

            # 指纹库状态
            "fingerprint_file": str(
                ZYXEL_FINGERPRINT_FILE
            ),
            "fingerprint_loaded": bool(
                _ZYXEL_TIMELINE
            ),
            "fingerprint_entries": len(
                _ZYXEL_TIMELINE
            ),
            "fingerprint_error": (
                _ZYXEL_LIBRARY_ERROR
            ),

            # HTML 时间戳特征
            "timestamps": [],
            "earliest_ts": None,
            "majority_ts": None,
            "primary_ts": None,
            "html_len": 0,
            "is_zld": False,

            # zld_product_spec.js
            "js_url": None,
            "js_status": None,
            "js_version": None,
            "board_id": None,
            "js_error": None,

            # 时间线匹配
            "timeline_build_ts": None,
            "timeline_version": None,
            "timeline_js_version": None,
            "timeline_source": None,
            "timeline_branch": None,

            # 最终推断
            "final_version": None,
            "version_confidence": "low",
            "version_conflict": False,
            "is_usg_flex": None,
            "notes_suffix": None,

            # 安全信息
            "cve": [],
            "risk_level": (
                "unknown" if ctx.include_security else "not_evaluated"
            ),
            "build_date": None,
            "release_date": None,
            "notes": None,

            # 错误
            "error": None,
        }

        errors: list[str] = []

        if _ZYXEL_LIBRARY_ERROR:
            errors.append(
                "fingerprint_library: "
                f"{_ZYXEL_LIBRARY_ERROR}"
            )
        elif not _ZYXEL_TIMELINE:
            errors.append(
                "fingerprint_library: no valid "
                "build_ts records in "
                f"{ZYXEL_FINGERPRINT_FILE}"
            )

        # ---------------------------------------------------------------------
        # 1. 请求首页
        # ---------------------------------------------------------------------

        html_body = ""

        for scheme in candidate_schemes(
            target.port,
            ctx.allow_scheme_fallback,
        ):
            root_url = build_url(
                scheme,
                target.ip,
                target.port,
                "/",
            )

            response = await ctx.fetch(
                root_url,
                max_bytes=200_000,
                headers={
                    "Accept": (
                        "text/html,"
                        "application/xhtml+xml,*/*"
                    )
                },
            )

            result["root_url"] = response["url"]
            result["root_status"] = response["status"]

            if response["status"] is not None:
                result["reachable"] = True
                result["proto_used"] = scheme
                result["port_used"] = target.port

                html_body = response[
                    "body"
                ].decode(
                    "utf-8",
                    errors="replace",
                )

                break

            errors.append(
                f"root@{scheme}: "
                f"{response['error']}"
            )

        if not html_body:
            result["error"] = (
                "unreachable: "
                + "; ".join(
                    dict.fromkeys(errors)
                )
            )
            return result

        # ---------------------------------------------------------------------
        # 2. 提取首页中的构建时间戳
        # ---------------------------------------------------------------------

        result["html_len"] = len(html_body)

        timestamps = _ZYXEL_TS_RE.findall(
            html_body
        )

        result["timestamps"] = sorted(
            set(timestamps)
        )

        result["is_zld"] = (
            "/ext-js/" in html_body
            or "zld" in html_body.lower()
            or "zld_product_spec.js" in html_body.lower()
        )

        if (
            not result["timestamps"]
            and not result["is_zld"]
        ):
            result["final_version"] = "Not ZLD"

            if errors:
                result["error"] = "; ".join(
                    dict.fromkeys(errors)
                )

            return result

        if not result["timestamps"]:
            result["final_version"] = (
                "ZLD (no timestamp)"
            )

            if errors:
                result["error"] = "; ".join(
                    dict.fromkeys(errors)
                )

            return result

        result["earliest_ts"] = (
            result["timestamps"][0]
        )

        result["majority_ts"] = Counter(
            timestamps
        ).most_common(1)[0][0]

        primary_ts = str(
            result["majority_ts"]
        )[:6]

        result["primary_ts"] = primary_ts

        if (
            len(primary_ts) == 6
            and primary_ts.isdigit()
        ):
            result["build_date"] = (
                f"20{primary_ts[:2]}-"
                f"{primary_ts[2:4]}-"
                f"{primary_ts[4:6]}"
            )

        # ---------------------------------------------------------------------
        # 3. 请求 zld_product_spec.js
        # ---------------------------------------------------------------------

        js_url = build_url(
            str(result["proto_used"]),
            target.ip,
            target.port,
            (
                "/ext-js/app/common/"
                "zld_product_spec.js"
                f"?v={result['majority_ts']}"
            ),
        )

        result["js_url"] = js_url

        js_response = await ctx.fetch(
            js_url,
            max_bytes=100_000,
        )

        result["js_status"] = (
            js_response["status"]
        )

        if js_response["error"]:
            result["js_error"] = (
                js_response["error"]
            )
            errors.append(
                "zld_product_spec.js: "
                f"{js_response['error']}"
            )

        js_text = js_response[
            "body"
        ].decode(
            "utf-8",
            errors="replace",
        )

        js_match = (
            _ZYXEL_JS_VERSION_RE.search(
                js_text
            )
        )

        board_match = (
            _ZYXEL_BOARD_RE.search(
                js_text
            )
        )

        if js_match:
            result["js_version"] = (
                js_match.group(1).strip()
            )

        if board_match:
            result["board_id"] = (
                "ZLDSYSPARM_BOARD_"
                f"{board_match.group(1)}"
            )

        # ---------------------------------------------------------------------
        # 4. 使用 JSON 时间线匹配版本
        # ---------------------------------------------------------------------

        timeline = _zyxel_timeline_lookup(
            primary_ts
        )

        if timeline:
            result["timeline_build_ts"] = (
                timeline.get("build_ts")
            )

            result["timeline_version"] = (
                timeline.get(
                    "official_version"
                )
                or timeline.get("version")
                or timeline.get(
                    "firmware_version"
                )
            )

            result["timeline_js_version"] = (
                timeline.get("js_version")
            )

            result["timeline_source"] = (
                timeline.get(
                    "source",
                    "unknown",
                )
            )

            result["timeline_branch"] = (
                timeline.get(
                    "branch",
                    "main",
                )
            )

            result["release_date"] = (
                timeline.get(
                    "release_date"
                )
            )

            result["notes"] = (
                timeline.get("notes")
            )

            result["notes_suffix"] = (
                timeline.get(
                    "notes_suffix"
                )
            )

        # ---------------------------------------------------------------------
        # 5. 融合 JS 版本与时间线版本
        # ---------------------------------------------------------------------

        js_version = result["js_version"]
        timeline_version = (
            result["timeline_version"]
        )
        timeline_js_version = (
            result["timeline_js_version"]
        )

        is_zywall = False

        if js_version:
            major_match = re.search(
                r"\d+",
                str(js_version),
            )

            if major_match:
                try:
                    is_zywall = (
                        int(major_match.group(0))
                        < 5
                    )
                except ValueError:
                    is_zywall = False

        if is_zywall:
            result["final_version"] = (
                "Legacy ZyWALL/USG Device "
                "(Non-USG FLEX)"
            )
            result["version_confidence"] = (
                "high"
            )
            result["is_usg_flex"] = False

        elif js_version and timeline_version:
            result["is_usg_flex"] = True

            comparison_target = (
                timeline_js_version
                or timeline_version
            )

            if _zyxel_versions_compatible(
                js_version,
                comparison_target,
            ):
                result["final_version"] = (
                    timeline_version
                )

                result[
                    "version_confidence"
                ] = (
                    "high"
                    if timeline_js_version
                    else "medium"
                )

            else:
                result["final_version"] = (
                    f"{timeline_version} "
                    f"(Device-reported version: {js_version})"
                )

                result[
                    "version_confidence"
                ] = "conflict"

                result[
                    "version_conflict"
                ] = True

        elif js_version:
            result["final_version"] = (
                f"ZLD {js_version} "
                "(Not Present in Fingerprint Library)"
            )

            result["version_confidence"] = (
                "medium"
            )

            result["is_usg_flex"] = True

        elif timeline_version:
            if primary_ts < "200000":
                result["final_version"] = (
                    "Legacy ZyWALL/USG Firmware "
                    "(Non-USG FLEX)"
                )

                result[
                    "version_confidence"
                ] = "low"

                result[
                    "is_usg_flex"
                ] = False

            else:
                result["final_version"] = (
                    timeline_version
                )

                result[
                    "version_confidence"
                ] = "medium"

                result[
                    "is_usg_flex"
                ] = True

        else:
            result["final_version"] = (
                "Legacy or Unmapped Zyxel Firmware "
                f"(build: {primary_ts})"
            )

            result["version_confidence"] = (
                "low"
            )

            result["is_usg_flex"] = False

        # ---------------------------------------------------------------------
        # 6. Security evaluation
        # ---------------------------------------------------------------------

        if ctx.include_security:
            # CVEs are attached only when the timeline match is usable and the
            # device-reported version does not conflict with the library entry.
            if (
                timeline
                and not result["version_conflict"]
                and result["version_confidence"] in {"high", "medium"}
            ):
                result["cve"] = _zyxel_normalize_cves(
                    timeline.get("cve", [])
                )
                result["risk_level"] = _zyxel_risk(result["cve"])
            else:
                result["cve"] = []
                result["risk_level"] = "unknown"
        else:
            # Compact mode skips CVE extraction and risk calculation entirely.
            result["cve"] = []
            result["risk_level"] = "not_evaluated"

        if errors:
            result["error"] = "; ".join(
                dict.fromkeys(errors)
            )

        return result

    def firmware_label(
        self,
        result: Mapping[str, Any],
    ) -> str:

        version = str(
            result.get("final_version") or ""
        ).strip()

        if not version:
            return ""

        if version in {
            "Not ZLD",
            "ZLD (no timestamp)",
        }:
            return ""

        return f"Zyxel {version}"


# =============================================================================
# FortiGate: preserve font HTTP metadata, static resources and full matcher
# =============================================================================

try:
    FORTIGATE_LIBRARY = load_json_library(
        FORTIGATE_FINGERPRINT_FILE
    )
    _FORTIGATE_LIBRARY_ERROR = ""
except Exception as exc:
    FORTIGATE_LIBRARY = {}
    _FORTIGATE_LIBRARY_ERROR = (
        f"{type(exc).__name__}: {exc}"
    )

_FGT_FONT_PATHS = (
    "/fonts/ftnt-icons.woff",
    "/static/fonts/ftnt-icons.woff",
    "/fonts/ftnt-icons.woff2",
    "/static/fonts/ftnt-icons.woff2",
)
_FGT_STATIC_REF_RE = re.compile(
    r"[\"'=(]\s*([^\"'()<>\s]+\.(?:js|json|css|ico|gif|png))",
    re.I,
)
_FGT_STATIC_PATH_RE = re.compile(
    r"^/(?:[0-9a-fA-F]{32}|[0-9]{3,8})/"
)
_FGT_STATIC_HASH_RE = re.compile(
    r"(?i)(?:^|/)([0-9a-f]{32})(?=/)|-([0-9a-f]{32})(?=\.|/|$)"
)
_FGT_STATIC_FALLBACK_PATHS = (
    "/favicon.ico",
    "/static/styles.css",
    "/static/css/legacy-main.css",
)
_FGT_STRONG_KINDS = {
    "lang", "css", "script", "login", "ng", "page"
}


def _fgt_semver_key(value: Any) -> tuple[int, ...]:
    parts: list[int] = []
    for item in str(value or "").split("."):
        try:
            parts.append(int(item))
        except ValueError:
            parts.append(0)
    return tuple(parts)


def _fgt_resource_kind(path: str) -> str:
    path = str(path or "").lower()
    if path == "/login":
        return "login"
    if path.startswith("/ng/") or path == "/ng":
        return "ng"
    if "/lang/" in path and path.endswith((".js", ".json")):
        return "lang"
    if path.endswith(".css"):
        return "css"
    if path.endswith("favicon.ico") or "/favicon/" in path:
        return "favicon"
    if path.endswith((".js", ".json")):
        return "script"
    if path.endswith((".gif", ".png")):
        return "image"
    return "other"


def _fgt_path_hash(path: Any) -> str:
    match = _FGT_STATIC_HASH_RE.search(str(path or ""))
    if not match:
        return ""
    return (match.group(1) or match.group(2) or "").lower()


def _fgt_etag_hash(etag: Any) -> str:
    value = str(etag or "").strip()
    if value.startswith("W/"):
        value = value[2:].strip()
    value = value.strip('"').strip("'")
    if not value:
        return ""
    for separator in ("_", "-"):
        parts = value.split(separator)
        if len(parts) in (2, 3) and all(parts):
            return parts[-1].lower()
    return value.lower()


def _fgt_classify_etag(value: Any) -> str:
    etag = str(value or "").strip()
    if not etag:
        return "missing"
    quoted = etag.startswith('"') and etag.endswith('"')
    core = etag[1:-1] if quoted else etag
    if "_4f_" in core:
        return "quoted_underscore_4f" if quoted else "underscore_4f"
    if "-4f-" in core:
        return "quoted_dash_4f" if quoted else "dash_4f"
    if len(core) == 32 and all(c in "0123456789abcdefABCDEF" for c in core):
        return "quoted_hex32" if quoted else "hex32"
    if len(core) == 32 and core.isalnum():
        return "quoted_alnum32" if quoted else "alnum32"
    if core.isalnum():
        return "quoted_alnum_other" if quoted else "alnum_other"
    return "quoted_other" if quoted else "other"


def _fgt_parse_http_date(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    try:
        parsed = email.utils.parsedate_to_datetime(str(value).strip())
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _fgt_versions() -> list[dict[str, Any]]:
    raw_versions = FORTIGATE_LIBRARY.get("versions", {})
    if not isinstance(raw_versions, Mapping):
        return []

    versions: list[dict[str, Any]] = []
    for semver, raw_record in raw_versions.items():
        if not isinstance(raw_record, Mapping):
            continue
        font = raw_record.get("font")
        if not isinstance(font, Mapping):
            font = {}
        resources = raw_record.get("resources") or font.get("resources") or []
        versions.append({
            "semver": str(semver),
            "family": str(raw_record.get("family") or ".".join(str(semver).split(".")[:2])),
            "source": str(raw_record.get("source") or "fortigate_fingerprint.json"),
            "font_path": str(font.get("font_path") or ""),
            "body_sha256": str(font.get("body_sha256") or font.get("file_sha256") or "").lower(),
            "file_sha256": str(font.get("file_sha256") or font.get("body_sha256") or "").lower(),
            "body_size": font.get("body_size"),
            "glyph_count": font.get("glyph_count"),
            "head_created_raw": font.get("head_created_raw"),
            "head_created_shanghai": str(font.get("head_created_shanghai") or ""),
            "font_last_modified": str(font.get("last_modified") or ""),
            "font_content_length": str(font.get("content_length") or ""),
            "font_etag": str(font.get("etag") or ""),
            "font_cache_control": str(font.get("cache_control") or ""),
            "static_resources": resources if isinstance(resources, list) else [],
            "changelog_dates": raw_record.get("changelog_dates") or [],
        })
    versions.sort(key=lambda row: _fgt_semver_key(row["semver"]))
    return versions


_FGT_VERSIONS = _fgt_versions()


def _fgt_static_paths(html: bytes, base_url: str) -> list[str]:
    text = html.decode("utf-8", errors="replace")
    paths: list[str] = []
    for match in _FGT_STATIC_REF_RE.finditer(text):
        ref = match.group(1).strip()
        if ref.startswith(("data:", "javascript:", "mailto:")):
            continue
        parsed = urlsplit(urljoin(base_url, ref))
        path = parsed.path or ""
        if parsed.scheme not in {"http", "https"} or not path.startswith("/"):
            continue
        if not (
            _FGT_STATIC_PATH_RE.match(path)
            or path in _FGT_STATIC_FALLBACK_PATHS
            or "/favicon/" in path
            or "/lang/" in path
        ):
            continue
        if path not in paths:
            paths.append(path)
        if "/lang/" in path:
            prefix = path.rsplit("/", 1)[0]
            for alt in ("en.json", "en.js", "big5.js", "GB2312.js"):
                candidate = f"{prefix}/{alt}"
                if candidate not in paths:
                    paths.append(candidate)

    for path in _FGT_STATIC_FALLBACK_PATHS:
        if path not in paths:
            paths.append(path)

    order = {
        "lang": 0, "css": 1, "favicon": 2, "script": 3,
        "image": 4, "other": 5,
    }
    paths.sort(
        key=lambda path: (
            order.get(_fgt_resource_kind(path), 9),
            len(path),
        )
    )
    return paths[:10]


def _fgt_add_score(
    scores: dict[str, dict[str, Any]],
    version: Mapping[str, Any],
    points: int,
    method: str,
    evidence: Mapping[str, Any] | None = None,
) -> None:
    semver = str(version.get("semver") or "")
    if not semver:
        return
    item = scores.setdefault(semver, {
        "semver": semver,
        "family": str(version.get("family") or ""),
        "source": str(version.get("source") or ""),
        "score": 0,
        "methods": [],
        "evidence": [],
    })
    evidence_record = {"method": method, **dict(evidence or {})}
    if evidence_record in item["evidence"]:
        return
    item["score"] += int(points)
    if method not in item["methods"]:
        item["methods"].append(method)
    item["evidence"].append(evidence_record)


def _fgt_match_features(
    features: Mapping[str, Any],
    *,
    max_days: float = 5.0,
    top_k: int = 20,
) -> dict[str, Any]:
    """Match observed FortiGate Web artifacts against the JSON library.

    This matcher intentionally has no dependency on the
    ``fortigate_version_matcher`` Python package.  It uses the same normalized
    JSON records and combines font SHA256, static-resource SHA256/path/ETag,
    Content-Length and Last-Modified evidence.
    """
    if _FORTIGATE_LIBRARY_ERROR:
        return {
            "status": "library_error",
            "score": 0,
            "method": "json_library",
            "candidates": [],
            "reason": _FORTIGATE_LIBRARY_ERROR,
        }
    if not _FGT_VERSIONS:
        return {
            "status": "library_error",
            "score": 0,
            "method": "json_library",
            "candidates": [],
            "reason": "FortiGate fingerprint library contains no versions",
        }

    font_sha = str(features.get("font_body_sha256") or "").lower()
    font_size = str(features.get("font_content_length") or features.get("font_body_size") or "")
    font_lm = _fgt_parse_http_date(features.get("font_last_modified"))
    target_resources = features.get("static_resources") or []
    if not isinstance(target_resources, list):
        target_resources = []

    scores: dict[str, dict[str, Any]] = {}

    # Strongest evidence: exact font file hash.
    font_matches = [
        version for version in _FGT_VERSIONS
        if font_sha and font_sha in {
            str(version.get("body_sha256") or "").lower(),
            str(version.get("file_sha256") or "").lower(),
        }
    ]
    for version in font_matches:
        _fgt_add_score(
            scores, version, 100, "font_sha256",
            {"font_body_sha256": font_sha},
        )

    # Static resources can disambiguate versions sharing one font.
    for target_resource in target_resources:
        if not isinstance(target_resource, Mapping):
            continue
        target_kind = str(target_resource.get("kind") or "")
        target_path = str(target_resource.get("path") or "")
        target_body = str(target_resource.get("body_sha256") or "").lower()
        target_path_hash = str(target_resource.get("path_hash") or "") or _fgt_path_hash(target_path)
        target_etag_hash = str(target_resource.get("etag_hash") or "") or _fgt_etag_hash(target_resource.get("etag"))

        for version in _FGT_VERSIONS:
            for ref in version.get("static_resources") or []:
                if not isinstance(ref, Mapping):
                    continue
                ref_kind = str(ref.get("kind") or _fgt_resource_kind(str(ref.get("path") or "")))
                if target_kind and ref_kind and target_kind != ref_kind:
                    continue
                ref_path = str(ref.get("path") or "")
                ref_body = str(ref.get("body_sha256") or "").lower()
                ref_path_hash = str(ref.get("path_hash") or "") or _fgt_path_hash(ref_path)
                ref_etag_hash = str(ref.get("etag_hash") or "") or _fgt_etag_hash(ref.get("etag"))
                strong = target_kind in _FGT_STRONG_KINDS

                if target_body and ref_body and target_body == ref_body:
                    _fgt_add_score(
                        scores, version, 98 if strong else 82,
                        "static_body_sha256",
                        {"path": target_path, "ref_path": ref_path, "kind": target_kind},
                    )
                    continue
                if target_path_hash and ref_path_hash and target_path_hash == ref_path_hash:
                    _fgt_add_score(
                        scores, version, 96 if strong else 78,
                        "static_path_hash",
                        {"path_hash": target_path_hash, "path": target_path, "ref_path": ref_path},
                    )
                    continue
                if (
                    target_etag_hash and ref_etag_hash
                    and target_etag_hash == ref_etag_hash
                    and len(target_etag_hash) >= 8
                ):
                    _fgt_add_score(
                        scores, version, 90 if strong else 70,
                        "static_etag_hash",
                        {"etag_hash": target_etag_hash, "path": target_path, "ref_path": ref_path},
                    )

    # Medium evidence: font HTTP metadata.
    for version in _FGT_VERSIONS:
        ref_len = str(version.get("font_content_length") or version.get("body_size") or "")
        if font_size and ref_len and font_size == ref_len:
            _fgt_add_score(
                scores, version, 20, "font_content_length",
                {"content_length": font_size},
            )

        ref_lm = _fgt_parse_http_date(version.get("font_last_modified"))
        if font_lm is not None and ref_lm is not None:
            delta = int(abs((font_lm - ref_lm).total_seconds()))
            if delta <= int(max_days * 86400):
                if delta <= 2 * 3600:
                    points = 45
                elif delta <= 24 * 3600:
                    points = 35
                else:
                    points = 20
                _fgt_add_score(
                    scores, version, points, "font_last_modified",
                    {"delta_seconds": delta, "reference": version.get("font_last_modified")},
                )

    ranked = sorted(
        scores.values(),
        key=lambda item: (-int(item["score"]), _fgt_semver_key(item["semver"])),
    )
    if not ranked:
        return {
            "status": "no_match",
            "score": 0,
            "method": "json_library",
            "candidates": [],
            "reason": "no matching FortiGate JSON fingerprint evidence",
        }

    best_score = int(ranked[0]["score"])
    best = [item for item in ranked if int(item["score"]) == best_score]
    unique_semvers = {item["semver"] for item in best}

    # Unique if only one version has the highest score and at least one strong
    # fingerprint was observed. Otherwise return a candidate group/family.
    strong_methods = {"font_sha256", "static_body_sha256", "static_path_hash"}
    best_has_strong = any(
        strong_methods.intersection(item.get("methods") or [])
        for item in best
    )

    if len(unique_semvers) == 1 and best_has_strong:
        chosen = best[0]
        return {
            "status": "single",
            "semver": chosen["semver"],
            "family": chosen.get("family", ""),
            "score": best_score,
            "method": "+".join(chosen.get("methods") or ["json_library"]),
            "best_match_semver": chosen["semver"],
            "candidates": ranked[:top_k],
            "reason": "unique highest-scoring FortiGate JSON fingerprint",
        }

    families = {item.get("family", "") for item in best if item.get("family")}
    return {
        "status": "candidate_group",
        "family": next(iter(families)) if len(families) == 1 else "",
        "score": best_score,
        "method": "json_library_multi_evidence",
        "best_match_semver": ranked[0]["semver"],
        "candidates": ranked[:top_k],
        "reason": "multiple FortiOS versions share the best fingerprint evidence",
    }


@register_vendor("FortiGate", "Fortinet", "FortiOS")
class FortiGateProbe(VendorProbe):
    async def probe(self, target: Target, ctx: ProbeContext) -> dict[str, Any]:
        result: dict[str, Any] = {
            "vendor": self.canonical_vendor,
            "ip": target.ip,
            "port": target.port,
            "protocol": scheme_for_port(target.port),
            "reachable": False,
            "fingerprint_file": str(FORTIGATE_FINGERPRINT_FILE),
            "fingerprint_loaded": bool(_FGT_VERSIONS),
            "fingerprint_versions": len(_FGT_VERSIONS),
            "fingerprint_error": _FORTIGATE_LIBRARY_ERROR,
            "font_path": "",
            "font_status_code": None,
            "font_body_sha256": "",
            "font_body_size": None,
            "font_content_type": "",
            "font_last_modified": "",
            "font_content_length": "",
            "font_etag": "",
            "font_cache_control": "",
            "font_error": "",
            "static_resources": [],
            "static_resources_json": "[]",
            "static_probe_error": "",
            "etag_root": "",
            "etag_form": "missing",
            "match_status": "",
            "match_label": "",
            "best_match_semver": "",
            "confidence_score": 0,
            "method": "",
            "reason": "",
            "candidates": [],
            "error": "",
        }
        errors: list[str] = []
        if _FORTIGATE_LIBRARY_ERROR:
            errors.append(f"fingerprint_library: {_FORTIGATE_LIBRARY_ERROR}")

        selected_base = ""
        reachable_base = ""
        font_bytes = b""

        # 1. Probe all known public FortiGate icon-font paths.
        for scheme in candidate_schemes(target.port, ctx.allow_scheme_fallback):
            base = build_url(scheme, target.ip, target.port)
            for path in _FGT_FONT_PATHS:
                response = await ctx.fetch(base + path)
                result["reachable"] |= response["status"] is not None
                if response["status"] is not None and not reachable_base:
                    reachable_base = base
                if response["status"] == 200 and len(response["body"]) > 100:
                    selected_base = base
                    font_bytes = response["body"]
                    headers = response["headers"]
                    result.update({
                        "protocol": scheme,
                        "font_path": path,
                        "font_status_code": 200,
                        "font_body_sha256": _sha256(font_bytes),
                        "font_body_size": len(font_bytes),
                        "font_content_type": headers.get("Content-Type", ""),
                        "font_last_modified": headers.get("Last-Modified", ""),
                        "font_content_length": headers.get("Content-Length", "") or str(len(font_bytes)),
                        "font_etag": headers.get("ETag", ""),
                        "font_cache_control": headers.get("Cache-Control", ""),
                    })
                    break
                if response["error"]:
                    errors.append(f"font:{path}@{scheme}: {response['error']}")
            if font_bytes:
                break

        if not selected_base:
            selected_base = reachable_base or build_url(
                scheme_for_port(target.port), target.ip, target.port
            )
            result["font_error"] = "font_not_downloaded"

        # 2. Root ETag and login page provide additional package fingerprints.
        root = await ctx.fetch(selected_base + "/")
        result["etag_root"] = root["headers"].get("ETag", "")
        result["etag_form"] = _fgt_classify_etag(result["etag_root"])

        login = await ctx.fetch(selected_base + "/login")
        static_paths = (
            _fgt_static_paths(login["body"], selected_base + "/login")
            if login["status"] == 200
            else list(_FGT_STATIC_FALLBACK_PATHS)
        )

        # Include /login itself because its body is a strong version artifact.
        static_resources: list[dict[str, Any]] = []
        if login["status"] == 200 and login["body"]:
            static_resources.append({
                "path": "/login",
                "kind": "login",
                "status_code": 200,
                "path_hash": _fgt_path_hash("/login"),
                "body_sha256": _sha256(login["body"]),
                "body_size": len(login["body"]),
                "content_type": login["headers"].get("Content-Type", ""),
                "last_modified": login["headers"].get("Last-Modified", ""),
                "content_length": login["headers"].get("Content-Length", "") or str(len(login["body"])),
                "etag": login["headers"].get("ETag", ""),
                "etag_hash": _fgt_etag_hash(login["headers"].get("ETag", "")),
                "cache_control": login["headers"].get("Cache-Control", ""),
            })

        static_errors: list[str] = []
        for path in static_paths:
            response = await ctx.fetch(selected_base + path)
            if response["status"] == 200 and response["body"]:
                headers = response["headers"]
                static_resources.append({
                    "path": path,
                    "kind": _fgt_resource_kind(path),
                    "status_code": 200,
                    "path_hash": _fgt_path_hash(path),
                    "body_sha256": _sha256(response["body"]),
                    "body_size": len(response["body"]),
                    "content_type": headers.get("Content-Type", ""),
                    "last_modified": headers.get("Last-Modified", ""),
                    "content_length": headers.get("Content-Length", "") or str(len(response["body"])),
                    "etag": headers.get("ETag", ""),
                    "etag_hash": _fgt_etag_hash(headers.get("ETag", "")),
                    "cache_control": headers.get("Cache-Control", ""),
                })
            else:
                static_errors.append(
                    f"{path}:{response['error'] or response['status']}"
                )

        result["static_resources"] = static_resources
        result["static_resources_json"] = json.dumps(
            static_resources, ensure_ascii=False, sort_keys=True
        )
        result["static_probe_error"] = "; ".join(static_errors)

        # 3. Match locally against fortigate_fingerprint.json. No package import.
        match = _fgt_match_features(
            {
                "font_body_sha256": result["font_body_sha256"],
                "font_body_size": result["font_body_size"],
                "font_content_length": result["font_content_length"],
                "font_last_modified": result["font_last_modified"],
                "font_etag": result["font_etag"],
                "etag_root": result["etag_root"],
                "etag_form": result["etag_form"],
                "static_resources": static_resources,
            },
            max_days=ctx.fortigate_max_days,
            top_k=ctx.fortigate_top_k,
        )

        result.update({
            "match": match,
            "match_status": "unique" if match.get("status") == "single" else match.get("status", ""),
            "match_label": match.get("family", ""),
            "best_match_semver": match.get("best_match_semver") or match.get("semver", ""),
            "confidence_score": match.get("score", 0),
            "method": match.get("method", ""),
            "reason": match.get("reason", ""),
            "candidates": match.get("candidates", []),
        })

        if errors:
            result["error"] = "; ".join(dict.fromkeys(errors))
        return result

    def firmware_label(self, result: Mapping[str, Any]) -> str:
        exact = str(result.get("best_match_semver") or "").strip()
        if exact and result.get("match_status") == "unique":
            return f"FortiGate FortiOS {exact}"

        label = str(result.get("match_label") or "").strip()
        if label:
            return f"FortiGate FortiOS {label}.x"
        return ""


# =============================================================================
# Generic dispatcher and public APIs
# =============================================================================


def supported_vendors() -> list[str]:
    """Return canonical vendor names currently registered."""
    return sorted({cls.canonical_vendor for cls in _VENDOR_REGISTRY.values()})


def _adapter_for(vendor: str) -> VendorProbe:
    cls = _VENDOR_REGISTRY.get(_vendor_key(vendor))
    if cls is None:
        raise ValueError(f"unsupported vendor {vendor!r}; supported={supported_vendors()}")
    return cls()


async def probe_firmware_details_async(
    targets: Iterable[Mapping[str, Any]],
    *,
    concurrency: int = 100,
    timeout: float = 8.0,
    retries: int = 1,
    allow_scheme_fallback: bool = True,
    fortigate_max_days: float = 5.0,
    fortigate_top_k: int = 20,
    include_security: bool = True,
    show_progress: bool = False,
    progress_interval: float = 1.0,
) -> list[dict[str, Any]]:
    """Probe all targets and return one rich result per input record.

    Invalid and unsupported records are retained as structured error results,
    which makes batch execution auditable and prevents silent data loss.
    """
    rows = list(targets)
    semaphore = asyncio.Semaphore(max(1, int(concurrency)))
    connector = aiohttp.TCPConnector(
        limit=max(1, int(concurrency)),
        force_close=True,
        ssl=False,
        family=0,  # AF_UNSPEC: enables both IPv4 and IPv6
    )
    headers = {"User-Agent": "UnifiedFirmwareProbe/3.0"}
    async with aiohttp.ClientSession(connector=connector, headers=headers) as session:
        ctx = ProbeContext(
            session=session,
            semaphore=semaphore,
            timeout=float(timeout),
            retries=max(0, int(retries)),
            allow_scheme_fallback=bool(allow_scheme_fallback),
            fortigate_max_days=float(fortigate_max_days),
            fortigate_top_k=max(1, int(fortigate_top_k)),
            include_security=bool(include_security),
        )

        async def run_one(index: int, row: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
            try:
                target = Target.from_mapping(row)
                adapter = _adapter_for(target.vendor)
                result = await adapter.probe(target, ctx)
                result["input_vendor"] = target.vendor
                result["firmware_label"] = adapter.firmware_label(result)
                return index, result
            except Exception as exc:
                return index, {
                    "vendor": str(row.get("vendor") or ""),
                    "ip": str(row.get("ip") or ""),
                    "port": row.get("port"),
                    "firmware_label": "",
                    "error": f"{type(exc).__name__}: {exc}",
                }

        tasks = [
            asyncio.create_task(run_one(i, row))
            for i, row in enumerate(rows)
        ]
        completed: list[tuple[int, dict[str, Any]]] = []
        total = len(tasks)
        done_count = 0
        success_count = 0
        error_count = 0
        started_at = time.monotonic()
        last_report_at = 0.0

        if show_progress:
            print(
                f"[firmware] starting: targets={total}, "
                f"concurrency={max(1, int(concurrency))}, "
                f"timeout={float(timeout):g}s",
                file=sys.stderr,
                flush=True,
            )

        for future in asyncio.as_completed(tasks):
            item = await future
            completed.append(item)
            done_count += 1

            result = item[1]
            if result.get("firmware_label"):
                success_count += 1
            if result.get("error"):
                error_count += 1

            now = time.monotonic()
            should_report = (
                show_progress
                and (
                    done_count == total
                    or now - last_report_at >= max(0.1, float(progress_interval))
                )
            )
            if should_report:
                elapsed = max(now - started_at, 1e-9)
                rate = done_count / elapsed
                remaining = total - done_count
                eta = remaining / rate if rate > 0 else 0.0
                percent = (done_count / total * 100.0) if total else 100.0
                print(
                    f"\r[firmware] {done_count}/{total} "
                    f"({percent:6.2f}%) | matched={success_count} "
                    f"errors={error_count} | {rate:6.2f}/s | ETA {eta:7.1f}s",
                    end="\n" if done_count == total else "",
                    file=sys.stderr,
                    flush=True,
                )
                last_report_at = now

    completed.sort(key=lambda pair: pair[0])
    return [result for _, result in completed]


def _run_sync(coro):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    raise RuntimeError("A running event loop was detected; use the corresponding async API")


def probe_firmware_details(
    targets: Iterable[Mapping[str, Any]],
    **kwargs: Any,
) -> list[dict[str, Any]]:
    """Synchronous wrapper around :func:`probe_firmware_details_async`."""
    return _run_sync(probe_firmware_details_async(targets, **kwargs))


async def probe_firmware_versions_async(
    targets: Iterable[Mapping[str, Any]],
    **kwargs: Any,
) -> dict[str, str]:
    """Return a compact ``{ip: firmware_label}`` mapping.

    Compact mode forcibly disables CVE extraction and risk evaluation.
    Only successful firmware matches are included. When the input contains
    multiple records for the same IP (for example, different HTTP ports), the
    first successful match in input order is retained so that every IP maps to
    exactly one firmware string.
    """
    compact_kwargs = dict(kwargs)
    compact_kwargs["include_security"] = False

    details = await probe_firmware_details_async(
        targets,
        **compact_kwargs,
    )

    output: dict[str, str] = {}
    for row in details:
        ip = str(row.get("ip") or "").strip()
        label = str(row.get("firmware_label") or "").strip()
        if not ip or not label:
            continue

        # Preserve the first successful result for a duplicated IP.
        output.setdefault(ip, label)

    return output


def probe_firmware_versions(
    targets: Iterable[Mapping[str, Any]],
    **kwargs: Any,
) -> dict[str, str]:
    """Synchronous compact API returning ``{ip: firmware_label}``."""
    return _run_sync(
        probe_firmware_versions_async(targets, **kwargs)
    )


def Firmware_detection(
    targets: list[dict[str, Any]],
    **kwargs: Any,
) -> dict[str, str]:
    """External-call API: probe a list of target dictionaries.

    Parameters
    ----------
    targets:
        A list such as::

            [
                {"vendor": "Zyxel", "ip": "192.0.2.10", "port": 443},
                {"vendor": "Juniper", "ip": "192.0.2.20", "port": 443},
            ]

    Returns
    -------
    dict[str, str]
        A mapping in which each IP address has at most one firmware label::

            {
                "192.0.2.10": "Zyxel ZLD 5.39",
                "192.0.2.20": "Juniper Junos 23.4R2.x",
            }

    Notes
    -----
    CVE extraction and risk evaluation are disabled because this function uses
    compact mode. Invalid targets and unsuccessful matches are omitted.
    """
    if not isinstance(targets, list):
        raise TypeError("targets must be a list of dictionaries")
    if not all(isinstance(item, dict) for item in targets):
        raise TypeError("every target must be a dictionary")

    return probe_firmware_versions(targets, **kwargs)


# =============================================================================
# JSON CLI
# =============================================================================


def _load_json_records(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
        raise ValueError("input must be a JSON list of objects")
    return data

def validate_fingerprint_libraries(vendors: Iterable[str] | None = None) -> None:
    """Validate only libraries needed by the current input (all when omitted)."""
    all_required = {
        "FortiGate": FORTIGATE_FINGERPRINT_FILE,
        "TP-Link": TPLINK_FINGERPRINT_FILE,
        "Juniper": JUNIPER_FINGERPRINT_FILE,
        "Zyxel": ZYXEL_FINGERPRINT_FILE,
    }
    aliases = {
        "fortigate": "FortiGate", "fortinet": "FortiGate", "fortios": "FortiGate",
        "tplink": "TP-Link",
        "juniper": "Juniper", "jweb": "Juniper", "junipernetworks": "Juniper",
        "zyxel": "Zyxel", "zywall": "Zyxel", "usgflex": "Zyxel", "zld": "Zyxel",
    }
    if vendors is None:
        required = all_required
    else:
        names = {aliases.get(_vendor_key(v)) for v in vendors}
        required = {name: all_required[name] for name in names if name in all_required}

    problems: list[str] = []
    for vendor, path in required.items():
        try:
            data = load_json_library(path)
        except Exception as exc:
            problems.append(f"{vendor}: {exc}")
            continue
        if vendor == "TP-Link":
            if not isinstance(data.get("hash_indexes"), Mapping):
                problems.append(f"{vendor}: missing hash_indexes object in {path}")
            if not isinstance(data.get("model_os_info"), Mapping):
                problems.append(f"{vendor}: missing model_os_info object in {path}")
        elif vendor == "Juniper":
            if not isinstance(data.get("fingerprints"), list):
                problems.append(f"{vendor}: missing fingerprints list in {path}")
        elif vendor == "Zyxel":
            if not isinstance(data.get("entries"), list):
                problems.append(f"{vendor}: missing entries list in {path}")
        elif vendor == "FortiGate":
            if not isinstance(data.get("versions"), Mapping):
                problems.append(f"{vendor}: missing versions object in {path}")
            if not isinstance(data.get("indexes"), Mapping):
                problems.append(f"{vendor}: missing indexes object in {path}")
    if problems:
        raise RuntimeError("Invalid fingerprint libraries:\n" + "\n".join(problems))

def main() -> None:
    parser = argparse.ArgumentParser(description="Unified IPv4/IPv6 firmware probe")
    parser.add_argument("-i", "--input", type=Path, required=True, help="JSON list containing vendor/ip/port")
    parser.add_argument("-o", "--output", type=Path, required=True)
    parser.add_argument("--details", action="store_true", help="write rich per-target results instead of compact matches")
    parser.add_argument("-c", "--concurrency", type=int, default=100)
    parser.add_argument("-t", "--timeout", type=float, default=8.0)
    parser.add_argument("-r", "--retries", type=int, default=1)
    parser.add_argument("--no-scheme-fallback", action="store_true")
    parser.add_argument("--fortigate-max-days", type=float, default=5.0)
    parser.add_argument("--fortigate-top-k", type=int, default=20)
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="disable processing progress output",
    )
    parser.add_argument(
        "--progress-interval",
        type=float,
        default=1.0,
        help="minimum seconds between progress updates (default: 1.0)",
    )
    args = parser.parse_args()

    records = _load_json_records(args.input)
    validate_fingerprint_libraries(str(row.get("vendor") or "") for row in records)
    common = dict(
        concurrency=args.concurrency,
        timeout=args.timeout,
        retries=args.retries,
        allow_scheme_fallback=not args.no_scheme_fallback,
        fortigate_max_days=args.fortigate_max_days,
        fortigate_top_k=args.fortigate_top_k,
        show_progress=not args.no_progress,
        progress_interval=max(0.1, args.progress_interval),
    )
    if args.details:
        result = probe_firmware_details(records, **common)
    else:
        result = probe_firmware_versions(records, **common)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"input": len(records), "output": len(result), "vendors": supported_vendors()}, ensure_ascii=False))


if __name__ == "__main__":
    main()
