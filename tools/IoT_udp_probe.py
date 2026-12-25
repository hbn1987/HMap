#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
IoT UDP 主动探测 / 响应解析。

用途：
    runner_iot.py 的 IoT 流程先用 HMap 的 udp 模块完成端口发现，
    再调用本脚本对命中的 ip:port 发送协议载荷并解析响应，
    输出与 zgrab2 multiple 兼容的 JSONL：

        {"ip": "...", "data": {"iot_udp161": {
            "protocol": "snmp",
            "status": "success",
            "result": {"banner": "...", "raw": "hex", "fields": {...}}
        }}}

支持端口：
    161/162  SNMP      GET 1.3.6.1.2.1.1.1.0 (sysDescr)
    1900     SSDP/UPnP M-SEARCH
    5353     mDNS      _services._dns-sd._udp.local PTR
    5683     CoAP      GET /.well-known/core
    47808    BACnet/IP Who-Is
"""

import argparse
import json
import os
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

# 端口 -> 协议
UDP_PROTOCOLS = {
    161: "snmp",
    162: "snmp",
    1900: "ssdp",
    5353: "mdns",
    5683: "coap",
    47808: "bacnet",
}

DEFAULT_PAYLOAD_DIR = os.path.join("tools", "data", "iot_udp_payloads")


# ============================================================
# 载荷构造
# ============================================================

def _ber_len(n):

    if n < 0x80:
        return bytes([n])

    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")

    return bytes([0x80 | len(raw)]) + raw


def _ber_tlv(tag, content):

    return bytes([tag]) + _ber_len(len(content)) + content


def _ber_int(value):

    if value == 0:
        return b"\x00"

    return value.to_bytes(
        (value.bit_length() + 8) // 8,
        "big",
        signed=True,
    )


def _ber_oid(oid):

    parts = [int(x) for x in oid.strip(".").split(".")]

    if len(parts) < 2:
        raise ValueError("invalid OID: %s" % oid)

    out = bytearray([40 * parts[0] + parts[1]])

    for value in parts[2:]:

        chunk = [value & 0x7F]
        value >>= 7

        while value:
            chunk.insert(0, (value & 0x7F) | 0x80)
            value >>= 7

        out.extend(chunk)

    return bytes(out)


def snmp_get_sysdescr(community=b"public", request_id=0x71A2B3C4):
    """SNMPv2c GET 1.3.6.1.2.1.1.1.0 (sysDescr.0)"""

    oid = _ber_tlv(0x06, _ber_oid("1.3.6.1.2.1.1.1.0"))
    varbind = _ber_tlv(0x30, oid + _ber_tlv(0x05, b""))
    varbind_list = _ber_tlv(0x30, varbind)

    pdu = _ber_tlv(
        0xA0,
        _ber_tlv(0x02, _ber_int(request_id))
        + _ber_tlv(0x02, b"\x00")
        + _ber_tlv(0x02, b"\x00")
        + varbind_list,
    )

    return _ber_tlv(
        0x30,
        _ber_tlv(0x02, _ber_int(1))
        + _ber_tlv(0x04, community)
        + pdu,
    )


def ssdp_msearch():

    return (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"MX: 1\r\n"
        b"ST: ssdp:all\r\n"
        b"USER-AGENT: iot-scan/1.0\r\n"
        b"\r\n"
    )


def _dns_qname(name):

    out = bytearray()

    for label in name.strip(".").split("."):

        raw = label.encode("latin-1", "ignore")

        if len(raw) > 63:
            raise ValueError("label too long")

        out.append(len(raw))
        out.extend(raw)

    out.append(0)

    return bytes(out)


def mdns_query(name="_services._dns-sd._udp.local"):

    # ID=0, flags=0, QDCOUNT=1, AN/NS/AR=0
    header = b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"

    question = _dns_qname(name) + b"\x00\x0c" + b"\x00\x01"

    return header + question


def coap_get_wellknown():
    """CoAP GET /.well-known/core (CON)"""

    # ver=1, type=0(CON), tkl=0, code=0.01 GET, message id=0x0001
    header = b"\x40\x01\x00\x01"

    options = bytearray()

    # Uri-Path: 11 = .well-known
    options.append((11 << 4) | 11)
    options.extend(b".well-known")

    # Uri-Path: 0 = core
    options.append((0 << 4) | 4)
    options.extend(b"core")

    return header + bytes(options)


def bacnet_whois():
    """BACnet/IP Who-Is 广播帧"""

    return (
        b"\x81\x0a\x00\x0c"   # BVLC: type=0x81, function=0x0a, length=12
        b"\x01\x20"           # NPDU: version=1, control=0x20 (no routing)
        b"\xff\xff"           # DNET broadcast
        b"\x00"               # DLEN
        b"\xff"               # hop count
        b"\x10\x08"           # APDU: Unconfirmed-Req, Who-Is
    )


PAYLOAD_BUILDERS = {
    161: snmp_get_sysdescr,
    162: snmp_get_sysdescr,
    1900: ssdp_msearch,
    5353: mdns_query,
    5683: coap_get_wellknown,
    47808: bacnet_whois,
}


def build_payload(port):

    builder = PAYLOAD_BUILDERS.get(int(port))

    if builder is None:
        return b"\n"

    return builder()


def write_payload_dir(directory=DEFAULT_PAYLOAD_DIR):
    """生成 HMap --probe-args=dir:<dir> 所需的 <port>.pkt 文件"""

    os.makedirs(directory, exist_ok=True)

    for port in sorted(PAYLOAD_BUILDERS):

        path = os.path.join(directory, "%d.pkt" % port)

        payload = build_payload(port)

        old = None

        if os.path.exists(path):
            with open(path, "rb") as f:
                old = f.read()

        if old != payload:
            with open(path, "wb") as f:
                f.write(payload)

    return directory


# ============================================================
# 响应解析
# ============================================================

def _ber_read_tlv(data, offset):

    if offset + 2 > len(data):
        raise ValueError("truncated TLV")

    tag = data[offset]
    offset += 1

    length = data[offset]
    offset += 1

    if length & 0x80:

        count = length & 0x7F

        if count == 0 or offset + count > len(data):
            raise ValueError("invalid length")

        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count

    if offset + length > len(data):
        raise ValueError("truncated value")

    return tag, data[offset:offset + length], offset + length


def _decode_oid(raw):

    if not raw:
        return ""

    first = raw[0]
    parts = [first // 40, first % 40]

    value = 0

    for byte in raw[1:]:

        value = (value << 7) | (byte & 0x7F)

        if not byte & 0x80:
            parts.append(value)
            value = 0

    return ".".join(str(x) for x in parts)


def _ber_read_int(raw):

    if not raw:
        return 0

    return int.from_bytes(raw, "big", signed=True)


def parse_snmp(data):

    info = {}

    try:

        _, message, _ = _ber_read_tlv(data, 0)

        offset = 0

        _, version, offset = _ber_read_tlv(message, offset)
        _, community, offset = _ber_read_tlv(message, offset)
        _, pdu, offset = _ber_read_tlv(message, offset)

        info["version"] = _ber_read_int(version) + 1
        info["community"] = community.decode("utf-8", "replace")

        inner = 0

        _, _, inner = _ber_read_tlv(pdu, inner)  # request-id
        _, error_status, inner = _ber_read_tlv(pdu, inner)
        _, error_index, inner = _ber_read_tlv(pdu, inner)
        _, varbind_list, inner = _ber_read_tlv(pdu, inner)

        info["error_status"] = _ber_read_int(error_status)
        info["error_index"] = _ber_read_int(error_index)

        varbinds = []

        cursor = 0

        while cursor < len(varbind_list):

            _, varbind, cursor = _ber_read_tlv(varbind_list, cursor)

            inner_cursor = 0

            _, oid_raw, inner_cursor = _ber_read_tlv(varbind, inner_cursor)
            value_tag, value_raw, inner_cursor = _ber_read_tlv(
                varbind,
                inner_cursor,
            )

            if value_tag in (0x04, 0x05):
                value = value_raw.decode("utf-8", "replace")
            elif value_tag in (0x02, 0x41, 0x42, 0x43, 0x46):
                value = str(_ber_read_int(value_raw))
            elif value_tag == 0x40:
                value = value_raw.hex()
            else:
                value = value_raw.decode("latin-1", "replace")

            varbinds.append(
                {
                    "oid": _decode_oid(oid_raw),
                    "value": value,
                }
            )

        info["varbinds"] = varbinds

        for item in varbinds:
            if item["oid"] == "1.3.6.1.2.1.1.1.0":
                info["sys_descr"] = item["value"]
                break

        if "sys_descr" not in info and varbinds:
            info["sys_descr"] = varbinds[0]["value"]

    except Exception as exc:
        info["parse_error"] = str(exc)

    return info


def _dns_read_name(data, offset):
    """返回 (name, next_offset)，支持 DNS 压缩指针"""

    labels = []
    next_offset = None
    jumped = False
    hops = 0

    while True:

        if offset >= len(data):
            break

        length = data[offset]

        if length == 0:
            offset += 1
            if not jumped:
                next_offset = offset
            break

        if length & 0xC0 == 0xC0:

            if offset + 1 >= len(data):
                break

            pointer = ((length & 0x3F) << 8) | data[offset + 1]

            if not jumped:
                next_offset = offset + 2

            jumped = True
            offset = pointer
            hops += 1

            if hops > 32:
                break

            continue

        label = data[offset + 1:offset + 1 + length]
        labels.append(label.decode("latin-1", "replace"))
        offset += 1 + length

        if not jumped:
            next_offset = offset

    return ".".join(labels), (offset if next_offset is None else next_offset)


def parse_mdns(data):

    info = {}

    try:

        if len(data) < 12:
            return info

        qdcount = int.from_bytes(data[4:6], "big")
        ancount = int.from_bytes(data[6:8], "big")
        nscount = int.from_bytes(data[8:10], "big")
        arcount = int.from_bytes(data[10:12], "big")

        offset = 12

        for _ in range(qdcount):
            _, offset = _dns_read_name(data, offset)
            offset += 4

        answers = []

        for _ in range(ancount + nscount + arcount):

            name, offset = _dns_read_name(data, offset)

            if offset + 10 > len(data):
                break

            rtype = int.from_bytes(data[offset:offset + 2], "big")
            # class
            offset += 2
            ttl = int.from_bytes(data[offset:offset + 4], "big")
            rdlength = int.from_bytes(data[offset + 4:offset + 6], "big")
            offset += 6

            rdata_offset = offset
            offset += rdlength

            record = {
                "name": name,
                "type": rtype,
                "ttl": ttl,
            }

            if rtype == 12:  # PTR
                target, _ = _dns_read_name(data, rdata_offset)
                record["ptr"] = target
            elif rtype == 16:  # TXT
                txt = []
                cursor = rdata_offset
                end = min(rdata_offset + rdlength, len(data))
                while cursor < end:
                    size = data[cursor]
                    cursor += 1
                    txt.append(
                        data[cursor:cursor + size]
                        .decode("utf-8", "replace")
                    )
                    cursor += size
                record["txt"] = txt
            elif rtype == 33:  # SRV
                record["port"] = int.from_bytes(
                    data[rdata_offset + 4:rdata_offset + 6],
                    "big",
                )
                target, _ = _dns_read_name(data, rdata_offset + 6)
                record["target"] = target

            answers.append(record)

        info["answers"] = answers

        services = []

        for record in answers:
            if record.get("type") == 12 and record.get("ptr"):
                services.append(record["ptr"])

        info["services"] = list(dict.fromkeys(services))

    except Exception as exc:
        info["parse_error"] = str(exc)

    return info


def parse_coap(data):

    info = {}

    try:

        if len(data) < 4:
            return info

        first = data[0]

        info["version"] = (first >> 6) & 0x03
        info["type"] = (first >> 4) & 0x03
        info["code"] = data[1]
        info["message_id"] = int.from_bytes(data[2:4], "big")

        offset = 4 + (first & 0x0F)

        while offset < len(data):

            header = data[offset]
            offset += 1

            if header == 0xFF:
                break

            delta = (header >> 4) & 0x0F
            length = header & 0x0F

            if delta == 13:
                delta = 13 + data[offset]
                offset += 1
            elif delta == 14:
                delta = 269 + int.from_bytes(data[offset:offset + 2], "big")
                offset += 2

            if length == 13:
                length = 13 + data[offset]
                offset += 1
            elif length == 14:
                length = 269 + int.from_bytes(data[offset:offset + 2], "big")
                offset += 2

            offset += length

        if offset < len(data):
            info["payload"] = data[offset:].decode("utf-8", "replace")

    except Exception as exc:
        info["parse_error"] = str(exc)

    return info


def parse_bacnet(data):

    info = {}

    try:

        if len(data) < 8 or data[0] != 0x81:
            return info

        info["bvlc_function"] = data[1]
        info["bvlc_length"] = int.from_bytes(data[2:4], "big")
        info["npdu_version"] = data[6]

        control = data[7]
        offset = 8

        if control & 0x20:  # DNET/DLEN/DADR present
            offset += 2
            dlen = data[offset]
            offset += 1 + dlen

        if control & 0x08:  # network layer message
            return info

        if offset >= len(data):
            return info

        apdu_type = data[offset] & 0xF0
        service = data[offset + 1] if offset + 1 < len(data) else None

        info["apdu_type"] = apdu_type
        info["service_choice"] = service

        if apdu_type == 0x10 and service == 0x00:  # I-Am
            # objectID(4) maxAPDU(4) segmentation(1) vendorID(2)
            if offset + 13 <= len(data):
                object_id = int.from_bytes(data[offset + 2:offset + 6], "big")
                info["device_object_id"] = object_id
                info["segmentation"] = data[offset + 10]
                info["vendor_id"] = int.from_bytes(
                    data[offset + 11:offset + 13],
                    "big",
                )

    except Exception as exc:
        info["parse_error"] = str(exc)

    return info


def parse_ssdp(data):

    info = {}

    try:

        text = data.decode("latin-1", "replace")

        lines = text.splitlines()

        if lines:
            info["status_line"] = lines[0].strip()

        headers = {}

        for line in lines[1:]:

            if ":" not in line:
                continue

            key, value = line.split(":", 1)
            headers[key.strip().upper()] = value.strip()

        info["headers"] = headers

        for key in ("SERVER", "ST", "USN", "LOCATION", "NT"):
            if key in headers:
                info[key.lower()] = headers[key]

    except Exception as exc:
        info["parse_error"] = str(exc)

    return info


# ============================================================
# 单目标探测
# ============================================================

def _printable(raw, limit=2048):

    text = raw.decode("latin-1", "replace")

    out = []

    for ch in text:

        if ch in "\r\n\t":
            out.append(ch)
        elif 32 <= ord(ch) < 127:
            out.append(ch)
        else:
            out.append(".")

        if len(out) >= limit:
            break

    return "".join(out)


def probe_one(ip, port, timeout=2.0, retries=2):

    protocol = UDP_PROTOCOLS.get(port, "udp")

    payload = build_payload(port)

    family = socket.AF_INET6 if ":" in ip else socket.AF_INET

    last_error = ""

    for _ in range(max(1, retries)):

        sock = None

        try:

            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.settimeout(timeout)

            sock.sendto(payload, (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port))

            data, _ = sock.recvfrom(65535)

            if not data:
                continue

            fields = {}
            banner = ""

            if protocol == "snmp":
                fields = parse_snmp(data)
                descr = fields.get("sys_descr") or ""
                banner = "SNMP sysDescr: %s" % (descr or "(no sysDescr)")

            elif protocol == "ssdp":
                fields = parse_ssdp(data)
                parts = ["SSDP/UPnP device"]
                for key in ("server", "st", "usn", "location"):
                    if fields.get(key):
                        parts.append("%s: %s" % (key.upper(), fields[key]))
                banner = "\n".join(parts)

            elif protocol == "mdns":
                fields = parse_mdns(data)
                services = fields.get("services") or []
                names = []

                for record in fields.get("answers") or []:
                    if record.get("ptr"):
                        names.append(record["ptr"])
                    elif record.get("type") == 33 and record.get("target"):
                        names.append(record["target"])

                names = list(dict.fromkeys(names + services))

                banner = "mDNS services: %s" % (
                    ", ".join(names) if names else "(no service)"
                )

            elif protocol == "coap":
                fields = parse_coap(data)
                banner = "CoAP response code=%s payload=%s" % (
                    fields.get("code"),
                    (fields.get("payload") or "")[:512],
                )

            elif protocol == "bacnet":
                fields = parse_bacnet(data)
                banner = (
                    "BACnet I-Am: vendor_id=%s device_object_id=%s"
                    % (
                        fields.get("vendor_id"),
                        fields.get("device_object_id"),
                    )
                )

            else:
                banner = "%s response" % protocol.upper()

            return {
                "protocol": protocol,
                "banner": banner.strip(),
                "raw": data[:4096].hex(),
                "preview": _printable(data),
                "fields": fields,
            }

        except socket.timeout:
            last_error = "timeout"
        except OSError as exc:
            last_error = str(exc)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    if last_error:
        return None

    return None


# ============================================================
# 输入 / 输出
# ============================================================

def read_targets(input_file, ports):

    port_set = set(int(p) for p in ports)

    seen = set()

    targets = []

    with open(input_file, "r", encoding="utf-8", errors="ignore") as f:

        for line in f:

            line = line.strip()

            if not line:
                continue

            parts = [x.strip() for x in line.split(",")]

            if len(parts) < 2:
                continue

            ip = parts[0]

            # 兼容 ip,,port 与 ip,port / ip,domain,port
            port_fields = [p for p in parts[1:] if p]

            if not port_fields:
                continue

            try:
                port = int(port_fields[-1])
            except ValueError:
                continue

            if port not in port_set:
                continue

            key = (ip, port)

            if key in seen:
                continue

            seen.add(key)
            targets.append(key)

    return targets


def main():

    parser = argparse.ArgumentParser(
        description="IoT UDP 主动探测并输出 zgrab2 兼容 JSONL"
    )

    parser.add_argument(
        "--input",
        required=True,
        help="HMap 端口扫描输出（ip,,port 或 ip,port）",
    )

    parser.add_argument(
        "--output",
        required=True,
        help="输出 JSONL 文件",
    )

    parser.add_argument(
        "--ports",
        default=",".join(str(p) for p in sorted(UDP_PROTOCOLS)),
        help="仅探测这些 UDP 端口",
    )

    parser.add_argument(
        "--threads",
        type=int,
        default=200,
        help="并发探测线程数",
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=2.0,
        help="单次探测超时（秒）",
    )

    parser.add_argument(
        "--retries",
        type=int,
        default=2,
        help="重试次数",
    )

    args = parser.parse_args()

    ports = [int(p) for p in args.ports.split(",") if p.strip()]

    targets = read_targets(args.input, ports)

    print(
        "[IoT UDP] targets=%d ports=%s threads=%d"
        % (len(targets), ",".join(str(p) for p in ports), args.threads)
    )

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)

    stats = {"done": 0, "hit": 0}

    start = time.time()

    lock = threading.Lock()

    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:

        future_map = {
            pool.submit(
                probe_one,
                ip,
                port,
                args.timeout,
                args.retries,
            ): (ip, port)
            for ip, port in targets
        }

        with open(args.output, "w", encoding="utf-8") as out:

            for future in as_completed(future_map):

                ip, port = future_map[future]

                result = future.result()

                with lock:
                    stats["done"] += 1
                    done = stats["done"]

                if not result:
                    continue

                with lock:
                    stats["hit"] += 1

                record = {
                    "ip": ip,
                    "data": {
                        "iot_udp%d" % port: {
                            "protocol": result["protocol"],
                            "status": "success",
                            "result": result,
                        }
                    },
                }

                out.write(json.dumps(record, ensure_ascii=False) + "\n")

                if done % 2000 == 0:

                    elapsed = time.time() - start

                    print(
                        "[IoT UDP] %d/%d hit=%d rate=%.1f/s"
                        % (
                            done,
                            len(targets),
                            stats["hit"],
                            done / elapsed if elapsed else 0,
                        )
                    )

    print(
        "[IoT UDP] finished targets=%d hit=%d output=%s"
        % (len(targets), stats["hit"], args.output)
    )

    return 0


if __name__ == "__main__":
    sys.exit(main())
