# -*- coding: utf-8 -*-
import json, re, os, datetime, hashlib, ipaddress, time
from typing import Dict, Any, Optional

def extract_http_like_banner(service_data):
    """
    HTTP/HTTPS banner extractor.
    - Always extracts HTTP-like banner/body/title/body_sha256 when present.
    - If TLS handshake log is embedded in the HTTP response (common in HTTPS scans), 
      it parses TLS version/cipher suite/heartbeat and X.509 certificate fields and builds a TLS banner.
    Returns a dict with HTTP banner fields plus optional TLS fields.
    """

    # ------------- helpers -------------
    def safe_join_values(v):
        # Convert header value to a printable string
        if isinstance(v, list):
            safe_values = [json.dumps(x) if isinstance(x, dict) else str(x) for x in v]
            return ", ".join(safe_values)
        return json.dumps(v) if isinstance(v, dict) else str(v)

    def extract_true_keys(d):
        # Turn {"digital_signature": True, "key_encipherment": False} -> "digital_signature"
        if not isinstance(d, dict):
            return "N/A"
        return ", ".join([k for k, v in d.items() if v]) or "N/A"

    def format_constraints(constraints):
        if not isinstance(constraints, dict) or not constraints:
            return "N/A"
        key_mapping = {"is_ca": "CA", "max_path_len": "Max Path Len"}
        out = []
        for k, v in constraints.items():
            if k in key_mapping:
                out.append(f"{key_mapping[k]}: {v}")
        return ", ".join(out) if out else "N/A"

    def format_certificate_policies(policies):
        if not isinstance(policies, list) or not policies:
            return "N/A"
        out = []
        for p in policies:
            pid = p.get("id", "")
            if pid:
                out.append(f"Policy: {pid}")
            for cps in p.get("cps", []) or []:
                out.append(f"CPS: {cps}")
        return ", ".join(out) if out else "N/A"

    def format_authority_info_access(aia):
        if not isinstance(aia, dict) or not aia:
            return "N/A"
        out = []
        for url in aia.get("issuer_urls", []) or []:
            out.append(f"CA Issuers - URI:{url}")
        for url in aia.get("ocsp_urls", []) or []:
            out.append(f"OCSP - URI:{url}")
        return ", ".join(out) if out else "N/A"

    def format_scts(scts):
        if not isinstance(scts, list) or not scts:
            return "N/A"
        def ts2str(ts):
            try:
                return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime('%b %d %H:%M:%S %Y UTC')
            except Exception:
                return str(ts)
        lines = []
        for s in scts:
            lines.append("Signed Certificate Timestamp:")
            lines.append(f"  Version  : {s.get('version', 'N/A')}")
            lines.append(f"  Log ID   : {s.get('log_id', 'N/A')}")
            lines.append(f"  Timestamp: {ts2str(s.get('timestamp'))}")
            lines.append(f"  Signature: {s.get('signature', 'N/A')}")
        return "\n        ".join(lines)

    # ------------- root nodes convenience -------------
    status = service_data.get("status", "")
    if status != "success":
        return None
    
    result = service_data.get("result", {}) 
    response = result.get("response", {})

    # ------------- HTTP-like banner -------------
    protocol = response.get("protocol")

    http_version = (
        protocol.get("name", "HTTP/Unknown")
        if isinstance(protocol, dict)
        else protocol
        if isinstance(protocol, str) and protocol
        else "HTTP/Unknown"
        )
    
    status_line = response.get("status_line", "No status line")
    headers = response.get("headers", {}) or {}

    header_lines = [f"{http_version} {status_line}"]
    for key, values in headers.items():
        if key != 'unknown' and key != 'date': 
            line = f"{key.replace('_', '-').capitalize()}: {safe_join_values(values)}"
            header_lines.append(line)

    banner = "\n".join(header_lines)

    body = response.get("body", "")
    body = f"\n{body}" if body else ""

    body_sha256 = response.get("body_sha256", "No body_sha256")
    title_match = re.search(r"<title>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    title = title_match.group(1).strip() if title_match else ""
    out = {
            "Banner": banner,
            "Body Title": title,
            "Html Body": body,
            "Body sha256": body_sha256
    }

    # ------------- TLS (if present inside the HTTP exchange) -------------
    tls_banner = None

    handshake = (response.get("request", {}) or {}) \
                    .get("tls_log", {}) \
                    .get("handshake_log", {}) or {}

    if handshake:
        server_hello = handshake.get("server_hello", {}) or {}
        tls_version = (server_hello.get("version", {}) or {}).get("name", "N/A")
        tls_cipher_suite = (server_hello.get("cipher_suite", {}) or {}).get("name", "N/A")
        tls_heartbeat = server_hello.get("heartbeat", "N/A")

        cert_info = (handshake.get("server_certificates", {}) or {}) \
                        .get("certificate", {}) \
                        .get("parsed", {}) or {}

        version = cert_info.get("version", "N/A")
        serial_number = cert_info.get("serial_number", "N/A")
        signature_algorithm = (cert_info.get("signature_algorithm", {}) or {}).get("name", "N/A")
        issuer_dn = cert_info.get("issuer_dn", "N/A")
        subject_dn = cert_info.get("subject_dn", "N/A")
        org = (cert_info.get("subject", {}) or {}).get("organization", ["N/A"])
        org = org[0] if isinstance(org, list) and org else org if isinstance(org, str) else "N/A"

        validity = cert_info.get("validity", {}) or {}
        not_before = validity.get("start", "N/A")
        not_after = validity.get("end", "N/A")

        # Subject key info
        subject_key_info = cert_info.get("subject_key_info", {}) or {}
        key_alg = (subject_key_info.get("key_algorithm", {}) or {}).get("name", "N/A")
        subject_key_output = []
        if key_alg == "RSA":
            rsa = subject_key_info.get("rsa_public_key", {}) or {}
            subject_key_output.append(f"Public Key Algorithm: {key_alg}")
            subject_key_output.append(f"Public-Key: ({rsa.get('length', 'N/A')} bit)")
            subject_key_output.append(f"modulus: {rsa.get('modulus', 'N/A')}")
            subject_key_output.append(f"exponent: {rsa.get('exponent', 'N/A')}")
        elif key_alg == "ECDSA":
            ecdsa = subject_key_info.get("ecdsa_public_key", {}) or {}
            subject_key_output.append(f"Public Key Algorithm: {key_alg}")
            subject_key_output.append(f"Public-Key: ({ecdsa.get('length', 'N/A')} bit)")
            subject_key_output.append(f"pub: {ecdsa.get('pub', 'N/A')}")
            subject_key_output.append(f"curve: {ecdsa.get('curve', 'N/A')}")

        # Extensions
        extensions = cert_info.get("extensions", {}) or {}
        if extensions:
            key_usage = extensions.get("key_usage", {}) or {}
            extended_key_usage = extensions.get("extended_key_usage", {}) or {}
            basic_constraints = extensions.get("basic_constraints", {}) or {}
            subject_key_identifier = extensions.get("subject_key_id", "N/A")
            authority_key_identifier = extensions.get("authority_key_id", "N/A")
            certificate_policies = extensions.get("certificate_policies", []) or []
            authority_info_access = extensions.get("authority_info_access", {}) or {}
            san_dns = (extensions.get("subject_alt_name", {}) or {}).get("dns_names", "N/A")
            san_str = ", ".join(san_dns) if isinstance(san_dns, list) else (san_dns or "N/A")

            extensions_banner = f"""\
    Key Usage:
        {extract_true_keys(key_usage)}
    Extended Key Usage:
        {extract_true_keys(extended_key_usage)}
    Basic Constraints:
        {format_constraints(basic_constraints)}
    Subject Key Identifier:
        {subject_key_identifier}
    Authority Key Identifier:
        {authority_key_identifier}
    Certificate Policies:
        {format_certificate_policies(certificate_policies)}
    Authority Information Access:
        {format_authority_info_access(authority_info_access)}
    Subject Alternative Name:
        {san_str}
    CT Precertificate SCTs:
        {format_scts(extensions.get("signed_certificate_timestamps", []) or [])}"""
        else:
            extensions_banner = "N/A"

        signature = cert_info.get("signature", {}) or {}
        sig_alg_name = (signature.get("signature_algorithm", {}) or {}).get("name", "N/A")
        sig_value = signature.get("value", "N/A")
        sig_self_signed = signature.get("self_signed", "N/A")

        # TLS banner text block
        subject_key_block = ("\n\t" + "\n\t".join(subject_key_output)) if subject_key_output else ""
        tls_banner = f"""\
SSL Certificate
Version: {tls_version}
CipherSuit: {tls_cipher_suite}
HeartBeat: {tls_heartbeat}
Certificate Information:
Version: {version}
Serial Number: {serial_number}
Signature Algorithm: {signature_algorithm}
Issuer: {issuer_dn}
Subject: {subject_dn}{subject_key_block}
Validity:
    Not Before: {not_before}
    Not After : {not_after}
X509v3 Extensions:
    {extensions_banner}
Signature Algorithm: {sig_alg_name}
Signature Value: {sig_value}
Signature Self Signed: {sig_self_signed}"""

        # ------------- final payload -------------
        out = {
            "Banner": banner,
            "Body Title": title,
            "Html Body": body,
            "Body sha256": body_sha256,
            # TLS-related (present only if handshake was parsed)
            "TLS Banner": tls_banner,
            "Org": org
        }
    return out

def extract_jarm_banner(service_data):
    try:
        result = service_data.get("result", {})
        jarm_fingerprint = result.get("fingerprint", "")
        
        # 如果 JARM 为空或为全 0 fingerprint，则返回 None
        if not jarm_fingerprint or jarm_fingerprint == "0" * 62:
            return None
        
        return {"Jarm": jarm_fingerprint}
    except Exception as e:
        print(f"[!] JARM banner extraction error: {e}")
        return None

def extract_banner(service_data):
    if not isinstance(service_data, dict):
        return None

    result = service_data.get("result")
    if not isinstance(result, dict):
        return None

    banner = result.get("banner", "")
    if banner:
        return {"Banner": banner}
    return None

def extract_ssh_banner(service_data):
    try:
        ssh_info = service_data.get("result", {})
        server_id = ssh_info.get("server_id", {}).get("raw", "")
        key_type = ssh_info.get("key_exchange", {}).get("server_signature", {}).get("parsed", {}).get("algorithm", "")
        public_key = ssh_info.get("key_exchange", {}).get("server_host_key", {}).get("raw", "")
        fingerprint_sha256 = ssh_info.get("key_exchange", {}).get("server_host_key", {}).get("fingerprint_sha256", "")

        kex_algorithms = ssh_info.get("server_key_exchange", {}).get("kex_algorithms", [])
        host_key_algorithms = ssh_info.get("server_key_exchange", {}).get("host_key_algorithms", [])
        ciphers = ssh_info.get("server_key_exchange", {}).get("server_to_client_ciphers", [])
        macs = ssh_info.get("server_key_exchange", {}).get("server_to_client_macs", [])
        compression = ssh_info.get("server_key_exchange", {}).get("server_to_client_compression", [])

        banner = f"""\
SSH Version: {server_id}
Key Type: {key_type}
Public Key: {public_key}
Fingerprint_sha256: {fingerprint_sha256}
Kex Algorithms: {', '.join(kex_algorithms)}
Server Host Key Algorithms: {', '.join(host_key_algorithms)}
Encryption Algorithms: {', '.join(ciphers)}
MAC Algorithms: {', '.join(macs)}
Compression Algorithms: {', '.join(compression)}""".strip()
        return {
            "Banner": banner
        } if banner else None

    except Exception as e:
        print(f"[!] SSH banner extraction error: {e}")
        return None

def extract_redis_banner(service_data):
    try:
        result = service_data.get("result", {})

        ping_response = result.get('ping_response', 'Unknown')
        info_response = result.get('info_response', 'Unknown')
        nonexistent_response = result.get('nonexistent_response', 'Unknown')
        quit_response = result.get('quit_response', 'Unknown')

        banner = (
            f"Ping Response: {ping_response}\n"
            f"Info Response:\n{info_response}\n"
            f"Nonexistent Response: {nonexistent_response}\n"
            f"Quit Response: {quit_response}"
        )
        return {
            "Banner": banner.strip()
        } if banner else None
    
    except Exception as e:
        print(f"[!] Redis banner extraction error: {e}")
        return None


def extract_mongodb_banner(service_data):
    result = service_data.get("result", {})
    parts = []
    is_master = result.get("is_master", {})
    build_info = result.get("build_info", {})
    if is_master:
        parts.append("is_master:")
        parts.append(json.dumps(is_master, indent=2))
    if build_info:
        parts.append("build_info:")
        parts.append(json.dumps(build_info, indent=2))
    banner = "\n".join(parts)
    return {"Banner": banner} if banner else None

def extract_postgres_banner(service_data):
    """
    Build a PostgreSQL banner from service_data (ZGrab-like schema),
    and append TLS handshake & certificate info (if present).
    Return {"Banner": "..."} or None.
    """
    try:
        result = (service_data or {}).get("result", {}) or {}

        supported_versions = result.get('supported_versions', 'N/A')
        protocol_error     = result.get('protocol_error', {}) or {}
        startup_error      = result.get('startup_error', {}) or {}
        is_ssl             = result.get('is_ssl', None)  # may be bool/str/missing

        # ---------- helpers ----------
        def format_dict(d):
            # pretty JSON for dicts; fallback to str
            import json
            return json.dumps(d, indent=4, ensure_ascii=False) if isinstance(d, dict) else str(d)

        def safe_get(d, path, default="N/A"):
            cur = d
            for k in path:
                if not isinstance(cur, dict) or k not in cur:
                    return default
                cur = cur[k]
            return cur

        # ---------- TLS handshake & certificate ----------
        ssl_banner = "    N/A"
        tls_block_present = isinstance(safe_get(result, ["tls"], {}), dict) and bool(safe_get(result, ["tls", "handshake_log"], {}))
        if bool(is_ssl) or tls_block_present:
            handshake_log   = safe_get(result, ["tls", "handshake_log"], default={}) or {}
            server_hello    = handshake_log.get("server_hello", {}) or {}
            tls_version     = safe_get(server_hello, ["version", "name"])
            tls_cipher_suite= safe_get(server_hello, ["cipher_suite", "name"])
            tls_heartbeat   = server_hello.get("heartbeat", "N/A")

            cert_parsed = safe_get(
                handshake_log,
                ["server_certificates", "certificate", "parsed"],
                default={}
            ) or {}

            cert_version   = cert_parsed.get("version", "N/A")
            serial_number  = cert_parsed.get("serial_number", "N/A")
            sig_alg_name   = safe_get(cert_parsed, ["signature_algorithm", "name"])
            issuer_dn      = cert_parsed.get("issuer_dn", "N/A")
            subject_dn     = cert_parsed.get("subject_dn", "N/A")

            validity       = cert_parsed.get("validity", {}) or {}
            not_before     = validity.get("start", "N/A")
            not_after      = validity.get("end", "N/A")

            key_alg        = safe_get(cert_parsed, ["subject_key_info", "key_algorithm", "name"])
            subject_key_output = []
            if key_alg == "RSA":
                rsa_info = safe_get(cert_parsed, ["subject_key_info", "rsa_public_key"], default={}) or {}
                public_key_size = rsa_info.get("length", "N/A")
                modulus         = rsa_info.get("modulus", "N/A")
                exponent        = rsa_info.get("exponent", "N/A")
                subject_key_output.append(f"Public Key Algorithm: {key_alg}")
                subject_key_output.append(f"Public-Key: ({public_key_size} bit)")
                subject_key_output.append(f"  modulus: {modulus}")
                subject_key_output.append(f"  exponent: {exponent}")
            elif key_alg == "ECDSA":
                ec_info = safe_get(cert_parsed, ["subject_key_info", "ecdsa_public_key"], default={}) or {}
                public_key_size = ec_info.get("length", "N/A")
                pub             = ec_info.get("pub", "N/A")
                curve           = ec_info.get("curve", "N/A")
                subject_key_output.append(f"Public Key Algorithm: {key_alg}")
                subject_key_output.append(f"Public-Key: ({public_key_size} bit)")
                subject_key_output.append(f"  pub: {pub}")
                subject_key_output.append(f"  curve: {curve}")
            elif key_alg != "N/A":
                subject_key_output.append(f"Public Key Algorithm: {key_alg}")

            signature       = cert_parsed.get("signature", {}) or {}
            signature_alg   = safe_get(signature, ["signature_algorithm", "name"])
            signature_val   = signature.get("value", "N/A")
            signature_self  = signature.get("self_signed", "N/A")

            subject_key_block = ""
            if subject_key_output:
                subject_key_block = "\n        " + "\n        ".join(subject_key_output)

            ssl_banner = (
                f"    Version: {tls_version}\n"
                f"    CipherSuit: {tls_cipher_suite}\n"
                f"    HeartBeat: {tls_heartbeat}\n"
                f"Certificate Information:\n"
                f"    Version: {cert_version}\n"
                f"    Serial Number: {serial_number}\n"
                f"    Signature Algorithm: {sig_alg_name}\n"
                f"    Issuer: {issuer_dn}\n"
                f"    Validity:\n"
                f"        Not Before: {not_before}\n"
                f"        Not After : {not_after}\n"
                f"    Subject: {subject_dn}"
                f"{subject_key_block}\n"
                f"    Signature Algorithm: {signature_alg}\n"
                f"    Signature Value: {signature_val}\n"
                f"    Signature Self Signed: {signature_self}"
            )

        # ---------- final banner ----------
        banner = f"""\
Supported Versions: {supported_versions}
Protocol Error:
{format_dict(protocol_error)}
Startup Error:
{format_dict(startup_error)}
SSL Certificate:
{ssl_banner}""".strip()

        return {"Banner": banner} if banner else None

    except Exception as e:
        print(f"[!] PostgreSQL banner extraction error: {e}")
        return None

def extract_oracle_banner(service_data):
    try:
        result = service_data.get("result", {})
        handshake = result.get("handshake", {})
        accept_version = handshake.get("accept_version", 'N/A')

        def extract_true_keys(d):
            if isinstance(d, dict):
                return ", ".join([k for k, v in d.items() if v is True]) or "None"
            return "N/A"

        def format_dict(d):
            return json.dumps(d, indent=4, ensure_ascii=False) if isinstance(d, dict) else str(d)

        # Case 1: Connection refused
        if accept_version == 0:
            refuse_version = handshake.get("refuse_version", "N/A")
            refuse_error_raw = handshake.get("refuse_error_raw", "N/A")
            banner = f"""\
Refuse Version: {refuse_version}
Refuse Error Raw: {refuse_error_raw}"""
        
        # Case 2: Normal handshake
        else:
            global_service_options = handshake.get("global_service_options", {})
            nsn_service_versions = handshake.get("nsn_service_versions", {})
            banner = f"""\
Global Service Options:
    {extract_true_keys(global_service_options)}
NSN Service Versions:
{format_dict(nsn_service_versions)}"""
        return {
            "Banner": banner.strip()
        } if banner.strip() else None

    except Exception as e:
        print(f"[!] Oracle banner extraction error: {e}")
        return None

def extract_amqp_banner(service_data):
    try:
        result = service_data.get("result", {})
        server_properties = result.get("server_properties", {})

        # 解析 capabilities 字段
        unknown_props_str = server_properties.get("unknown_props", "{}")
        try:
            unknown_props = json.loads(unknown_props_str)
        except Exception:
            unknown_props = {}
        capabilities = unknown_props.get("capabilities", {})

        # 构造 banner 内容
        banner = (
            f"Product: {server_properties.get('product', 'Unknown')}\n"
            f"Product Version: {server_properties.get('version', 'Unknown')}\n"
            f"Platform: {server_properties.get('platform', 'Unknown')}\n"
            f"Capabilities:\n"
        )

        for key, value in capabilities.items():
            banner += f"    {key.replace('_', ' ').capitalize()}: {value}\n"
        return {
            "Banner": banner.strip()
        } if banner.strip() else None
    except Exception as e:
        print(f"[!] AMQP banner extraction error: {e}")
        return None

def extract_sql_banner(service_name, service_data):
    """
    Build a SQL service banner for MySQL (3306) or MSSQL (1433),
    and append TLS handshake & certificate info (if present) into the same banner.
    Return shape unchanged: {"Banner": "..."} or None.
    """
    try:
        result = service_data.get("result", {})
        banner = ""

        # ---------- helpers ----------
        def extract_true_keys(d):
            if not isinstance(d, dict):
                return []
            return [str(k).replace('_', ' ').title() for k, v in d.items() if v is True]

        def fmt_flags(flags):
            if isinstance(flags, dict):
                keys = extract_true_keys(flags)
                return "\n    " + "\n    ".join(keys) if keys else "\n    N/A"
            elif isinstance(flags, str):
                return f"\n    {flags}"
            else:
                return "\n    N/A"

        def safe_get(d, path, default="N/A"):
            cur = d
            for key in path:
                if not isinstance(cur, dict) or key not in cur:
                    return default
                cur = cur[key]
            return cur

        # ---------- SQL core banner ----------
        if service_name == "mysql3306":
            protocol_version = result.get("protocol_version", "N/A")
            server_version   = result.get("server_version", "N/A")
            status_flags     = result.get("status_flags", {})
            capability_flags = result.get("capability_flags", {})

            sql_banner = (
                f"Protocol Version: {protocol_version}\n"
                f"Server Version  : {server_version}\n"
                f"Status Flags    :{fmt_flags(status_flags)}\n"
                f"Capability Flags:{fmt_flags(capability_flags)}"
            )

        elif service_name == "mssql1433":
            version      = result.get("version", "N/A")
            encrypt_mode = result.get("encrypt_mode", "N/A")

            sql_banner = (
                f"Version     : {version}\n"
                f"Encrypt Mode: {encrypt_mode}"
            )

        else:
            # Unknown SQL service -> keep behavior consistent: return None
            return None

        # ---------- TLS handshake & certificate block ----------
        handshake_log = safe_get(result, ["tls", "handshake_log"], default={})
        ssl_banner = "    N/A"
        if isinstance(handshake_log, dict) and handshake_log:
            server_hello   = handshake_log.get("server_hello", {}) or {}
            tls_version    = safe_get(server_hello, ["version", "name"])
            tls_cipher     = safe_get(server_hello, ["cipher_suite", "name"])
            tls_heartbeat  = server_hello.get("heartbeat", "N/A")

            cert_parsed = safe_get(
                handshake_log,
                ["server_certificates", "certificate", "parsed"],
                default={}
            )

            # Certificate core fields
            cert_version   = cert_parsed.get("version", "N/A")
            serial_number  = cert_parsed.get("serial_number", "N/A")
            sig_alg_name   = safe_get(cert_parsed, ["signature_algorithm", "name"])
            issuer_dn      = cert_parsed.get("issuer_dn", "N/A")
            subject_dn     = cert_parsed.get("subject_dn", "N/A")

            validity       = cert_parsed.get("validity", {}) or {}
            not_before     = validity.get("start", "N/A")
            not_after      = validity.get("end", "N/A")

            # Subject key info
            key_alg        = safe_get(cert_parsed, ["subject_key_info", "key_algorithm", "name"])
            subject_key_output = []
            if key_alg == "RSA":
                rsa_info = safe_get(cert_parsed, ["subject_key_info", "rsa_public_key"], default={})
                public_key_size = rsa_info.get("length", "N/A")
                modulus         = rsa_info.get("modulus", "N/A")
                exponent        = rsa_info.get("exponent", "N/A")
                subject_key_output.append(f"Public Key Algorithm: {key_alg}")
                subject_key_output.append(f"Public-Key: ({public_key_size} bit)")
                subject_key_output.append(f"  modulus: {modulus}")
                subject_key_output.append(f"  exponent: {exponent}")
            elif key_alg == "ECDSA":
                ec_info = safe_get(cert_parsed, ["subject_key_info", "ecdsa_public_key"], default={})
                public_key_size = ec_info.get("length", "N/A")
                pub             = ec_info.get("pub", "N/A")
                curve           = ec_info.get("curve", "N/A")
                subject_key_output.append(f"Public Key Algorithm: {key_alg}")
                subject_key_output.append(f"Public-Key: ({public_key_size} bit)")
                subject_key_output.append(f"  pub: {pub}")
                subject_key_output.append(f"  curve: {curve}")
            elif key_alg != "N/A":
                subject_key_output.append(f"Public Key Algorithm: {key_alg}")

            signature = cert_parsed.get("signature", {}) or {}
            signature_alg  = safe_get(signature, ["signature_algorithm", "name"])
            signature_val  = signature.get("value", "N/A")
            signature_self = signature.get("self_signed", "N/A")

            subject_key_block = ""
            if subject_key_output:
                subject_key_block = "\n        " + "\n\t".join(subject_key_output)

            ssl_banner = (
                f"    Version: {tls_version}\n"
                f"    CipherSuit: {tls_cipher}\n"
                f"    HeartBeat: {tls_heartbeat}\n"
                f"Certificate Information:\n"
                f"    Version: {cert_version}\n"
                f"    Serial Number: {serial_number}\n"
                f"    Signature Algorithm: {sig_alg_name}\n"
                f"    Issuer: {issuer_dn}\n"
                f"    Validity:\n"
                f"        Not Before: {not_before}\n"
                f"        Not After : {not_after}\n"
                f"    Subject: {subject_dn}"
                f"{subject_key_block}\n"
                f"    Signature Algorithm: {signature_alg}\n"
                f"    Signature Value: {signature_val}\n"
                f"    Signature Self Signed: {signature_self}"
            )

        # ---------- final banner ----------
        banner = (
            f"{sql_banner}\n"
            f"SSL Certificate:\n"
            f"{ssl_banner}"
        ).strip()

        return {"Banner": banner} if banner else None

    except Exception as e:
        print(f"[!] SQL banner extraction error ({service_name}): {e}")
        return None

def extract_smb_banner(service_data: dict) -> dict | None:
    try:
        result = service_data.get('result', {})
        if not result:
            return None

        # 基础字段提取
        authentication = "enabled" if result.get('has_ntlm') else "disabled"
        smb_version = result.get('smb_version', {}).get('version_string', 'Unknown')
        os_info = result.get('native_os', 'Unknown') or 'Unknown'

        # SMB capabilities 解析
        capabilities = result.get('smb_capabilities', {})
        capabilities_list = []

        if capabilities.get('smb_dfs_support'):
            capabilities_list.append('dfs-support')
        if capabilities.get('smb_leasing_support'):
            capabilities_list.append('leasing-support')
        if capabilities.get('smb_multicredit_support'):
            capabilities_list.append('multicredit-support')

        capabilities_str = ", ".join(capabilities_list) if capabilities_list else "N/A"

        # 组装 banner 内容
        banner = f"""\
SMB Status:
    Authentication: {authentication}
    SMB Version: {smb_version}
    OS: {os_info}
    Capabilities: 
      {capabilities_str}"""

        return {"Banner": banner.strip()} if banner else None

    except Exception as e:
        print(f"[!] SMB banner extraction error: {e}")
        return None

# --------------------- 归一化与写出 ---------------------
def ipv6_to_int(ipv6_address: str) -> int:
    return int(ipaddress.IPv6Address(ipv6_address))

def ipv4_to_int(ipv4_address):
    ipv4_int = int(ipaddress.IPv4Address(ipv4_address))
    return ipv4_int

def banner_md5_hash(banner: str) -> int:
    md5_hash = hashlib.md5(banner.encode()).hexdigest()
    return int(md5_hash[:8], 16)

def separate_service_port(input_string: str) -> str:
    if input_string == "amqp0915672":
        return "amqp-5672"
    if input_string.startswith("pop3"):
        m = re.match(r"(pop3)(\d+)", input_string)
        if m:
            return f"{m.group(1)}-{m.group(2)}"
    if input_string == "ms-wbt-server":
        return "rdp-3389"
    if input_string == "ldap":
        return "ldap-389"
    m = re.match(r"([a-zA-Z]+)(\d+)", input_string)
    return f"{m.group(1)}-{m.group(2)}" if m else input_string

def upsert_service(
    ip: str,
    ip6int: int,
    service_name: str,
    fields: Dict[str, Any],
    *,
    now_ms: Optional[int] = None,
    overwrite: bool = True,
    all_data: Dict[str, Dict[str, Any]] = None,
    banner_hash_fn = None,
) -> None:
    if all_data is None:
        raise ValueError("upsert_service requires an all_data dict reference")
    if now_ms is None:
        now_ms = int(datetime.datetime.now().timestamp() * 1000)

    entry = all_data.setdefault(ip, {"IP Index": ip6int, "Services": {}, "Timestamp": now_ms})
    if "IP Index" not in entry:
        entry["IP Index"] = ip6int

    services = entry.setdefault("Services", {})
    svc = services.setdefault(service_name, {})

    # 自动补 Banner Hash
    if banner_hash_fn and ("Banner" in fields) and (fields.get("Banner")) and ("Banner Hash" not in fields):
        try:
            fields["Banner Hash"] = banner_hash_fn(fields["Banner"])
        except Exception:
            pass

    if overwrite:
        svc.update(fields)
    else:
        for k, v in fields.items():
            if k not in svc:
                svc[k] = v

    entry["Timestamp"] = now_ms

def write_to_json_file(filename: str, all_data: dict):
    with open(filename, 'w', encoding='utf-8') as f:
        for ip, value in all_data.items():
            f.write(json.dumps({ip: value}, ensure_ascii=False) + '\n')

# --------------------- 核心：把“提取 + 归一化 + 合并写出”整合 ---------------------
def _process_one_record(ip: str, services_dict: dict, *, all_data: dict):
    """把一条原始记录（包含各服务原始结果）转成统一结构并合并到 all_data。"""
    # IPv6 → int（若是 IPv4 也兼容：转为 IPv6-mapped 会失败，因此做兜底）
    try:
        ip6int = ipv6_to_int(ip)
    except Exception:
        ip6int = ipv4_to_int(ip)

    for raw_name, service_data in services_dict.items():
        # 先按类型提取“内容字典 result_fields”
        result_fields = None
        if   raw_name.startswith(("http", "https")): result_fields = extract_http_like_banner(service_data)
        elif raw_name.startswith(("jarm")):          result_fields = extract_jarm_banner(service_data)
        elif raw_name.startswith("ssh"):             result_fields = extract_ssh_banner(service_data)
        elif raw_name.startswith("redis"):           result_fields = extract_redis_banner(service_data)
        elif raw_name.startswith("mongodb"):         result_fields = extract_mongodb_banner(service_data)
        elif raw_name.startswith("postgres"):        result_fields = extract_postgres_banner(service_data)
        elif raw_name.startswith("oracle"):          result_fields = extract_oracle_banner(service_data)
        elif raw_name.startswith("amqp"):            result_fields = extract_amqp_banner(service_data)
        elif raw_name.startswith(("mysql", "mssql")):result_fields = extract_sql_banner(raw_name, service_data)
        elif raw_name.startswith("smb"):             result_fields = extract_smb_banner(service_data)
        elif raw_name in ["ms-wbt-server", "ldap"]:  result_fields = {"Banner": service_data}
        else:                                        result_fields = extract_banner(service_data)

        if not result_fields:
            continue

        # —— 统一的 service 命名与合并策略 ——
        # 1) HTTP/HTTPS：规范化名（http-80 / https-443…），https 包含 TLS 字段
        if raw_name.startswith(("http", "https")):
            svc = separate_service_port(raw_name)
            fields = {}
            # 公共 HTTP 字段
            for k in ("Banner", "Body Title", "Html Body", "Body sha256"):
                if k in result_fields:
                    fields[k] = result_fields[k]
            # HTTPS 才可能有 TLS/Org
            if raw_name.startswith("https"):
                for k in ("TLS Banner", "Org"):
                    if k in result_fields:
                        fields[k] = result_fields[k]
            upsert_service(ip, ip6int, svc, fields, all_data=all_data, banner_hash_fn=banner_md5_hash)
            continue

        # 2) JARM：把 jarm#### 直接映射到 https-#### 同一服务下，字段名为 "Jarm"
        if raw_name.startswith("jarm"):
            svc = re.sub(r'jarm(?=\d)', 'https-', raw_name, flags=re.IGNORECASE)
            upsert_service(ip, ip6int, svc,
                           {"Jarm": result_fields.get("Jarm", "")},
                           all_data=all_data, banner_hash_fn=banner_md5_hash)
            continue

        # 3) 其他：规范化服务名并写入 Banner
        svc = separate_service_port(raw_name)
        upsert_service(ip, ip6int, svc,
                       {"Banner": result_fields.get("Banner", "")},
                       all_data=all_data, banner_hash_fn=banner_md5_hash)

def banner_extract_integrated(input_file: str, log_every: int = 10000) -> str:
    """
    从 Hhitlist-service_YYYY-MM-DD 读取，合并为统一结构，
    并输出到 Hhitlist-banner_YYYY-MM-DD.jsonl，同时打印进度。
    """
    all_data: Dict[str, Dict[str, Any]] = {}
    total, start_time = 0, time.time()

    with open(input_file, "r", encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if not ln:
                continue
            try:
                obj = json.loads(ln)
            except Exception:
                continue

            ip = obj.get("ip")
            if not ip:
                continue

            services = obj.get("data", {}) or {}
            _process_one_record(ip, services, all_data=all_data)

            total += 1
            if total % log_every == 0:
                elapsed = time.time() - start_time
                rate = total / elapsed if elapsed > 0 else 0
                print(f"[banner extract] {total} records processed, elapsed={elapsed:.1f}s, rate={rate:.1f}/s")

    elapsed = time.time() - start_time
    print(f"[done banner extract] total={total} processed, elapsed={elapsed:.2f}s, avg_rate={total/elapsed:.1f}/s")

    return all_data

def ldap_rdp_banner_extract(input_file: str, all_data: Dict[str, Dict[str, Any]]) -> str:

    """
    Parse nmap output file.
    - Only collect banners for ports with state 'open'
    - Remove any line containing 'ldap-rootdse:'
    - Remove any line containing 'System_Time:'
    - For lines starting with '|_', remove '|_' and prepend one space
    - Preserve newlines and indentation
    """

    results: dict[str, dict[str, str]] = {}

    current_ip = None
    current_service = None
    collecting = False
    banner_lines: list[str] = []

    def flush_banner():
        nonlocal banner_lines, collecting
        if collecting and current_ip and current_service and banner_lines:
            banner = "\n".join(banner_lines).rstrip()
            results.setdefault(current_ip, {})
            results[current_ip][current_service] = banner
        banner_lines = []
        collecting = False

    with open(input_file, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.read().splitlines()

    for raw in lines:
        # ---------- 1) New host ----------
        m_ip = re.match(
            r"^Nmap scan report for\s+([0-9a-fA-F:.]+)\s*$",
            raw
        )

        if m_ip:
            flush_banner()
            current_ip = m_ip.group(1)
            current_service = None
            collecting = False
            continue

        # ---------- 2) Port line ----------
        # Example: 3389/tcp open ms-wbt-server
        m_port = re.match(r"^\s*\d+/tcp\s+(\w+)\s+(\S+)\s*$", raw)
        if m_port:
            flush_banner()
            state = m_port.group(1)
            service = m_port.group(2)

            if state == "open":
                current_service = service
                collecting = True
            else:
                current_service = None
                collecting = False
            continue

        # ---------- 3) Collect banner ----------
        if collecting and current_ip and current_service:
            if raw.startswith("|"):
                content = raw[1:]

                # |_ → 删除并补一个空格
                if content.startswith("_"):
                    content = " " + content[1:]

                # 过滤不需要的行
                if "ldap-rootdse:" in content:
                    continue
                if "System_Time:" in content:
                    continue

                banner_lines.append(content.rstrip())
            else:
                flush_banner()

    # ---------- flush last ----------
    flush_banner()
    for ip, services in results.items():
        _process_one_record(ip, services, all_data=all_data)
            
    return all_data