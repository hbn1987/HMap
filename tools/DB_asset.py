import json
import re
import datetime
import hashlib
import ipaddress
import os
from pymongo import MongoClient
import pandas as pd
import shutil

def ipv6_to_int(ipv6_address):
    ipv6_int = int(ipaddress.IPv6Address(ipv6_address))
    return ipv6_int

def banner_md5_hash(banner):
    md5_hash = hashlib.md5(banner.encode()).hexdigest()
    return int(md5_hash[:8], 16)

def get_service(data):
    service = next(iter(data['data']))
    return service

def separate_service_port(input_string):
    if input_string == "jarm443":
        return "tls-443"
    if input_string == "amqp0915672":
        return "amqp-5672"
    if input_string.startswith("pop3"):
        match = re.match(r"(pop3)(\d+)", input_string)
        if match:
            service = match.group(1)
            port = match.group(2)
            return f"{service}-{port}"
    
    match = re.match(r"([a-zA-Z]+)(\d+)", input_string)
    if match:
        letters = match.group(1)
        numbers = match.group(2)
        return f"{letters}-{numbers}"
    else:
        return input_string

def write_to_json_file(filename):
    with open(filename, 'w') as f:
        json.dump(all_data, f, indent=4)

def update_global_data(ip, entry):
    if ip in all_data:
        all_data[ip]['Services'].update(entry['Services'])
    else:
        all_data[ip] = entry

def add_global_data(ip, entry):
    if ip in all_data:
        all_data[ip].update(entry)
    else:
        all_data[ip] = entry        

def extract_banner(service, data):
    banner = data['data'][service]['result']['banner'].strip()
    ip = data['ip']
    ip6int = ipv6_to_int(ip)
    service = separate_service_port(service)
    banner_hash = banner_md5_hash(banner)
    # print(f"IP: {ip}\nIP Index: {ip6int}\nService: {service}\nBanner:\n{banner}\nBanner Hash: {banner_hash}\n")
    entry = {
        "IP Index": ip6int,
        "Services": {service: {"Banner": banner, "Banner Hash": banner_hash}},
        "Timestamp": int(datetime.datetime.now().timestamp() * 1000)
    }
    update_global_data(ip, entry)

def extract_ssh_data(service, data):
    ip = data['ip']
    ip6int = ipv6_to_int(ip)
    service = separate_service_port(service)

    ssh_info = data['data']['ssh22']['result']
    
    # Extract SSH service version
    ssh_version = ssh_info['server_id']['raw']
    
    # Extract public key information
    kye_type = ssh_info['key_exchange']['server_signature']['parsed']['algorithm']
    public_key = ssh_info['key_exchange']['server_host_key']['raw']
    
    # Service public key fingerprint
    fingerprint_sha256 = ssh_info['key_exchange']['server_host_key']['fingerprint_sha256']
    
    # Extract Kex algorithms
    kex_algorithms = ssh_info['server_key_exchange']['kex_algorithms']
    
    # Extract Server Host Key Algorithms
    host_key_algorithms = ssh_info['server_key_exchange']['host_key_algorithms']
    
    # Extract Encryption Algorithms
    server_to_client_ciphers = ssh_info['server_key_exchange']['server_to_client_ciphers']
    
    # Extract MAC Algorithms
    server_to_client_macs = ssh_info['server_key_exchange']['server_to_client_macs']
    
    # Extract Compression Algorithms
    server_to_client_compression = ssh_info['server_key_exchange']['server_to_client_compression']
    
    banner = f"""\
SSH Version: {ssh_version}
Key Type: {kye_type}
Public Key: {public_key}
Fingerprint_sha256: {fingerprint_sha256}
Kex Algorithms:
    {', '.join(kex_algorithms)}
Server Host Key Algorithms:
    {', '.join(host_key_algorithms)}
Encryption Algorithms:
    {', '.join(server_to_client_ciphers)}
MAC Algorithms:
    {', '.join(server_to_client_macs)}
Compression Algorithms:
    {', '.join(server_to_client_compression)}\
""" 
    banner_hash = banner_md5_hash(banner)
    # print(f"IP: {ip}\nIP Index: {ip6int}\nService: {service}\nBanner:\n{banner}\nBanner Hash: {banner_hash}\n")
    entry = {
        "IP Index": ip6int,
        "Services": {service: {"Banner": banner, "Banner Hash": banner_hash}},
        "Timestamp": int(datetime.datetime.now().timestamp() * 1000)
    }
    update_global_data(ip, entry)

def extract_http_data(service, data):
    ip = data['ip']
    ip6int = ipv6_to_int(ip)
    service = separate_service_port(service)

    response_data = data.get('data', {}).get('http80', {}).get('result', {}).get('response', {})
    http_version = response_data.get('protocol', {}).get('name', 'HTTP/Unknown')
    status_line = response_data.get('status_line', 'No status line')
    headers = response_data.get('headers', {})

    body = response_data.get('body', '')
    body_sha256 = response_data.get('body_sha256', 'No body_sha256')

    title_match = re.search(r'<title>(.*?)</title>', body, re.IGNORECASE)
    title = title_match.group(1) if title_match else "No title found"

    response_headers = [f"{http_version} {status_line}"]
    response_headers += [f"{key.replace('_', '-').capitalize()}: {', '.join(value)}" 
                     for key, value in headers.items() if key != 'unknown']


    banner = "\n".join(response_headers)
    banner_hash = banner_md5_hash(banner)
    # print(f"IP: {ip}\nIP Index: {ip6int}\nService: {service}\nBanner:\n{banner}\nBody_title: {title}\nBody_sha256: {body_sha256}\nBanner Hash: {banner_hash}\n")
    entry = {
        "IP Index": ip6int,
        "Services": {service: {"Banner": banner, "Banner Hash": banner_hash, "Body Title": title, "Body sha256": body_sha256, "Body": body}},
        "Timestamp": int(datetime.datetime.now().timestamp() * 1000)
    }
    update_global_data(ip, entry)

def extract_true_keys(d):
    if not d:
        return "N/A"
    true_keys = []
    for key, value in d.items():
        if value is True:
            formatted_key = key.replace('_', ' ').title()
            true_keys.append(formatted_key)
    return ", ".join(true_keys)
    
def extract_tls_data(service, data):
    ip = data.get("ip", "N/A")
    ip6int = ipv6_to_int(ip)
    service = separate_service_port(service)
    
    jarm_data = data.get("data", {}).get("jarm443", {})
    jarm_fingerprint = jarm_data.get("result", {}).get("fingerprint", "N/A")
    
    tls_data = data.get("data", {}).get("tls443", {})
    if tls_data.get("status") == "success":
        tls_handshake_log = tls_data.get("result", {}).get("handshake_log", {})
        tls_server_hello = tls_handshake_log.get("server_hello", {})
        tls_version = tls_server_hello.get("version", {}).get("name", "N/A")
        tls_cipher_suite = tls_server_hello.get("cipher_suite", {}).get("name", "N/A")
        tls_heartbeat = tls_server_hello.get("heartbeat", "N/A")
        
        cert_info = data.get("data", {}).get("tls443", {}).get("result", {}).get("handshake_log", {}).get("server_certificates", {}).get("certificate", {}).get("parsed", {})
        version = cert_info.get("version", "N/A")
        serial_number = cert_info.get("serial_number", "N/A")
        signature_algorithm = cert_info.get("signature_algorithm", {}).get("name", "N/A")
        issuer_dn = cert_info.get("issuer_dn", "N/A")
        subject_dn = cert_info.get("subject_dn", "N/A")
        
        validity = cert_info.get("validity", {})
        not_before = validity.get("start", "N/A")
        not_after = validity.get("end", "N/A")
        
        key_alg = cert_info.get("subject_key_info", {}).get("key_algorithm", {}).get("name", "N/A")
        subject_key_output = []
        if key_alg == "RSA":
            rsa_key_info = cert_info.get("subject_key_info", {}).get("rsa_public_key", {})
            public_key_size = rsa_key_info.get("length", "N/A")
            modulus = rsa_key_info.get("modulus", "N/A")
            exponent = rsa_key_info.get("exponent", "N/A")
            subject_key_output.append(f"Public Key Algorithm: {key_alg}")
            subject_key_output.append(f"Public-Key: ({public_key_size} bit)")
            subject_key_output.append(f"  modulus: {modulus}")
            subject_key_output.append(f"  exponent: {exponent}")
        elif key_alg == "ECDSA":
            ecdsa_key_info = cert_info.get("subject_key_info", {}).get("ecdsa_public_key", {})
            public_key_size = ecdsa_key_info.get("length", "N/A")
            pub = ecdsa_key_info.get("pub", "N/A")
            curve =  ecdsa_key_info.get("curve", "N/A")
            subject_key_output.append(f"Public Key Algorithm: {key_alg}")
            subject_key_output.append(f"Public-Key: ({public_key_size} bit)")
            subject_key_output.append(f"  pub: {pub}")
            subject_key_output.append(f"  curve: {curve}")

        extensions = cert_info.get("extensions", {})
        if extensions:
            key_usage = extensions.get("key_usage", {})
            extended_key_usage = extensions.get("extended_key_usage", {})
            
            basic_constraints = extensions.get("basic_constraints", {})
            def format_constraints(constraints):
                if not constraints:
                    return "N/A"
                key_mapping = {
                "is_ca": "CA",
                "max_path_len": "Max Path Len"}
                formatted_output = []
                for key, value in constraints.items():
                    if key in key_mapping:
                        formatted_key = key_mapping[key]
                        formatted_output.append(f"{formatted_key}: {value}")
                return ", ".join(formatted_output)
            
            subject_key_identifier = extensions.get("subject_key_id", "N/A")
            authority_key_identifier = extensions.get("authority_key_id", "N/A")

            certificate_policies = extensions.get("certificate_policies", [])
            def format_certificate_policies(policies):
                if not policies:
                    return "N/A"
                formatted_output = []
                for policy in policies:
                    policy_id = policy.get("id", "")
                    formatted_output.append(f"Policy: {policy_id}")
                    cps_list = policy.get("cps", [])
                    for cps in cps_list:
                        formatted_output.append(f"CPS: {cps}") 
                return ", ".join(formatted_output)

            authority_info_access  = extensions.get("authority_info_access", {})
            def format_authority_info_access(authority_info_access):
                if not authority_info_access:
                    return "N/A"
                output_lines = []
                if "issuer_urls" in authority_info_access:
                    for url in authority_info_access["issuer_urls"]:
                        output_lines.append(f"CA Issuers - URI:{url}")
                if "ocsp_urls" in authority_info_access:
                    for url in authority_info_access["ocsp_urls"]:
                        output_lines.append(f"OCSP - URI:{url}")
                return ", ".join(output_lines)

            subject_alternative_name = extensions.get("subject_alt_name", {}).get("dns_names", "N/A")
            signed_certificate_timestamps = extensions.get("signed_certificate_timestamps", [])
            def format_timestamp(timestamp):
                return datetime.datetime.fromtimestamp(timestamp, tz=datetime.timezone.utc).strftime('%b %d %H:%M:%S %Y UTC')
            def format_scts(scts):
                if not scts:
                    return "    N/A"
                output_lines = []
                for sct in scts:
                    output_lines.append("    Signed Certificate Timestamp:")
                    output_lines.append(f"        Version  : {sct['version']}")
                    output_lines.append(f"        Log ID   : {sct['log_id']}")
                    output_lines.append(f"        Timestamp: {format_timestamp(sct['timestamp'])}")
                    output_lines.append(f"        Signature: {sct['signature']}")
                return "\n\t".join(output_lines)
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
            {', '.join(subject_alternative_name) if subject_alternative_name != "N/A" else "N/A"}
        CT Precertificate SCTs:
        {format_scts(signed_certificate_timestamps)}\
"""
        signature = cert_info.get('signature', {})

        banner = f"""\
SSL Certificate
Version: {tls_version}
CipherSuit: {tls_cipher_suite}
HeartBeat: {tls_heartbeat}
Certificate Information:
    Version: {version}
    Serial Number: {serial_number}
    Signature Algorithm: {signature_algorithm}
    Issuer: {issuer_dn}
    Validity:
        Not Before: {not_before}
        Not After : {not_after}
    Subject: {subject_dn}
        {'\n\t'.join(subject_key_output)}
    X509v3 Extensions:
    {extensions_banner if extensions else '\tN/A'}
    Signature Algorithm: {signature['signature_algorithm']['name']}
    Signature Value: {signature['value']}
    Signature Self Signed: {signature['self_signed']}\
"""
    elif tls_data.get("status") != "success": 
        error = tls_data.get("error", "N/A")
        banner = f"""\
Error: {error}\
"""
    banner_hash = banner_md5_hash(banner)
    # print(f"IP: {ip}\nIP Index: {ip6int}\nService: {service}\nBanner:\n{banner}\nJarm: {jarm_fingerprint}\nBanner Hash: {banner_hash}\n")
    entry = {
        "IP Index": ip6int,
        "Services": {service: {"Banner": banner, "Banner Hash": banner_hash, "Jarm": jarm_fingerprint}},
        "Timestamp": int(datetime.datetime.now().timestamp() * 1000)
    }
    update_global_data(ip, entry)

def extract_sql_data(service, data):

    if service == 'mysql3306':
        protocol_version = data.get('data', {}).get(service, {}).get('result', {}).get('protocol_version', 'N/A')
        server_version = data.get('data', {}).get(service, {}).get('result', {}).get('server_version', 'N/A')
        status_flags = data.get('data', {}).get(service, {}).get('result', {}).get('status_flags', 'N/A')
        capability_flags = data.get('data', {}).get(service, {}).get('result', {}).get('capability_flags', 'N/A')
        sql_banner = f"""\
Protocol Version: {protocol_version}
Server Version: {server_version}
Status: 
    {extract_true_keys(status_flags) if isinstance(status_flags, dict) else status_flags}
Capability:
    {extract_true_keys(capability_flags) if isinstance(capability_flags, dict) else capability_flags}\
"""
    else:
        protocol_version = data.get('data', {}).get(service, {}).get('result', {}).get('version', 'N/A')
        encrypt_mode = data.get('data', {}).get(service, {}).get('result', {}).get('encrypt_mode', 'N/A')
        sql_banner = f"""\
Protocol Version: {protocol_version}
Encrypt Mode: {encrypt_mode}\
"""

    tls_handshake_log = data.get("data", {}).get(service, {}).get("result", {}).get("tls", {}).get("handshake_log", {})
    SSL_banner = "    N/A"
    if tls_handshake_log:
        tls_server_hello = tls_handshake_log.get("server_hello", {})
        tls_version = tls_server_hello.get("version", {}).get("name", "N/A")
        tls_cipher_suite = tls_server_hello.get("cipher_suite", {}).get("name", "N/A")
        tls_heartbeat = tls_server_hello.get("heartbeat", "N/A")
        
        cert_info = data.get("data", {}).get(service, {}).get("result", {}).get("tls", {}).get("handshake_log", {}).get("server_certificates", {}).get("certificate", {}).get("parsed", {})
        version = cert_info.get("version", "N/A")
        serial_number = cert_info.get("serial_number", "N/A")
        signature_algorithm = cert_info.get("signature_algorithm", {}).get("name", "N/A")
        issuer_dn = cert_info.get("issuer_dn", "N/A")
        subject_dn = cert_info.get("subject_dn", "N/A")
        
        validity = cert_info.get("validity", {})
        not_before = validity.get("start", "N/A")
        not_after = validity.get("end", "N/A")
        
        key_alg = cert_info.get("subject_key_info", {}).get("key_algorithm", {}).get("name", "N/A")
        subject_key_output = []
        if key_alg == "RSA":
            rsa_key_info = cert_info.get("subject_key_info", {}).get("rsa_public_key", {})
            public_key_size = rsa_key_info.get("length", "N/A")
            modulus = rsa_key_info.get("modulus", "N/A")
            exponent = rsa_key_info.get("exponent", "N/A")
            subject_key_output.append(f"Public Key Algorithm: {key_alg}")
            subject_key_output.append(f"Public-Key: ({public_key_size} bit)")
            subject_key_output.append(f"  modulus: {modulus}")
            subject_key_output.append(f"  exponent: {exponent}")
        elif key_alg == "ECDSA":
            ecdsa_key_info = cert_info.get("subject_key_info", {}).get("ecdsa_public_key", {})
            public_key_size = ecdsa_key_info.get("length", "N/A")
            pub = ecdsa_key_info.get("pub", "N/A")
            curve =  ecdsa_key_info.get("curve", "N/A")
            subject_key_output.append(f"Public Key Algorithm: {key_alg}")
            subject_key_output.append(f"Public-Key: ({public_key_size} bit)")
            subject_key_output.append(f"  pub: {pub}")
            subject_key_output.append(f"  curve: {curve}")

        signature = cert_info.get('signature', {})
        SSL_banner = f"""\
    Version: {tls_version}
    CipherSuit: {tls_cipher_suite}
    HeartBeat: {tls_heartbeat}
Certificate Information:
    Version: {version}
    Serial Number: {serial_number}
    Signature Algorithm: {signature_algorithm}
    Issuer: {issuer_dn}
    Validity:
        Not Before: {not_before}
        Not After : {not_after}
    Subject: {subject_dn}
        {'\n\t'.join(subject_key_output)}
    Signature Algorithm: {signature.get('signature_algorithm', {}).get('name', 'N/A')}
    Signature Value: {signature.get('value', 'N/A')}
    Signature Self Signed: {signature.get('self_signed', 'N/A')}\
"""  

    banner = f"""\
{sql_banner}
SSL Certificate:    
{SSL_banner}\
"""
    
    ip = data.get("ip", "N/A")
    ip6int = ipv6_to_int(ip)
    service = separate_service_port(service)
    banner_hash = banner_md5_hash(banner)
    # print(f"IP: {ip}\nIP Index: {ip6int}\nService: {service}\nBanner:\n{banner}\nBanner Hash: {banner_hash}\n")
    entry = {
        "IP Index": ip6int,
        "Services": {service: {"Banner": banner, "Banner Hash": banner_hash}},
        "Timestamp": int(datetime.datetime.now().timestamp() * 1000)
    }
    update_global_data(ip, entry)

def extract_smb_data(service, data):
    ip = data.get("ip", "N/A")
    ip6int = ipv6_to_int(ip)
    service = separate_service_port(service)
    smb_data = data.get('data', {}).get('smb445', {}).get('result', {})
    if not smb_data:
        return
    authentication = "enabled" if smb_data.get('has_ntlm') else "disabled"
    smb_version = smb_data.get('smb_version', {}).get('version_string', 'Unknown')
    os_info = smb_data.get('native_os', 'Unknown')
    if os_info == '':
        os_info = 'Unknown'
    
    capabilities = smb_data.get('smb_capabilities', {})
    capabilities_list = []
    if capabilities.get('smb_dfs_support'):
        capabilities_list.append('dfs-support')
    if capabilities.get('smb_leasing_support'):
        capabilities_list.append('leasing-support')
    if capabilities.get('smb_multicredit_support'):
        capabilities_list.append('multicredit-support')
    capabilities_str = ", ".join(capabilities_list) if capabilities_list else "N/A"

    banner = f"""\
SMB Status:
    Authentication: {authentication}
    SMB Version: {smb_version}
    OS: {os_info}
    Capabilities: 
      {capabilities_str}\
"""
    banner_hash = banner_md5_hash(banner)
    # print(f"IP: {ip}\nIP Index: {ip6int}\nService: {service}\nBanner:\n{banner}\nBanner Hash: {banner_hash}\n")
    entry = {
        "IP Index": ip6int,
        "Services": {service: {"Banner": banner, "Banner Hash": banner_hash}},
        "Timestamp": int(datetime.datetime.now().timestamp() * 1000)
    }
    update_global_data(ip, entry)

def format_dict(d):
    if not d:
        return "N/A"
    formatted_output = []
    for key, value in d.items():
        if isinstance(value, list):
            value_str = ", ".join(value)
            formatted_output.append(f"{key}: {value_str}")
        elif isinstance(value, dict):
            value_str = format_dict(value)
            formatted_output.append(f"{key}:\n      {value_str.replace('\n', '\n  ')}")
        else:
            formatted_output.append(f"{key}: {value}")   
    return "\n    ".join(formatted_output)

def extract_oracle_data(service, data):
    ip = data.get("ip", "N/A")
    ip6int = ipv6_to_int(ip)
    service = separate_service_port(service)
    accept_version = data['data'].get('oracle1521', {}).get('result', {}).get('handshake', {}).get('accept_version', 'N/A')
    if accept_version == 0:
        refuse_version = data['data'].get('oracle1521', {}).get('result', {}).get('handshake', {}).get('refuse_version', 'N/A')
        refuse_error_raw = data['data'].get('oracle1521', {}).get('result', {}).get('handshake', {}).get('refuse_error_raw', 'N/A')
        banner = f"Refuse Version: {refuse_version}\nRefuse Error Raw: {refuse_error_raw}"
    else:
        global_service_options = data['data'].get('oracle1521', {}).get('result', {}).get('handshake', {}).get('global_service_options', {})
        nsn_service_versions = data['data'].get('oracle1521', {}).get('result', {}).get('handshake', {}).get('nsn_service_versions', {})
        banner = f"""\
Global Service Options:
    {extract_true_keys(global_service_options)}
NSN Service Versions:
    {format_dict(nsn_service_versions)}\
"""
    banner_hash = banner_md5_hash(banner)
    # print(f"IP: {ip}\nIP Index: {ip6int}\nService: {service}\nBanner:\n{banner}\nBanner Hash: {banner_hash}\n")
    entry = {
        "IP Index": ip6int,
        "Services": {service: {"Banner": banner, "Banner Hash": banner_hash}},
        "Timestamp": int(datetime.datetime.now().timestamp() * 1000)
    }
    update_global_data(ip, entry)

def extract_postgres_data(service, data):
    supported_versions = data['data'].get('postgres5432', {}).get('result', {}).get('supported_versions', 'N/A')
    protocol_error = data['data'].get('postgres5432', {}).get('result', {}).get('protocol_error', {})
    startup_error = data['data'].get('postgres5432', {}).get('result', {}).get('startup_error', {})
    is_ssl = data['data'].get('postgres5432', {}).get('result', {}).get('is_ssl', 'N/A')
    SSL_banner = "    N/A"
    if is_ssl:
        tls_handshake_log = data.get("data", {}).get("postgres5432", {}).get("result", {}).get("tls", {}).get("handshake_log", {})
        tls_server_hello = tls_handshake_log.get("server_hello", {})
        tls_version = tls_server_hello.get("version", {}).get("name", "N/A")
        tls_cipher_suite = tls_server_hello.get("cipher_suite", {}).get("name", "N/A")
        tls_heartbeat = tls_server_hello.get("heartbeat", "N/A")
        
        cert_info = data.get("data", {}).get(service, {}).get("result", {}).get("tls", {}).get("handshake_log", {}).get("server_certificates", {}).get("certificate", {}).get("parsed", {})
        version = cert_info.get("version", "N/A")
        serial_number = cert_info.get("serial_number", "N/A")
        signature_algorithm = cert_info.get("signature_algorithm", {}).get("name", "N/A")
        issuer_dn = cert_info.get("issuer_dn", "N/A")
        subject_dn = cert_info.get("subject_dn", "N/A")
        
        validity = cert_info.get("validity", {})
        not_before = validity.get("start", "N/A")
        not_after = validity.get("end", "N/A")
        
        key_alg = cert_info.get("subject_key_info", {}).get("key_algorithm", {}).get("name", "N/A")
        subject_key_output = []
        if key_alg == "RSA":
            rsa_key_info = cert_info.get("subject_key_info", {}).get("rsa_public_key", {})
            public_key_size = rsa_key_info.get("length", "N/A")
            modulus = rsa_key_info.get("modulus", "N/A")
            exponent = rsa_key_info.get("exponent", "N/A")
            subject_key_output.append(f"Public Key Algorithm: {key_alg}")
            subject_key_output.append(f"Public-Key: ({public_key_size} bit)")
            subject_key_output.append(f"  modulus: {modulus}")
            subject_key_output.append(f"  exponent: {exponent}")
        elif key_alg == "ECDSA":
            ecdsa_key_info = cert_info.get("subject_key_info", {}).get("ecdsa_public_key", {})
            public_key_size = ecdsa_key_info.get("length", "N/A")
            pub = ecdsa_key_info.get("pub", "N/A")
            curve =  ecdsa_key_info.get("curve", "N/A")
            subject_key_output.append(f"Public Key Algorithm: {key_alg}")
            subject_key_output.append(f"Public-Key: ({public_key_size} bit)")
            subject_key_output.append(f"  pub: {pub}")
            subject_key_output.append(f"  curve: {curve}")

        signature = cert_info.get('signature', {})
        SSL_banner = f"""\
    Version: {tls_version}
    CipherSuit: {tls_cipher_suite}
    HeartBeat: {tls_heartbeat}
Certificate Information:
    Version: {version}
    Serial Number: {serial_number}
    Signature Algorithm: {signature_algorithm}
    Issuer: {issuer_dn}
    Validity:
        Not Before: {not_before}
        Not After : {not_after}
    Subject: {subject_dn}
        {'\n\t'.join(subject_key_output)}
    Signature Algorithm: {signature.get('signature_algorithm', {}).get('name', 'N/A')}
    Signature Value: {signature.get('value', 'N/A')}
    Signature Self Signed: {signature.get('self_signed', 'N/A')}\
"""  

    banner = f"""\
Supported Versions: {supported_versions}
Protocol Error:
    {format_dict(protocol_error)}
Startup Error:
    {format_dict(startup_error)}
SSL Certificate:    
{SSL_banner}\
"""
    ip = data.get('ip', 'N/A')
    ip6int = ipv6_to_int(ip)
    service = separate_service_port(service)
    banner_hash = banner_md5_hash(banner)
    # print(f"IP: {ip}\nIP Index: {ip6int}\nService: {service}\nBanner:\n{banner}\nBanner Hash: {banner_hash}\n")
    entry = {
        "IP Index": ip6int,
        "Services": {service: {"Banner": banner, "Banner Hash": banner_hash}},
        "Timestamp": int(datetime.datetime.now().timestamp() * 1000)
    }
    update_global_data(ip, entry)

def extract_amqp0915672_data(service, data):
    result = data['data'].get('amqp0915672', {}).get('result', {})
    server_properties = result.get('server_properties', {})

    unknown_props_str = server_properties.get('unknown_props', '{}')
    unknown_props = json.loads(unknown_props_str)
    capabilities = unknown_props.get('capabilities', {})

    banner = (
        f"Product: {server_properties.get('product', 'Unknown')}\n"
        f"Product Version: {server_properties.get('version', 'Unknown')}\n"
        f"Platform: {server_properties.get('platform', 'Unknown')}\n"
        f"Capabilities:\n"
    )

    for key, value in capabilities.items():
        banner += f"    {key.replace('_', ' ').capitalize()}: {value}\n"

    ip = data.get('ip', 'N/A')
    ip6int = ipv6_to_int(ip)
    service = separate_service_port(service)
    banner_hash = banner_md5_hash(banner)
    # print(f"IP: {ip}\nIP Index: {ip6int}\nService: {service}\nBanner:\n{banner}\nBanner Hash: {banner_hash}\n")
    entry = {
        "IP Index": ip6int,
        "Services": {service: {"Banner": banner, "Banner Hash": banner_hash}},
        "Timestamp": int(datetime.datetime.now().timestamp() * 1000)
    }
    update_global_data(ip, entry)

def extract_redis6379_data(service, data):
    result = data.get('data', {}).get('redis6379', {}).get('result', {})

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
    ip = data.get('ip', 'N/A')
    ip6int = ipv6_to_int(ip)
    service = separate_service_port(service)
    banner_hash = banner_md5_hash(banner)
    # print(f"IP: {ip}\nIP Index: {ip6int}\nService: {service}\nBanner:\n{banner}\n")
    entry = {
        "IP Index": ip6int,
        "Services": {service: {"Banner": banner, "Banner Hash": banner_hash}},
        "Timestamp": int(datetime.datetime.now().timestamp() * 1000)
    }
    update_global_data(ip, entry)

def extract_mongodb27017_data(service, data):
    result = data.get('data', {}).get('mongodb27017', {}).get('result', {})

    is_master = result.get('is_master', {})
    build_info = result.get('build_info', {})

    banner = (
        f"Primary Node:\n"
        f"    {format_dict(is_master)}\n"
        f"Build Info:\n"
        f"    {format_dict(build_info)}"
    )
    ip = data.get('ip', 'N/A')
    ip6int = ipv6_to_int(ip)
    service = separate_service_port(service)
    banner_hash = banner_md5_hash(banner)
    # print(f"IP: {ip}\nIP Index: {ip6int}\nService: {service}\nBanner:\n{banner}\nBanner Hash: {banner_hash}\n")
    entry = {
        "IP Index": ip6int,
        "Services": {service: {"Banner": banner, "Banner Hash": banner_hash}},
        "Timestamp": int(datetime.datetime.now().timestamp() * 1000)
    }
    update_global_data(ip, entry)

def find_closest_file(prefix, folder = "data/"):
    closest_file = None
    closest_date = None

    for filename in os.listdir(folder):
        if filename.startswith(prefix):
            date_str = filename[len(prefix):]
            try:
                file_date = datetime.datetime.strptime(date_str, "%Y-%m-%d").date()
                today = datetime.date.today()

                if closest_date is None or abs(today - file_date) < abs(today - closest_date):
                    closest_date = file_date
                    closest_file = filename
            except ValueError:
                continue
    closest_file = folder + closest_file
    return closest_file

def find_closest_json_file(prefix, folder="data/"):
    """
    Find the closest JSON file based on the date in its filename.
    :param prefix: The prefix of the file (e.g., 'Hassets_').
    :param folder: The folder to search for files.
    :return: The full path of the closest JSON file.
    """
    closest_file = None
    closest_date = None

    # Ensure the folder ends with a '/'
    if not folder.endswith('/'):
        folder += '/'

    for filename in os.listdir(folder):
        if filename.startswith(prefix) and filename.endswith(".json"):
            # Extract the date part from the filename
            date_str = filename[len(prefix):-5]  # Strip prefix and ".json"
            try:
                # Parse the date
                file_date = datetime.datetime.strptime(date_str, "%Y-%m-%d").date()
                today = datetime.date.today()

                # Check if this file is closer to today's date
                if closest_date is None or abs(today - file_date) < abs(today - closest_date):
                    closest_date = file_date
                    closest_file = filename
            except ValueError:
                # Skip files with invalid date format
                continue

    if closest_file:
        return folder + closest_file
    else:
        return None

def ip6int_to_ints(ip6int):
    high = (ip6int >> 80) & (2**48 - 1)  # High 48 bits
    mid = (ip6int >> 32) & (2**48 - 1)   # Mid 48 bits
    low = ip6int & (2**32 - 1)            # Low 32 bits
    return high, mid, low

def insert_data_to_mongo(data, collection):
    try:
        # Loop through the dictionary structure
        for ip, ip_data in data.items():
            ip_index = ip_data["IP Index"]
            iphigh, ipmid, iplow = ip6int_to_ints(ip_index)
            timestamp = ip_data.get("Timestamp", int(1735026029858))
            
            services_list = []
            services = ip_data.get("Services", {})
            for service_name, service_data in services.items():
                service_info = {
                    "service_name": service_name.upper(),
                    "banner": service_data.get("Banner", ""),
                    "banner_hash": service_data.get("Banner Hash", None)
                }

                # Handle specific service fields
                if service_name == "http-80":
                    service_info["body_title"] = service_data.get("Body Title", "Unknown")  
                    service_info["body_sha256"] = service_data.get("Body sha256", None)  
                    service_info["body"] = service_data.get("Body", None)
                elif service_name == "tls-443":
                    service_info["jarm"] = service_data.get("Jarm", None)  

                services_list.append(service_info)

            
            # Get other potentially missing keys with default values
            country = ip_data.get("Country", "Unknown") 
            asn = ip_data.get("ASN", "Unknown")
            as_name = ip_data.get("AS Name", "Unknown")
            
            domain_name = ip_data.get("Domain Name", None)  # May not exist
            os_info = ip_data.get("OS", None)  # Default to None if not present
            cve = ip_data.get("CVE", None)

            # Construct the MongoDB document
            document = {
                "ip": ip,
                "ip_index_high": iphigh,
                "ip_index_mid": ipmid,
                "ip_index_low": iplow,
                "services": services_list,  
                "country": country,
                "asn": asn,
                "as_name": as_name,
                "timestamp": timestamp
            }
            
            # Only add "Domain Name" to the document if it exists
            if domain_name:
                document["domain_name"] = domain_name
            
            # Only add "OS" to the document if it exists
            if os_info:
                document["os_device_type"] = os_info.get("Device Type", "Unknown")  # Default to "Unknown"
                document["os_name"] = os_info.get("OS", "Unknown")  # Default to "Unknown"
            
            if cve:
                document["cve"] = cve
            # Insert the document into the MongoDB collection
            collection.insert_one(document)
        
        print(f"data successfully written to MongoDB! database: Hassets, collection: {collection_name}")
    except Exception as e:
        print(f"error writing to MongoDB: {e}")

def merge_json_files_to_latest(file1, file2):
    """
    Merge two JSON files and overwrite the first file with the result.
    """
    try:
        # Read the first file
        with open(file1, 'r', encoding='utf-8') as f:
            data1 = json.load(f)
        
        # Read the second file
        with open(file2, 'r', encoding='utf-8') as f:
            data2 = json.load(f)
        
        # Merge the dictionaries (keys from the second file overwrite keys from the first)
        merged_data = {**data1, **data2}
        
        # Write the merged result back to the first file
        with open(file1, 'w', encoding='utf-8') as f:
            json.dump(merged_data, f, indent=4)
        
        print(f"merged result has been written to {file1}.")
    except Exception as e:
        print(f"error occurred: {e}")

def match_cpe_to_cve(cpe, cpe_cve_dict):
    matched_cves = {}
    for cpe_key, cve_entries in cpe_cve_dict.items():
        if cpe[7:] in cpe_key:
            for cve_id, description in cve_entries:
                matched_cves[cve_id] = description
            return matched_cves

def copy_and_replace_files(src_folder, dest_folder):
    for filename in os.listdir(src_folder):
        src_file_path = os.path.join(src_folder, filename)
        dest_file_path = os.path.join(dest_folder, filename)
        
        if os.path.isfile(src_file_path):
            shutil.copy2(src_file_path, dest_file_path)
            print(f"copied and replaced: {src_file_path} to {dest_file_path}")

def extract_date_from_filename(filename):
    date_str = filename.split("_")[-1]
    return datetime.datetime.strptime(date_str, "%Y-%m-%d")

if __name__ == "__main__":
    all_data = {}

    Hclosest_file = find_closest_file(prefix = "Hhitlist-service_")
    Tclosest_file = find_closest_file(prefix = "Htarget-service_")
    Hdate = extract_date_from_filename(Hclosest_file) if Hclosest_file else None
    Tdate = extract_date_from_filename(Tclosest_file) if Tclosest_file else None

    # 如果 Tclosest_file 不存在（Tdate 为 None），则选择 Hclosest_file; 否则，比较日期，取较新的文件
    closest_file = Hclosest_file if Tdate is None else (Hclosest_file if Hdate > Tdate else Tclosest_file)

    with open(closest_file, 'r') as file:
        for line in file:
            data = json.loads(line)
            service = get_service(data)
            match service:
                case "ftp21":
                    extract_banner(service, data)
                case "ssh22":
                    extract_ssh_data(service, data)
                case "telnet23":
                    extract_banner(service, data)
                case "smtp25":
                    extract_banner(service, data)
                case "http80":
                    extract_http_data(service, data)
                case "imap143":
                    extract_banner(service, data)
                case "pop3110":
                    extract_banner(service, data)
                case "jarm443" | "tls443":
                    extract_tls_data(service, data)
                case "mysql3306" | "mssql1433":
                    extract_sql_data(service, data)
                case "smb445":
                    extract_smb_data(service, data)
                case "oracle1521":
                    extract_oracle_data(service, data)
                case "postgres5432":
                    extract_postgres_data(service, data)
                case "amqp0915672":
                    extract_amqp0915672_data(service, data)
                case "redis6379":
                    extract_redis6379_data(service, data)
                case "mongodb27017":
                    extract_mongodb27017_data(service, data)
                case _:  
                    print(f"no specific case for {service}")

    prefix = os.path.basename(closest_file).replace("service", "os").split("_")[0] + "_"
    closest_file = find_closest_file(prefix)

    cpe_pattern = r'cpe:/\S+'
    with open('tools/nvd_data/cve2cpe.json', 'r') as file:
        cpe_dict = json.load(file)

    with open(closest_file, 'r') as file:
        for line in file:
            line = line.strip()
            parts = line.split(',')

            ip = parts[0]
            device_type = parts[1]
            os_info = parts[2]
            ip6int = ipv6_to_int(ip)            

            cpe_match = re.search(cpe_pattern, line)
            if cpe_match:
                cpe_match_result = cpe_match.group()
            matched_cve_data = match_cpe_to_cve(cpe_match_result, cpe_dict)
            entry = {
                "IP Index": ip6int,
                "OS": {"Device Type": device_type, "OS": os_info},
                "CVE": matched_cve_data
            }
            add_global_data(ip, entry)

    prefix = os.path.basename(closest_file).replace("os", "dns").split("_")[0] + "_"
    closest_file = find_closest_file(prefix)
    with open(closest_file, 'r') as file:
        for line in file:
            line = line.strip()
            parts = line.split(',')

            ip = parts[0]
            dns = parts[1]

            ip6int = ipv6_to_int(ip)

            entry = {
                "IP Index": ip6int,
                "Domain Name": dns 
            }
            add_global_data(ip, entry)

    prefix = os.path.basename(closest_file).replace("dns", "geo").split("_")[0] + "_"
    closest_file = find_closest_file(prefix)
    with open(closest_file, 'r') as file:
        for line in file:
            line = line.strip()
            parts = line.split(',')

            ip = parts[0]
            country = parts[1]
            asn = parts[2]
            as_name = parts[3]

            ip6int = ipv6_to_int(ip)

            entry = {
                "IP Index": ip6int,
                "Country": country,
                "ASN": asn,
                "AS Name": as_name
            }
            add_global_data(ip, entry)     

    print(f"total asset number: {len(all_data)}")

    if "target" in closest_file:
        filename = closest_file.replace("Htarget-geo", "Hassets") + ".json"
    else:
        filename = closest_file.replace("Hhitlist-geo", "Hassets") + ".json"
        
    write_to_json_file(filename)
    client = MongoClient('mongodb://dabing:ipv6celiang@localhost:27017/', authSource='Hassets')
    db = client['Hassets']

    closest_json_file = find_closest_json_file(prefix = "Hassets_")
    latest_json_file = "data/Hassets_latest.json"
    merge_json_files_to_latest(latest_json_file, closest_json_file)

    collection_name = latest_json_file.rstrip(".json").replace("data/", "")
    temp_collection_name = f"temp_{collection_name}"

    # 读取数据文件
    with open(latest_json_file, 'r') as file:
        data = json.load(file)

    # 将数据插入到临时collection
    try:
        # 插入到临时collection
        insert_data_to_mongo(data, db[temp_collection_name])
        print(f"Data successfully inserted to temporary collection '{temp_collection_name}'")
        
        # 删除原有collection（如果有）
        if collection_name in db.list_collection_names():
            db[collection_name].drop()
            print(f"Old collection '{collection_name}' dropped")
        
        # 重命名临时collection为正式名称
        db[temp_collection_name].rename(collection_name)
        print(f"Temporary collection renamed to '{collection_name}'")
        
    except Exception as e:
        # 如果出现错误，删除临时collection并报错
        if temp_collection_name in db.list_collection_names():
            db[temp_collection_name].drop()
            print(f"Error occurred, temporary collection '{temp_collection_name}' dropped")
        raise e

    pipeline = [
        {"$project": {"country": {"$ifNull": ["$country", "Unknown"]}}},  # 处理空的 Country 字段
        {"$group": {"_id": "$country", "ip_count": {"$sum": 1}}},
        {"$sort": {"ip_count": -1}}
    ]

    # 执行聚合查询
    results = db[collection_name].aggregate(pipeline)

    # 整理数据
    cc_dict = {}
    for result in results:
        country_code = result["_id"]
        ip_count = result["ip_count"]
        cc_dict[country_code] = ip_count

    with open('./tools/data/CC-Country.json', 'r', encoding='utf-8') as f: # CC to country name
        countries_dict = json.load(f)

    all_cc_result = {"title": f"IPv6 Assets by Country (K)", "data": []}
    for cc, ip_count in cc_dict.items():
        try:
            all_cc_result["data"].append({"name": f"{cc}-{countries_dict[cc]}", "value": round(ip_count / 1000, 2)})
        except KeyError:
            pass    

    # 保存为 JSON 文件
    output_json_file = "data/jsons/countryAsset.json"
    with open(output_json_file, 'w', encoding='utf-8') as f:
        json.dump(all_cc_result, f, ensure_ascii=False, indent=2)

    print(f"results successfully saved to {output_json_file}")

    top_cc_result = {"data": [], "unit": "K"}
    print('total Countries:', len(cc_dict))

    top10_cc = sorted(cc_dict.items(), key=lambda x: x[1], reverse=True)[:10]

    # 填充数据
    for cc, num in top10_cc:
        top_cc_result["data"].append({
            "name": f"{cc}-{countries_dict[cc]}",  # 使用国家代码
            "value": round(num / 1000, 2)
        })

    output_json_file = "data/jsons/topCountry.json"

    # 将结果写入 JSON 文件
    with open(output_json_file, 'w', encoding='utf-8') as f:
        json.dump(top_cc_result, f, ensure_ascii=False, indent=2)
    
    print(f"top 10 countries data exported to {output_json_file}")

    ASname_dict = dict()
    data = pd.read_csv('./tools/data/GeoLite2-ASN-Blocks-IPv6.csv')
    for _, line in data.iterrows():
        ASname_dict[line["autonomous_system_number"]] = line["autonomous_system_organization"]

    pipeline = [
        {"$match": {"asn": {"$exists": True, "$ne": ""}}},  # 筛选出asn字段存在且不为空的文档
        {"$group": {"_id": "$asn", "ip_count": {"$sum": 1}}},  # 按ASN分组并统计IP数量
        {"$sort": {"ip_count": -1}},  # 按IP数量降序排序
        {"$limit": 11}  # 取前10个ASN
    ]

    # 执行聚合查询
    results = list(db[collection_name].aggregate(pipeline))

    # 组织数据
    top_asn_result = {"data": [], "unit": "K"}
    for result in results:
        asn = result["_id"]
        if asn != 'unknown':
            ip_count = result["ip_count"]
            top_asn_result["data"].append({
                "name": f"AS{asn}-{ASname_dict[int(asn)]}",  # 格式化名称
                "value": round(ip_count / 1000, 2)  # 转换单位为千，保留两位小数
            })

    # 生成输出 JSON 文件名
    output_json_file = f"data/jsons/topAS.json"

    # 写入 JSON 文件
    with open(output_json_file, 'w', encoding='utf-8') as f:
        json.dump(top_asn_result, f, ensure_ascii=False, indent=2)

    print(f"top 10 ASN data exported to {output_json_file}")

    client.close()

    src_folder = 'data/jsons'  
    dest_folder = '/dabing/vue-ipv6/src/data'  
    copy_and_replace_files(src_folder, dest_folder)