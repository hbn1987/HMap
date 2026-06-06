# -*- coding: utf-8 -*-
import re
from collections import defaultdict
from typing import Dict, Any, List, Tuple

# ============ 1) 类别词库 ============

_CATEGORY = {
    "教育": {
        "latin": [
            r"\buniversit(?:y|é|as|et|ät|á)\b", r"\buniv\.\b", r"\bcollege\b",
            r"\bacadem(?:y|ia|ie)\b", r"\binstitut(?:e|o|ut|ión|iones|o de)\b",
            r"\bschool\b", r"\bfacult(?:y|é|ad)\b", r"\bcampus\b", r"\beducation\b",
            r"\bresearch\b", r"\blaborator(?:y|ies|io|ij)\b", r"\bpolytechnic\b",
            r"\bobservator(?:y|io)\b", r"\bcentre\b", r"\bcenter\b",
            r"\buniversidad\b", r"\buniversidade\b", r"\buniverzita\b", r"\buniverzitetu?\b",
            r"\buniverzit(?:ät)\b", r"\buni\b", r"\bpolytech(?:nic)?\b", r"\bfh\b"
        ],
        "zh": [
            "研究","教育","学院","大学","学校","科研","学生","服务中心","院校",
            "研究院","中学","小学","附属医院","研究生院"
        ]
    },
    "政府": {
        "latin": [
            r"\b(govern(?:ment)?|ministry|agency|bureau|council|administration|municipal|federal|national|state|public authority|province|county|prefect(?:ure)?)\b",
            r"\b(cabinet|court|parliament|senate|chancellery)\b",
            r"\b(repubblica|cant(?:on|one)|regione|prefecture|prefeitura|ayuntamiento)\b",
            r"\b(minist[eé]rio|ministerio|ministerium)\b",
            r"\bministry of\b"
        ],
        "zh": [
            "政府","市政府","区政府","县政府","人民政府","政务服务中心","公共资源交易中心",
            "大数据中心","发展改革委","行政审批","国务院","部委","部","厅","局","司","处","科",
            "办","委员会","政务","行政","管理局","监督管理","监管","财政","公安","法院","检察院",
            "海关","税务","教育局","卫健委","住建","应急管理","气象","自然资源","交通运输","民政",
            "国土","不动产","司法","中共","宣传部","政协","人大","纪检","监察","开发区","管委会","办事处"
        ]
    },
    "金融": {
        "latin": [
            r"\b(bank|banking|insurance|financial|finance|securit(?:y|ies)|broker(?:age)?|credit|fund|asset|capital|investment|exchange|clearing|depositor(?:y|ies)|trust)\b"
        ],
        "zh": [
            "银行","保险","证券","基金","资管","信托","交易所","清算","征信","金融","小额贷款","支付",
            "招商","财富","期货","信用卡中心","人寿","财险","保险经纪","消费金融","资产管理"
        ]
    },
    "制造": {
        "latin": [
            r"\b(manufactur(?:e|ing)|industrial|automotive|machinery|engineering|plant|factory|industr(?:y|ies)|electronics|electric)\b"
        ],
        "zh": ["制造","工业","机械","机电","工程","电气","电子","设备","生产基地","工厂"]
    },
    "医疗": {
        "latin": [r"\b(hospital|medical|clinic|health(?:care)?|pharmacy|medicine|dental|infirmary)\b"],
        "zh": ["医院","医疗","医药","卫生","疾控","健康","康复","妇幼","中医","三甲","血站","急救"]
    },
    "电信": {
        "latin": [
            r"\bhosting\b",
            r"\b(isp|telecom(?:munications)?|communication(?:s)?|carrier|broadband|internet|provider|fiber|fibre|fibernet|satcom|cable tv|catv|mobile)\b",
            r"\b(telefonica|orange|vodafone|bt|telstra|singtel|starhub|ntt|kddi|softbank|verizon|at&t|t-?mobile|telia|telenor|telkomsel|mts|freebox|sfr|bouygues|tele2|docomo|yettel|megalon)\b"
        ],
        "zh": ["电信","联通","移动","铁通","网通","长城宽带","广电网络","光纤","运营商","通信","运营"]
    },
    "媒体": {
        "latin": [r"\b(news|media|press|journal|tv|radio|newspaper|magazine|broadcast)\b"],
        "zh": [
            "媒体","新闻","广播","电视","报社","杂志","出版","传媒","新媒体","融媒体","宣传",
            "广播电视台","日报","传媒集团","新媒体中心","融媒体中心"
        ]
    },
    "平台": {
        "latin": [
            r"\b(vps|vpn|proxy|reverse proxy|server|system|api|platform|cdn|dns|mail|smtp|pop3|imap|docker|container|k8s|kubernetes|devops|gitlab|jenkins|nginx|haproxy|traefik|varnish|litespeed|apache|tomcat|directadmin|plesk|cpanel)\b",
            r"\b(aws|amazon web services|azure|google cloud|gcp|aliyun|tencent cloud|huawei cloud|baidu cloud|oracle cloud|ibm cloud|ovh|hetzner|digitalocean|linode|cloudflare|fastly|akamai|vercel|netlify)\b",
            r"\b(cisco|juniper|arista|brocade|hpe|aruba|ciena|hillstone|sangfor|nsfocus|venustech|topsec|checkpoint|fortinet|imperva|radware|zscaler|crowdstrike|kaspersky|sophos|trend micro|mcafee|symantec)\b"
        ],
        "zh": ["平台","系统","中间件","运维","代理","云计算","CDN","安全设备","网关"]
    },
    "设备": {
        "latin": [
            r"\b(openwrt|opentwrt|asuswrt|merlin|asus|tuf|rog|ax\d{2,5}|xt\d{1,3}|gt[-_]ax|rt[-_]ax|rt[-_]n|pfsense|opnsense|vyos|vyatta|mikrotik|ubiquiti|zyxel|tplink|tp[-_]link|teltonika|huawei|zte|ruijie|netgear|synology|dlink|d-link|intelbras|draytek|barracuda|super\s*micro|realtek|marvell|grandstream|arris|calix|pantum|intelbras|meraki|watchguard|sonicwall|checkpoint|genieatm)\b",
            r"\b(self[-\s]?signed|dummy|localhost|example\.com|default|test(cert|ing)?|invalid|no[-\s]?sni)\b"
        ],
        "zh": [
            "路由","交换机","防火墙","AP","网关","自签","测试","默认","设备","固件","控制器","默认证书"
        ]
    },
    "商业": {
        "latin": [
            r"\b(tech|technology|software|digital|cloud|data|systems?|information|solutions?)\b",
            r"\b(company|inc|ltd|co\.|corp|plc|llc|gmbh|s\.r\.o\.|srl|pte|pty|b\.v\.|ag|s\.a|k\.k\.)\b",
            r"\b(limited)\b"
        ],
        "zh": [
            "控股","集团","科技","技术","软件","数据","智能","物联","信息","信息技术","网络科技","数科",
            "安全","产业","系统","研发","创新","解决方案","通信科技","电子科技","云计算","大数据",
            "集团公司","有限公司","股份有限公司","有限责任公司"
        ]
    },
    "协会": {
        "latin": [r"\b(foundation|association|nonprofit|societ(?:y|à)|ngo|union|chamber of commerce|alliance)\b"],
        "zh": ["协会","学会","联合会","基金会","公益","慈善","工会","商会","同业公会","联盟","促进会"]
    },
}

_CAT_ORDER = [
    "政府","教育","医疗","金融","制造",
    "电信","媒体","商业","平台","设备","协会"
]

_COMPILED = {
    cat: {
        "latin": [re.compile(p, re.IGNORECASE) for p in cfg["latin"]],
        "zh": set(cfg["zh"]),
    } for cat, cfg in _CATEGORY.items()
}

_WEIGHTS = {
    "tls_org": 5,
    "html_title": 4,
    "http_banner": 3,
    "dns_domain": 3,
    "as_name": 3,
    "other_banner": 2,
}

# ============ 2) 工具函数 ============

def _iter_category_hits(text: str) -> List[Tuple[str, str]]:
    hits = []
    if not text:
        return hits
    raw = str(text)
    low = raw.lower()
    seen = set()
    for cat in _CAT_ORDER:
        for rgx in _COMPILED[cat]["latin"]:
            m = rgx.search(low)
            if m:
                s, e = m.span()
                kw = raw[s:e]
                key = (cat, kw)
                if key not in seen:
                    seen.add(key)
                    hits.append((cat, kw))
        for kw in _COMPILED[cat]["zh"]:
            if kw in raw or kw in low:
                key = (cat, kw)
                if key not in seen:
                    seen.add(key)
                    hits.append((cat, kw))
    return hits


def classify_org_name(org: str) -> Tuple[str, str]:
    """专门对 TLS Org 分类"""
    if not org:
        return "其他", ""
    raw = org.strip()
    low = raw.lower()
    for cat in _CAT_ORDER:
        for rgx in _COMPILED[cat]["latin"]:
            m = rgx.search(low)
            if m:
                s, e = m.span()
                return cat, raw[s:e]
        for kw in _COMPILED[cat]["zh"]:
            if kw in raw or kw in low:
                return cat, kw
    return "其他", ""


# ============ 3) 主流程 ============

def annotate_org_and_classify(all_data: Dict[str, Dict[str, Any]], *,
                              write_back: bool = True,
                              log_every: int = 10000) -> Dict[str, Dict[str, Any]]:
    """
    对资产字典执行组织名称分类，并可定期打印进度。
    :param all_data: {ip: {Services: {...}, ...}}
    :param write_back: 是否写回分类结果
    :param log_every: 每处理多少个 IP 输出一次进度
    """
    import time
    t0 = time.time()
    total = len(all_data)
    processed = 0
    matched = 0

    _SRC_PRIORITY = {"tls_org": 0, "html_title": 1, "http_banner": 2,
                     "dns_domain": 3, "as_name": 4, "other_banner": 5}

    for ip, node in all_data.items():
        processed += 1
        domain = node.get("Domain Name", "")
        as_name = node.get("AS Name", "")
        services = node.get("Services") or {}

        # 1️⃣ 优先 TLS Org 判断
        tls_org = ""
        for sname, sval in services.items():
            sval = sval or {}
            if not isinstance(sval, dict):
                continue
            sname_l = (sname or "").lower()
            if sname_l.startswith(("https")):
                v = (sval.get("Org", "") or "").strip()
                if v:
                    tls_org = v
                    break

        if tls_org:
            cat, _ = classify_org_name(tls_org)
            if cat != "其他":
                if write_back:
                    node.setdefault("Org", {})
                    node["Org"]["Name"] = tls_org
                    node["Org"]["Category"] = cat
                matched += 1
                # 分类明确则跳过回退路径
                if processed % log_every == 0:
                    elapsed = time.time() - t0
                    rate = processed / elapsed if elapsed > 0 else 0
                    print(f"[annotate org progress] {processed}/{total} processed, matched={matched}, rate={rate:.1f}/s")
                continue

        # 2️⃣ 回退路径：多源加权
        kw_scores: Dict[str, int] = defaultdict(int)
        kw_display: Dict[str, str] = {}
        kw_category: Dict[str, str] = {}
        kw_src_seen: Dict[str, set] = defaultdict(set)

        def process_text(src_key: str, text: str):
            if not text:
                return
            hits = _iter_category_hits(text)
            if not hits:
                return
            w = _WEIGHTS.get(src_key, 1)
            for cat, kw in hits:
                key = kw.strip().lower()
                if not key:
                    continue
                if src_key not in kw_src_seen[key]:
                    kw_scores[key] += w
                    kw_src_seen[key].add(src_key)
                kw_display.setdefault(key, kw)
                kw_category.setdefault(key, cat)

        process_text("dns_domain", domain)
        process_text("as_name", as_name)
        for sname, sval in services.items():
            sval = sval or {}
            sname_l = (sname or "").lower()
            if sname_l.startswith("http"):
                process_text("html_title", sval.get("Body Title", ""))
                process_text("http_banner", sval.get("Banner", ""))
            other = sval.get("Banner", "")
            if other:
                process_text("other_banner", other)

        if not kw_scores:
            if write_back:
                node["Org"] = {"Name": tls_org, "Category": "其他"}
            if processed % log_every == 0:
                elapsed = time.time() - t0
                rate = processed / elapsed if elapsed > 0 else 0
                print(f"[annotate org progress] {processed}/{total} processed, matched={matched}, rate={rate:.1f}/s")
            continue

        best_key = max(kw_scores, key=kw_scores.get)
        final_name = kw_display.get(best_key, best_key)
        final_category = kw_category.get(best_key, "其他")
        matched += 1

        if write_back:
            node.setdefault("Org", {})
            node["Org"]["Name"] = final_name if final_name else tls_org
            node["Org"]["Category"] = final_category

        if processed % log_every == 0:
            elapsed = time.time() - t0
            rate = processed / elapsed if elapsed > 0 else 0
            print(f"[annotate org progress] {processed}/{total} processed, matched={matched}, rate={rate:.1f}/s")

    elapsed = time.time() - t0
    print(f"[done annotate org progress] total={total}, matched={matched}, elapsed={elapsed:.2f}s, rate={total/elapsed:.1f}/s")

    return all_data
