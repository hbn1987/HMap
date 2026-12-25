# PiXiu

Towards Comprehensive and Efficient Internet-wide Scan in IPv6 & IPv4 Networks.

## Description

*HMapc* has undergone an enhancement from its predecessors, XMap and ZMap. This C implementation of HMap, i.e., HMap v2.0, can swiftly discover IPv6 end-hosts and peripherals. Combined with Gasser et al.'s hitlist, HMap's TGA (Target Generation Algorithm) can further comprehensively scan IPv6 networks.

*Yarrp* is an efficent route interface discovery tool designed for rapid mapping at Internet scales.

*ZGrab* is a banner grab and TLS handshake scanner, performing detailed scans to support service detection.

*NMap* is an open-source tool for network exploration and security auditing, capable of performing OS detection as part of the mapping system.

*Nuclei* is a fast, template-driven vulnerability scanner that executes reusable YAML templates to detect exposures and misconfigurations across protocols (HTTP, DNS, TLS, TCP, etc.). 

Access the IPv6 assets gathered by PiXiu by visiting [PiXiu](https://pxmapping.cn/)

## Installation

Please install the repository versions of [HMapc], [Yarrp], [ZGrab], and [NMap] prior to use, as adjustments have been made to the structure and output of each scanner.

The asset information is stored in a MongoDB server. You should install MongoDB and start the service.

```
curl -fsSL https://www.mongodb.org/static/pgp/server-7.0.asc | sudo gpg -o /usr/share/keyrings/mongodb-server-7.0.gpg --dearmor

echo "deb [ arch=amd64,arm64 signed-by=/usr/share/keyrings/mongodb-server-7.0.gpg ] https://repo.mongodb.org/apt/ubuntu jammy/mongodb-org/7.0 multiverse" | sudo tee /etc/apt/sources.list.d/mongodb-org-7.0.list

sudo apt-get update

sudo apt-get install -y mongodb-org
```

## Configuration

数据库连接地址与凭据不随代码分发，运行时由 `tools/mongo_env.py` 解析，按以下优先级：

1. 环境变量 `MONGODB_URI`（推荐）
2. 环境变量 `HMAP_MONGO_URI_FILE` 指向的文件，默认 `~/.hmap/mongodb_uri`
3. 当前目录下的 `.env` 中的 `MONGODB_URI=...` 行

```shell
export MONGODB_URI="mongodb://<user>:<password>@<host>:<port>/admin"
export MONGODB_DB="Hassets"   # 可选，默认 Hassets

# 或者写入本机配置文件（权限 600，不在仓库内）
mkdir -p ~/.hmap
printf '%s\n' "mongodb://<user>:<password>@<host>:<port>/admin" > ~/.hmap/mongodb_uri
chmod 600 ~/.hmap/mongodb_uri
```

> 请不要把连接串、`.env`、扫描结果等提交到仓库，`.gitignore` 已屏蔽这些路径。

## Usage

```shell
bash runner_all.sh -s hmap6
```

## IoT Scanning

IoT 扫描、资产识别和 PoC 检测由 `runner_iot.py` 统一执行，并可通过 `runner_all.sh` 串联数据库导入：

    bash runner_all.sh -s iot6
    bash runner_all.sh -s iot4 --part 1

也可直接运行：

    python runner_iot.py -6
    python runner_iot.py -4 -part 1

### IoT 设备识别

端口发现 → `ZGrab/multiple_iot.ini` 服务探测 → 结果过滤 → Banner/资产 → 操作系统/反向 DNS/GeoIP/组织分类。

- **TCP 端口**：21、22、23、80、443、554、502、1234、1883、2404、5001、8000、8080、8883、8899、37777、44818、4840
- **UDP 协议**：161/162（SNMP sysDescr）、1900（SSDP/UPnP）、5353（mDNS）、5683（CoAP）、47808（BACnet Who-Is）
- **指纹场景**：ONVIF `/onvif/device_service`、RTSP OPTIONS、Hikvision `/ISAPI/`、Dahua `37777`、EtherNet/IP 厂商与产品名、OPC UA HEL、SSH/Telnet/FTP banner、MQTT、Modbus
- **设备类型**：摄像头、路由器、物联网网关、门禁、智能家居、工控设备、楼宇自控、个人机、网络设备

| 文件 | 说明 |
|---|---|
| `Hhitlist-port_<date>` | 端口扫描结果（LLM + IoT，`ip,,port`） |
| `Hhitlist-service_<date>` | ZGrab + UDP 服务探测结果（LLM + IoT） |
| `Hhitlist-banner_<date>.jsonl` | LLM 与 IoT 统一 Banner（含 `IoT` 识别字段与 PoC） |
| `Hhitlist-asset_/dns_/geo_<date>` | 资产、rDNS、GeoIP/ASN |

常用参数：

```shell
python runner_iot.py -6
python runner_iot.py -6 --reuse-iot-port-file --reuse-iot-service-file
```

## Reference

### Scanner
>X. Li, B. Liu, X. Zheng, H. Duan, Q. Li, and Y. Huang, “Fast IPv6 Network Periphery Discovery and Security Implications,” in DSN, 2021.

>Z. Durumeric, E. Wustrow, J. A. Halderman, E. Wustrow, and J. A. Halderman, “ZMap: Fast Internet-wide scanning and Its Security Applications,” in USENIX Security, 2013.

>R. Beverly, R. Durairajan, D. Plonka, and J. P. Rohrer, “In the IP of the Beholder: Strategies for Active IPv6 Topology Discovery,” in IMC, 2018.

>R. Beverly, “Yarrp’ing the Internet: Randomized High-Speed Active Topology Discovery,” in IMC, 2016.

>Z. Durumeric, D. Adrian, A. Mirian, M. Bailey, and J. A. Halderman, “A Search Engine Backed by Internet-wide Scanning,” in CCS, 2015.

>G. Lyon, Nmap Network Scanning, 2008.

### TGA
>B. Hou, Z. Yang, X. Meng, X. Wang, Y. Yang, L. Hu, X. Li, and Z. Cai, “HMap: Efficient Internet-wide IPv6 Scanning with Dynamic Search,” IEEE Transactions on Network and Service Management, 2026.

>B. Hou, Z. Cai, K. Wu, T. Yang, and T. Zhou, “Search in the Expanse: Towards Active and Global IPv6 Hitlists,” in INFOCOM, 2023.

### Hitlists
>O. Gasser et al., “Clusters in the Expanse: Understanding and Unbiasing IPv6 Hitlists,” in IMC, 2018.

## License & Copyright

HMap Copyright 2024-2026 Bingnan Hou from NUDT

Licensed under the Apache License, Version 2.0 (the "License"); you may not use
this file except in compliance with the License. You may obtain a copy of the
License at http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed
under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
CONDITIONS OF ANY KIND, either express or implied. See LICENSE for the specific
language governing permissions and limitations under the License.
