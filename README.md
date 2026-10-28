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
## Usage

```shell
bash runner_all.sh -s hmap6
```

## LLM Scanning

LLM 扫描、资产识别和PoC检测可通过统一入口执行，并串联数据库导入：

    bash runner_all.sh -s llm6 
    bash runner_all.sh -s llm4 --part 1

## Embodied Intelligence Scanning

机器人扫描已接入现有HMap调度和资产入库流程：

    bash runner_all.sh -s robot6 
    bash runner_all.sh -s robot4 --part 1 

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

## 钓鱼资产识别

相关代码与数据集中在 `phishing/`，使用方法见 [本地钓鱼识别流程](phishing/phishing_pipeline.md)。
