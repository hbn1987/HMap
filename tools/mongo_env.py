#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MongoDB 连接地址解析。

仓库内不保存任何数据库地址与凭据，运行时按以下优先级解析：

1. 环境变量 ``MONGODB_URI``；
2. 环境变量 ``HMAP_MONGO_URI_FILE`` 指向的文件（默认 ``~/.hmap/mongodb_uri``）；
3. 当前目录下的 ``.env``（只读取 ``MONGODB_URI=...`` 一行）。

配置文件支持两种写法：
    mongodb://user:pass@host:port/admin
    MONGODB_URI=mongodb://user:pass@host:port/admin
"""

from __future__ import annotations

import os

DEFAULT_URI_FILE = os.path.expanduser("~/.hmap/mongodb_uri")
ENV_URI_FILE = "HMAP_MONGO_URI_FILE"


def _read_uri_from_file(path: str) -> str:
    """从配置文件读取连接地址，读不到返回空字符串。"""
    if not path or not os.path.isfile(path):
        return ""

    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("mongodb://") or line.startswith("mongodb+srv://"):
                    return line
                if line.lower().startswith("mongodb_uri"):
                    _, _, value = line.partition("=")
                    value = value.strip().strip("'\"")
                    if value:
                        return value
    except OSError:
        return ""

    return ""


def resolve_mongodb_uri(env_var: str = "MONGODB_URI") -> str:
    """返回 MongoDB 连接地址，未配置时抛出 RuntimeError。"""
    uri = os.getenv(env_var, "").strip()
    if uri:
        return uri

    for path in (os.getenv(ENV_URI_FILE, DEFAULT_URI_FILE), ".env"):
        uri = _read_uri_from_file(path)
        if uri:
            return uri

    raise RuntimeError(
        f"未配置 MongoDB 连接地址：请设置环境变量 {env_var}，"
        f"或将地址写入 {DEFAULT_URI_FILE}"
    )
