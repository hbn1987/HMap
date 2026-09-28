# ZGrab2 LLM 自部署框架扫描模块

`llm` 模块是原 `sacnner` LLM 自部署框架扫描器的 ZGrab2 实现。它复用
ZGrab2 的目标输入、DNS、TCP/TLS Dialer、超时、Blocklist、限速、并发
调度和 JSONL 输出。

内置离线规则包含：

- 15 个 LLM 自部署框架；
- 21 条官方框架—端口关联，共14个唯一端口；
- 198 条框架—Endpoint 关联，共122个唯一 `Method + Path`；
- 官方文档与 `LLM_Deployment` Endpoint；
- 仅官方默认端口，不包含 FOFA 观测到的额外端口。
- 默认排除通用的 `GET /health` 以降低误报，但仍可通过
  `--endpoints=GET:/health` 手动探测。

## 构建与运行

```bash
make

# 默认扫描全部内置官方端口
./zgrab2 llm --input-file=ips.csv --output-file=llm.jsonl \
  --target-timeout=5m

# 单独扫描 Ollama 端口；-p 是 ZGrab2 的单端口覆盖参数
echo '127.0.0.1' | ./zgrab2 llm -p 11434

# 指定多个端口和 Endpoint
echo '127.0.0.1' | ./zgrab2 llm \
  --ports=8000,8080,11434 \
  --endpoints=GET:/v1/models,GET:/api/tags

# 只进行 TCP 开放性检查
echo '127.0.0.1' | ./zgrab2 llm --skip-http

# 仅保留命中的 Endpoint 明细
echo '127.0.0.1' | ./zgrab2 llm --only-matches
```

输入使用 ZGrab2 标准 CSV：

```text
IP,DOMAIN,TAG,PORT
```

第四列 `PORT` 或 `-p/--port` 非零时，只扫描该端口；否则使用
`--ports` 或内置官方端口集合。

## Endpoint 选择策略

端口和 Endpoint 没有静态一一映射。默认 `--endpoint-scope=port` 的运行
过程是：

1. 从端口取得候选框架；
2. 合并这些候选框架的 Endpoint；
3. 将 `GET/POST`、`POST/GET`、`GET/PUT/POST/DELETE` 等组合 Method 拆成多个标准 HTTP Method；
4. 默认只保留 `GET`、`POST`，禁用 `DELETE`、`PUT`、`PATCH` 及其对应的 `Method + Path`；
5. 当前暂不扫描 `WS`、`GRPC`，仅保留接口来源，等待后续 WebSocket/gRPC 协议实现；
6. 按 `Method + Path` 去重；
7. 对每个组合按 `--schemes` 发起请求。

`--endpoint-scope=all` 会在每个开放端口上探测全部 Endpoint。显式传入
`--endpoints` 时也会在所有选定的开放端口上使用这些 Endpoint。显式
`--endpoints` 属于操作员手动配置，因此允许使用默认禁用的方法，例如：

```bash
echo '127.0.0.1' | ./zgrab2 llm -p 8000 \
  --schemes=http \
  --endpoints=PUT:/managed/resource,DELETE:/managed/resource \
  --post-body='{}'
```

`DELETE`、`PUT`、`PATCH` 可能改变目标状态，只应在已授权并确认接口语义后
显式使用。禁用按 `Method + Path` 组合执行；如果同一路径还存在 GET 或
POST，安全方法仍会保留。

`--schemes=auto` 对常见 TLS 端口按 HTTPS、HTTP 顺序探测，其他端口按
HTTP、HTTPS 顺序探测。和原扫描器一致，两种 scheme 都会尝试。

包含 `{model_id}`、`{job_id}` 等占位符的动态路径不会自动填充真实 ID，
仍按离线规则中的字面路径探测。

内置规则仍保留 WebSocket 和 gRPC 接口来源，但当前 HTTP scanner 不会把
`WS` 或 `GRPC` 当作普通 HTTP Method 发出请求。

## 并发模型

- ZGrab2 的 `--senders` 控制并发处理的目标数；
- `--per-target-concurrency` 控制单目标并行扫描的端口数，默认4；
- `--probe-timeout` 是单次 TCP/HTTP 探测超时，默认3秒；
- `--target-timeout` 是一个目标完成全部端口和 Endpoint 的总时间。

全量 Endpoint 探测可能超过 ZGrab2 默认的60秒 Target Timeout，因此大
批量扫描前应根据目标数和 Endpoint 范围调整 `--target-timeout`。

## 输出

ZGrab2 每个输入目标输出一行 JSONL，`data.llm.result` 中包含：

- `config_version`、`config_sources`；
- 每个端口的开放状态、延迟和候选框架；
- 每个 HTTP 请求的 scheme、Method、Path、URL、状态码和延迟；
- `endpoint_sources`：该 `Method + Path` 来自哪些框架和资料源；这是溯源信息，不是框架确认结果；
- `matched`/`match_reason`：Endpoint 可达成功判定；为对齐 `LLM_Deployment`，
  仅 HTTP 200 会被标记为 `matched=true`，其他状态码只记录原始响应结果；
- 响应头摘要、HTML title、JSON 顶层字段；
- Body SHA256 与截断后的 preview；
- 端口数、开放端口数、HTTP 请求数和 Endpoint 命中数汇总。

聚合状态规则：

- 至少一个 Endpoint 返回 HTTP 200：`success`；
- `--skip-http` 且至少一个端口开放：`success`；
- 存在开放端口但没有 Endpoint 返回 HTTP 200：`protocol-error`；
- 所有端口均无法连接：使用底层网络错误对应的状态。

注意：`matched=true` 不等价于“确认是该框架”，只表示该次 Endpoint 探测返回
HTTP 200。框架识别应使用独立的离线分析脚本对原始 JSONL 结果进行后处理。
