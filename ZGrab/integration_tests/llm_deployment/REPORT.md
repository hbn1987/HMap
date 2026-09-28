# LLM_Deployment sample verification report

Generated: 2026-07-27

This directory contains a low-rate integration verification for the ZGrab2
`llm` module using IP/domain samples selected from the local
`LLM_Deployment` data.

## Scope

- Frameworks covered: 15 / 15
- Sample rows available: 114
- Sample rows executed in the latest run: 86
- Current external-analysis confirmations in the previous run: 7 / 15
- Output files:
  - `samples.csv`
  - `results.jsonl`
  - `results.summary.json`

The runner records raw scanner output only. Framework inference is performed
outside the ZGrab2 tree with `llm_analysis/analyze_llm_results.py`.

## Command

```bash
cd /home/yang/workspace/llmScan/zgrab2
./integration_tests/llm_deployment/run_samples.sh
```

The runner uses `--senders=1`, `--server-rate-limit=2`,
`--per-target-concurrency=1`, and a 12 second target timeout.

## Confirmed Current Samples

| Framework | Target | Domain | Port | Endpoint | Evidence |
| --- | --- | --- | ---: | --- | --- |
| Ollama | 172.104.178.137 |  | 3016 | `GET /api/tags` | Ollama `/api/tags` JSON `models` field |
| AnythingLLM | 54.193.62.219 | denkedigital.useanything.com | 443 | `GET /` | AnythingLLM title/body marker |
| Ray Serve | 52.87.50.157 |  | 5002 | `GET /api/serve/applications/` | Ray Serve response/trace marker |
| Open WebUI | 223.94.48.100 | o.epkp.cn | 443 | `GET /` | Open WebUI title/body marker |
| Gradio | 221.204.53.134 |  | 8300 | `GET /config` | Gradio config JSON fields |
| Jupyter Notebook | 101.227.64.243 |  | 8890 | `GET /api` | Jupyter `/api` JSON version field |
| FastAPI / Swagger UI | 180.76.118.122 |  | 8000 | `GET /docs` | FastAPI OpenAPI/Swagger marker |

Ray Serve returned HTTP 500 on the confirmed sample, but the response body
contains a Ray Serve marker. This is why framework inference is now handled as
offline analysis rather than scanner output.

## Full Framework Summary

| Framework | Attempts | External analysis | Endpoint match | TCP open | HTTP response | Status codes |
| --- | ---: | --- | --- | --- | --- | --- |
| AnythingLLM | 2 | yes | yes | yes | yes | 200 |
| ComfyUI | 12 | no | yes | yes | yes | 200 |
| FastAPI / Swagger UI | 6 | yes | yes | yes | yes | 200, 302 |
| GPT4All | 9 | no | no | no | no |  |
| Gradio | 3 | yes | yes | yes | yes | 200 |
| Jan | 5 | no | yes | yes | yes | 200 |
| Jupyter Notebook | 4 | yes | yes | yes | yes | 200 |
| Llamafile | 8 | no | no | no | no |  |
| NextChat | 6 | no | yes | yes | yes | 200 |
| Ollama | 1 | yes | yes | yes | yes | 200 |
| Open WebUI | 3 | yes | yes | yes | yes | 200 |
| Ray Serve | 4 | yes | no | yes | yes | 500 |
| Text Generation Web UI | 3 | no | yes | yes | yes | 200, 401 |
| llama.cpp | 12 | no | no | no | no |  |
| vLLM | 8 | no | no | no | no |  |

## Interpretation

All 15 frameworks were tested with samples from `LLM_Deployment`. The result
is not that all 15 currently have live public instances; it is that the ZGrab2
module was exercised against each framework's historical sample set.

For ComfyUI, Jan, NextChat, and Text Generation Web UI, some samples still
returned HTTP responses and weak `matched=true`, but the content did not carry
framework-specific evidence. Offline analysis treats these as unconfirmed rather than
successful framework detections.

For GPT4All, Llamafile, llama.cpp, and vLLM, the selected historical samples
were not reachable or did not return a usable HTTP response during the latest
run.

The module-level unit test `TestScannerEveryBuiltinFramework` provides local
end-to-end coverage for all 15 framework rule paths independent of public
sample availability.
