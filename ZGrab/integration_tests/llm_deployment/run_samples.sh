#!/usr/bin/env bash
set -u

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
zgrab_root="$(cd -- "${script_dir}/../.." && pwd)"
scanner="${zgrab_root}/zgrab2"
samples="${1:-${script_dir}/samples.csv}"
results="${2:-${script_dir}/results.jsonl}"

if [[ ! -x "${scanner}" ]]; then
  echo "zgrab2 executable not found: ${scanner}" >&2
  exit 1
fi
if [[ ! -r "${samples}" ]]; then
  echo "sample inventory not found: ${samples}" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required to annotate and summarize ZGrab2 JSONL" >&2
  exit 1
fi

: >"${results}"

while IFS=, read -r framework target domain port scheme method path source source_status priority; do
  if [[ "${framework}" == "framework" || -z "${framework}" ]]; then
    continue
  fi

  # ZGrab2 invokes a scanner only when input TAG exactly equals --trigger.
  # The llm module uses the empty trigger here, so the sample tag must be empty.
  input="${target},${domain},,${port}"
  raw="$(
    printf '%s\n' "${input}" |
      "${scanner}" \
        --senders=1 \
        --server-rate-limit=2 \
        --read-limit-per-host=32 \
        --blocklist-file=/dev/null \
        --metadata-file=/dev/null \
        --status-updates-file=/dev/null \
        --log-file=/dev/null \
        llm \
        --frameworks="${framework}" \
        --endpoints="${method}:${path}" \
        --schemes="${scheme}" \
        --probe-timeout=4s \
        --per-target-concurrency=1 \
        --target-timeout=12s 2>/dev/null
  )"

  if [[ -z "${raw}" ]]; then
    jq -cn \
      --arg framework "${framework}" \
      --arg target "${target}" \
      --arg domain "${domain}" \
      --argjson port "${port}" \
      --arg scheme "${scheme}" \
      --arg method "${method}" \
      --arg path "${path}" \
      --arg source "${source}" \
      --arg source_status "${source_status}" \
      --argjson priority "${priority}" \
      '{sample:{framework:$framework,target:$target,domain:$domain,port:$port,scheme:$scheme,method:$method,path:$path,source:$source,source_status:$source_status,priority:$priority},scan:null,harness_error:"zgrab2 produced no JSON output"}' \
      >>"${results}"
    continue
  fi

  annotated="$(
    jq -cn \
      --arg framework "${framework}" \
      --arg target "${target}" \
      --arg domain "${domain}" \
      --argjson port "${port}" \
      --arg scheme "${scheme}" \
      --arg method "${method}" \
      --arg path "${path}" \
      --arg source "${source}" \
      --arg source_status "${source_status}" \
      --argjson priority "${priority}" \
      --argjson scan "${raw}" \
      '{sample:{framework:$framework,target:$target,domain:$domain,port:$port,scheme:$scheme,method:$method,path:$path,source:$source,source_status:$source_status,priority:$priority},scan:$scan}'
  )"
  printf '%s\n' "${annotated}" >>"${results}"
done <"${samples}"

jq -rs '
  group_by(.sample.framework)
  | map({
      framework: .[0].sample.framework,
      attempts: length,
      current_match: any(.[]; ((.scan.data.llm.result.summary.endpoint_matches // 0) > 0)),
      tcp_open: any(.[]; ((.scan.data.llm.result.summary.ports_open // 0) > 0)),
      http_response: any(.[]; ([.scan.data.llm.result.ports[]?.endpoints[]?.status_code // 0] | any(. > 0))),
      statuses: ([.[] | .scan.data.llm.result.ports[]?.endpoints[]?.status_code] | unique),
      errors: ([.[] | .harness_error?, .scan.data.llm.error?, .scan.data.llm.result.ports[]?.error?, .scan.data.llm.result.ports[]?.endpoints[]?.error?] | map(select(. != null and . != "")) | unique)
    })
' "${results}" >"${results%.jsonl}.summary.json"

echo "Detailed results: ${results}"
echo "Summary: ${results%.jsonl}.summary.json"
