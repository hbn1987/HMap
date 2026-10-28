
#!/bin/bash
# HMap 顺序调度：通用扫描、LLM 扫描和数据库导入使用同一入口。
# 各阶段失败立即停止，避免下一步把旧 Banner 当作本次结果导入。
set -u
cd -- "$(dirname -- "${BASH_SOURCE[0]}")" || exit 1

declare -A SCRIPT_PAIRS=(
    ["hmap6"]="runner.py"
    ["hmap4"]="runner4.py"
    ["llm6"]="runner_llm.py"
    ["llm4"]="runner_llm.py"
    ["db6"]="tools/DB_asset.py"
    ["db4"]="tools/DB_asset4.py"
)

SELECTED_SCRIPTS=()
PART=""
DRY_RUN=false
LOG_FILE="runner_$(date +%Y-%m-%d).log"

log() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOG_FILE"
}

show_help() {
    cat <<EOF
用法: $0 -s NAME [-s NAME ...] [--part N] [--dry-run]

任务:
  hmap6: IPv6 通用扫描
  hmap4: IPv4 通用扫描
  llm6: IPv6 LLM 扫描、资产识别和 PoC 检测
  llm4: IPv4 LLM 四分片；--part 1..4 指定一个分片，省略则依次扫描四片
  db6:   IPv6 数据库导入
  db4:   IPv4 数据库导入

选项:
  -s, --script NAME   选择执行任务，可多次指定
  --part N            指定 llm4 分片，N 为 1..4
  --dry-run           只显示所有命令，不扫描、不入库
  -h, --help          显示帮助

示例:
  $0 -s hmap6 -s db6
  $0 -s hmap4 -s db4
  $0 -s llm6 -s db6
  $0 -s llm4 --part 2 -s db4
  $0 -s llm4 -s db4
  $0 -s llm6 -s db6 --dry-run
EOF
}

parse_args() {
    while (($#)); do
        case "$1" in
            -s|--script)
                if [[ -z "${2:-}" || -z "${SCRIPT_PAIRS[${2:-missing}]+yes}" ]]; then
                    echo "错误: 未知的脚本 '${2:-}'" >&2
                    return 2
                fi
                SELECTED_SCRIPTS+=("$2")
                shift 2
                ;;
            -part|--part)
                if [[ ! "${2:-}" =~ ^[1-4]$ ]]; then
                    echo "错误: --part 必须为 1..4" >&2
                    return 2
                fi
                PART="$2"
                shift 2
                ;;
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            -h|--help)
                show_help
                exit 0
                ;;
            *)
                echo "错误: 未知选项 '$1'" >&2
                return 2
                ;;
        esac
    done

    if [[ -n "$PART" && " ${SELECTED_SCRIPTS[*]} " != *" llm4 "* ]]; then
        echo "错误: --part 仅适用于 llm4 任务" >&2
        return 2
    fi
}

run_python_script() {
    local script="$1"
    shift

    if [[ ! -f "$script" ]]; then
        echo "错误: 未找到脚本 $script" >&2
        return 1
    fi

    if "$DRY_RUN"; then
        printf 'python3 -u %q' "$script"
        if (($#)); then
            printf ' %q' "$@"
        fi
        printf '\n'
        return 0
    fi

    local start=$SECONDS

    log "开始执行: $script $*"

    nohup python3 -u "$script" "$@" >> "$LOG_FILE" 2>&1 &
    local pid=$!

    wait "$pid"
    local code=$?

    log "执行完成: $script，状态码 $code，耗时 $((SECONDS - start)) 秒"

    return "$code"
}

main() {
    parse_args "$@" || return $?

    if ((${#SELECTED_SCRIPTS[@]} == 0)); then
        show_help
        return 0
    fi

    local name part code

    for name in "${SELECTED_SCRIPTS[@]}"; do
        case "$name" in
            llm6)
                run_python_script runner_llm.py -6 || return $?
                ;;
            llm4)
                for part in ${PART:-1 2 3 4}; do
                    run_python_script runner_llm.py -4 -part "$part" || return $?
                done
                ;;
            *)
                run_python_script "${SCRIPT_PAIRS[$name]}"
                code=$?

                if [[ "$name" == hmap* ]] && ! "$DRY_RUN"; then
                    # 清理通用扫描遗留的 nmap 进程。
                    pkill nmap || true
                fi

                ((code == 0)) || return "$code"
                ;;
        esac
    done
}

main "$@"
