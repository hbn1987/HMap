#!/bin/bash

# 配置文件路径
declare -A SCRIPT_PAIRS=(
    ["hmap6"]="runner.py"
    ["hmap4"]="runner4.py"
    ["db6"]="tools/DB_asset.py"
    ["db4"]="tools/DB_asset4.py"
)

LOG_FILE="runner_$(date +%Y-%m-%d).log"
SELECTED_SCRIPT=""

# 日志记录函数
log() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"
}

# 显示帮助信息
show_help() {
    echo "用法: $0 [选项]"
    echo "选项:"
    echo "  -s, --script NAME   指定要运行的脚本"
    echo "                      可选值: hmap6 hmap4 db6 db4"
    echo "  -h, --help          显示此帮助信息"
    echo ""
    echo "示例:"
    echo "  $0 -s hmap6         # 只运行 IPv6 扫描"
    echo "  $0 -s hmap4         # 只运行 IPv4 扫描"
    echo "  $0 -s db6           # 只更新 v6 数据库"
    echo "  $0 -s db4           # 只更新 v4 数据库"
    echo "  $0 -s hmap6 -s db6  # 依次运行 IPv6 扫描和 v6 数据库更新"
}

# 解析命令行参数
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -s|--script)
                if [[ -n "$2" && -n "${SCRIPT_PAIRS[$2]}" ]]; then
                    SELECTED_SCRIPT="$SELECTED_SCRIPT $2"
                    shift 2
                else
                    echo "错误: 未知的脚本 '$2'" >&2
                    show_help
                    exit 1
                fi
                ;;
            -h|--help)
                show_help
                exit 0
                ;;
            *)
                echo "错误: 未知选项 '$1'" >&2
                show_help
                exit 1
                ;;
        esac
    done
}

# 计算运行时长
calculate_duration() {
    local start=$1
    local end=$2
    local diff=$(( $(date -d "$end" +%s) - $(date -d "$start" +%s) ))
    printf "%02dh %02dm %02ds" $((diff/3600)) $((diff%3600/60)) $((diff%60))
}

# 清理 nmap 进程
cleanup_nmap() {
    log "正在终止所有 nmap 进程..."
    if pkill nmap; then
        log "已成功终止所有 nmap 进程"
    else
        log "未找到运行的 nmap 进程"
    fi
}

# 执行 Python 脚本
run_python_script() {
    local script="$1"
    local name="${script%.*}"

    if [ ! -f "$script" ]; then
        log "错误：未找到脚本文件 $script"
        return 1
    fi

    local start_time
    start_time=$(date "+%Y-%m-%d %H:%M:%S")

    log "====== 开始执行脚本: $script ($start_time) ======"

    nohup python3 -u "$script" >> "$LOG_FILE" 2>&1 &
    local pid=$!

    log "$name 已后台启动，PID: $pid，日志文件: $LOG_FILE"

    wait "$pid"
    local exit_code=$?

    local end_time
    end_time=$(date "+%Y-%m-%d %H:%M:%S")

    local duration
    duration=$(calculate_duration "$start_time" "$end_time")

    log "$name 执行完成，状态码: $exit_code"
    log "执行时长: $duration"

    if [ "$exit_code" -eq 0 ]; then
        log "$name 成功完成 ✅"
    else
        log "警告：$name 异常退出 ❌，代码: $exit_code"
        log "请查看日志文件：$LOG_FILE"
    fi

    return "$exit_code"
}

# 主执行流程
main() {
    parse_args "$@"

    # 重定向所有输出到日志文件
    exec > >(tee -a "$LOG_FILE") 2>&1

    log "===== 任务开始 ====="

    # 如果没有指定脚本，显示帮助
    if [[ -z "$SELECTED_SCRIPT" ]]; then
        show_help
        exit 0
    fi

    # 执行选中的脚本
    for script_name in $SELECTED_SCRIPT; do
        local script_path="${SCRIPT_PAIRS[$script_name]}"

        log "准备执行任务: $script_name -> $script_path"

        if [[ "$script_name" == hmap* ]]; then
            run_python_script "$script_path"
            cleanup_nmap
        else
            run_python_script "$script_path"
        fi
    done

    log "===== 所有任务已完成 ====="
}

# 启动主流程
main "$@"