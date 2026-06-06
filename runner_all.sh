#!/bin/bash

# 配置文件路径
declare -A SCRIPT_PAIRS=(
    ["hmap6"]="runner.py"    
    ["hmap4"]="runner4.py"
    ["db6"]="tools/DB_asset.py"
    ["db4"]="tools/DB_asset4.py"
)
WEB_DIR="../vue-ipv6/"
WEB_SCRIPT="deploy.sh"
LOG_FILE="runner_$(date +%Y-%m-%d).log"
SELECTED_SCRIPT=""
RUN_WEB=false

# 日志记录函数
log() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"
}

# 显示帮助信息
show_help() {
    echo "用法: $0 [选项]"
    echo "选项:"
    echo "  -s, --script NAME   指定要运行的脚本 (可选值: ${!SCRIPT_PAIRS[@]})"
    echo "  -w, --web           同时执行Web部署"
    echo "  -h, --help          显示此帮助信息"
    echo ""
    echo "示例:"
    echo "  $0 -s hmap6         # 只运行IPv6扫描"
    echo "  $0 -s hmap4         # 只运行IPv4扫描"
    echo "  $0 -s db6            # 只更新v6数据库"
    echo "  $0 -s db4           # 只更新v4数据库"
    echo "  $0 -w               # 只部署Web"
}

# 解析命令行参数
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -s|--script)
                if [[ -n "${SCRIPT_PAIRS[$2]}" ]]; then
                    SELECTED_SCRIPT="$SELECTED_SCRIPT $2"
                    shift 2
                else
                    echo "错误: 未知的脚本 '$2'" >&2
                    show_help
                    exit 1
                fi
                ;;
            -w|--web)
                RUN_WEB=true
                shift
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

# 清理nmap进程
cleanup_nmap() {
    log "正在终止所有nmap进程..."
    if pkill nmap; then
        log "已成功终止所有nmap进程"
    else
        log "未找到运行的nmap进程"
    fi
}

run_python_script() {
    local script="$1"
    local name="${script%.*}"

    if [ ! -f "$script" ]; then
        log "错误：未找到脚本文件 $script"
        return 1
    fi

    local start_time=$(date "+%Y-%m-%d %H:%M:%S")
    log "====== 开始执行脚本: $script ($start_time) ======"

    # 启动脚本，nohup 后台执行，输出写入独立日志
    nohup python3 -u "$script" >> "$LOG_FILE" 2>&1 &
    local pid=$!
    log "$name 已后台启动 (PID: $pid)，日志文件: $LOG_FILE"

    # 等待进程结束
    wait $pid
    local exit_code=$?

    local end_time=$(date "+%Y-%m-%d %H:%M:%S")
    local duration=$(calculate_duration "$start_time" "$end_time")

    log "$name 执行完成，状态码: $exit_code"
    log "执行时长: $duration"

    if [ "$exit_code" -eq 0 ]; then
        log "$name 成功完成 ✅"
    else
        log "警告：$name 异常退出 ❌ (代码: $exit_code)"
        log "请查看日志文件：$LOG_FILE"
    fi

    return $exit_code
}

# 执行Web部署
run_web_deploy() {
    log "正在切换到Web目录: $WEB_DIR"
    if ! cd "$WEB_DIR"; then
        log "错误：无法进入Web目录"
        return 1
    fi

    if [ ! -f "$WEB_SCRIPT" ]; then
        log "错误：未找到部署脚本 $WEB_SCRIPT"
        return 1
    fi

    local web_start=$(date +"%Y-%m-%d %H:%M:%S")
    log "开始Web部署..."
    nohup bash "./$WEB_SCRIPT" >> "$LOG_FILE" 2>&1 &
    local web_pid=$!
    log "Web部署进程已启动 (PID: $web_pid)"

    wait $web_pid
    local web_exit=$?
    local web_duration=$(calculate_duration "$web_start" "$(date +'%Y-%m-%d %H:%M:%S')")

    if [ $web_exit -eq 0 ]; then
        log "Web部署成功完成 (耗时: $web_duration)"
    else
        log "错误：Web部署失败 (代码: $web_exit)"
    fi

    return $web_exit
}

# 主执行流程
main() {
    parse_args "$@"

    # 重定向所有输出到日志文件
    exec > >(tee -a "$LOG_FILE") 2>&1

    log "===== 任务开始 ====="

    # 如果没有指定脚本且没有要求Web部署，显示帮助
    if [[ -z "$SELECTED_SCRIPT" && "$RUN_WEB" == false ]]; then
        show_help
        exit 0
    fi

    # 执行选中的脚本
    for script_name in $SELECTED_SCRIPT; do
        local script_path="${SCRIPT_PAIRS[$script_name]}"
        
        if [[ "$script_name" == hmap* ]]; then
            run_python_script "$script_path"
            cleanup_nmap
        else
            run_python_script "$script_path"
        fi
    done

    # 执行Web部署
    if [ "$RUN_WEB" = true ]; then
        run_web_deploy
    fi

    log "===== 所有任务已完成 ====="
}

# 启动主流程
main "$@"