#!/bin/bash

# 配置文件路径
SCRIPT_PAIRS=(
    # "runner_targets.py:tools/DB_asset.py"
    "runner.py:tools/DB_asset.py"
    # "runner4.py:tools/DB_asset4.py"
)
WEB_DIR="../vue-ipv6/"
WEB_SCRIPT="deploy.sh"
LOG_FILE="runner_$(date +%Y-%m-%d).log"

# 日志记录函数
log() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1"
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

# 执行Python脚本
run_python_script() {
    local script=$1
    local name="${script%.*}"

    if [ ! -f "$script" ]; then
        log "错误：未找到脚本文件 $script"
        return 1
    fi

    # 记录开始时间（格式化的日期时间）
    local start_time=$(date "+%Y-%m-%d %H:%M:%S")
    local start_timestamp=$(date +%s)
    log "即将执行脚本: $script"
    
    # 启动后台进程
    nohup python3 -u "$script" >> "$LOG_FILE" 2>&1 &
    local pid=$!
    log "$name 进程已启动 (PID: $pid)"

    # 轮询检查进程是否结束
    while kill -0 "$pid" 2>/dev/null; do
        sleep 60  # 每分钟检查一次
    done

    # 记录结束时间和退出状态
    local end_time=$(date "+%Y-%m-%d %H:%M:%S")
    local end_timestamp=$(date +%s)
    local exit_code=$(grep -oP "exit code: \K\d+" "$LOG_FILE" || echo "0")

    log "$name 结束，状态码: $exit_code"
    log "执行时长: $(calculate_duration "$start_time" "$end_time")"

    if [ $exit_code -eq 0 ]; then
        log "$name 成功完成"
    else
        log "警告：$name 异常退出 (代码: $exit_code)"
    fi

    return $exit_code
}

# 主执行流程
main() {
    # 重定向所有输出到日志文件
    exec > >(tee -a "$LOG_FILE") 2>&1

    log "===== 扫描任务开始 ====="

    # 执行每对扫描脚本和对应的DB脚本
    for pair in "${SCRIPT_PAIRS[@]}"; do
        IFS=':' read -r scan_script db_script <<< "$pair"
        
        # 执行扫描脚本
        run_python_script "$scan_script"
        cleanup_nmap
        
        # 执行对应的DB脚本
        if [ -n "$db_script" ]; then
            log "正在执行数据库更新: $db_script"
            run_python_script "$db_script"
        fi
    done

    # 执行Web部署
    log "正在切换到Web目录: $WEB_DIR"
    if ! cd "$WEB_DIR"; then
        log "错误：无法进入Web目录"
        exit 1
    fi

    if [ ! -f "$WEB_SCRIPT" ]; then
        log "错误：未找到部署脚本 $WEB_SCRIPT"
        exit 1
    fi

    local web_start=$(date +"%Y-%m-%d %H:%M:%S")
    log "开始Web部署..."
    nohup bash "./$WEB_SCRIPT" >> "../$LOG_FILE" 2>&1 &
    local web_pid=$!
    log "Web部署进程已启动 (PID: $web_pid)"

    wait $web_pid
    local web_exit=$?
    local web_duration=$(calculate_duration "$web_start" "$(date +'%Y-%m-%d %H:%M:%S')")

    if [ $web_exit -eq 0 ]; then
        log "Web部署成功完成 (耗时: $web_duration)"
    else
        log "错误：Web部署失败 (代码: $web_exit)"
        exit $web_exit
    fi

    log "===== 所有任务已完成 ====="
}

# 启动主流程
main