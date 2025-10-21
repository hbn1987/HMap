#!/bin/bash

# HMap安装脚本

echo "===== 安装 HMapc ====="

# 进入HMap目录
echo "进入HMapc目录..."
cd HMapc || { echo "无法进入HMapc目录！"; exit 1; }

# 安装依赖
echo "安装依赖包..."
sudo apt-get install -y \
    build-essential \
    cmake \
    libgmp3-dev \
    gengetopt \
    libpcap-dev \
    flex \
    byacc \
    libjson-c-dev \
    pkg-config \
    libunistring-dev \
    libcurl4-openssl-dev \
    autoconf \
    automake \
    libtool \
    zlib1g-dev || { echo "依赖安装失败！"; exit 1; }

# 构建项目
echo "构建项目..."
cmake . || { echo "cmake失败！"; exit 1; }
make -j4 || { echo "make失败！"; exit 1; }

# 安装
echo "安装..."
sudo make install || { echo "安装失败！"; exit 1; }

# 返回上级目录
cd ..

echo "HMapc安装完成！"

echo -e "\n===== 安装 Yarrp ====="
if [ -d "Yarrp" ]; then
    echo "进入 Yarrp 目录..."
    cd Yarrp || { echo "无法进入 Yarrp 目录！"; exit 1; }

    echo "运行 bootstrap..."
    ./bootstrap || { echo "bootstrap 失败！"; exit 1; }

    echo "运行 configure..."
    ./configure || { echo "configure 失败！"; exit 1; }

    echo "构建 Yarrp 项目..."
    make || { echo "make 失败！"; exit 1; }

    echo "安装 Yarrp..."
    sudo make install || { echo "安装失败！"; exit 1; }

    echo "返回上级目录..."
    cd ..
else
    echo "警告：Yarrp 目录不存在，跳过 Yarrp 安装！"
fi

# 安装 Go 环境 (ZGrab 依赖)
echo "===== 安装 Go 环境 ====="
if ! command -v go &> /dev/null; then
    echo "检测到系统未安装 Go，开始安装..."
    
    # 安装 Go 1.20+ (ZGrab2 要求)
    GO_VERSION="1.22.2"
    echo "下载 Go ${GO_VERSION}..."
    wget https://dl.google.com/go/go${GO_VERSION}.linux-amd64.tar.gz -O /tmp/go.tar.gz || { echo "错误：Go 下载失败！"; exit 1; }
    
    echo "安装 Go..."
    sudo tar -C /usr/local -xzf /tmp/go.tar.gz || { echo "错误：Go 解压失败！"; exit 1; }
    rm /tmp/go.tar.gz
    
    # 设置环境变量
    echo "配置 Go 环境..."
    export PATH=$PATH:/usr/local/go/bin
    echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
    source ~/.bashrc
    
    # 验证安装
    go version || { echo "错误：Go 安装验证失败！"; exit 1; }
    echo "Go 安装成功！"
else
    echo "检测到已安装 Go: $(go version)"
fi

# 安装 ZGrab
echo -e "\n===== 安装 ZGrab ====="
if [ -d "ZGrab" ]; then
    echo "进入 ZGrab 目录..."
    cd ZGrab || { echo "无法进入 ZGrab 目录！"; exit 1; }

    echo "构建 ZGrab 项目..."
    make || { echo "ZGrab 编译失败！"; exit 1; }

    echo "返回上级目录..."
    cd ..
else
    echo "警告：ZGrab 目录不存在，跳过 ZGrab 安装！"
fi

echo "安装 Python 3..."
sudo apt update && sudo apt install -y python3-dev python3-pip

# 安装 NMap
echo -e "\n===== 安装 NMap ====="
if [ -d "NMap" ]; then
    echo "进入 NMap 目录..."
    cd NMap || { echo "错误：无法进入 NMap 目录！"; exit 1; }

    echo "安装 NMap 依赖..."
    sudo apt-get install -y libpcap-dev libssl-dev || { echo "错误：NMap 依赖安装失败！"; exit 1; }

    echo "配置 NMap..."
    ./configure || { echo "错误：configure 失败！"; exit 1; }

    echo "编译 NMap..."
    make -j$(nproc) || { echo "错误：make 失败！"; exit 1; }

    echo "安装 NMap..."
    sudo make install || { echo "错误：NMap 安装失败！"; exit 1; }

    echo "返回上级目录..."
    cd ..
else
    echo "警告：NMap 目录不存在，跳过安装！"
fi

# 安装 Nuclei
echo -e "\n===== 安装 Nuclei ====="
if [ -d "Nuclei/cmd/nuclei" ]; then
    echo "进入 Nuclei/cmd/nuclei 目录..."
    cd Nuclei/cmd/nuclei || { echo "错误：无法进入 Nuclei/cmd/nuclei 目录！"; exit 1; }

    echo "构建 nuclei..."
    go build || { echo "错误：构建 nuclei 失败！"; exit 1; }

    echo "移动 nuclei 到 /usr/local/bin..."
    sudo mv nuclei /usr/local/bin/ || { echo "错误：无法移动 nuclei 到 /usr/local/bin！"; exit 1; }

    echo "验证 nuclei 版本..."
    nuclei -version || { echo "错误：nuclei 命令无效！"; exit 1; }

    echo "返回上级目录..."
    cd ../..

    echo "更新 nuclei-templates 模板..."
    nuclei -update-templates -ud ./nuclei-templates || { echo "错误：更新模板失败！"; exit 1; }

    echo "✅ Nuclei 安装完成！"
    cd ..
else
    echo "警告：Nuclei/cmd/nuclei 目录不存在，跳过安装！"
fi

# 检查是否存在 requirements.txt
if [ ! -f "requirements.txt" ]; then
    echo "错误：当前目录下未找到 requirements.txt"
    exit 1
fi

# 安装依赖
echo "正在安装依赖..."
pip3 install --break-system-packages -r requirements.txt

if [ $? -eq 0 ]; then
    echo "依赖安装成功！"
else
    echo "依赖安装失败，请检查 requirements.txt 文件。"
    exit 1
fi