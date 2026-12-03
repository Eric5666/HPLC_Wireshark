#!/usr/bin/env bash
# 原始报文 -> 0x3C/0x3E 封装 txt 转换工具(Linux/macOS 启动器)
# 依赖: python3 + tkinter(多数发行版需单独安装: Debian/Ubuntu 为 python3-tk)
set -u
cd "$(dirname "$0")"

if command -v python3 >/dev/null 2>&1; then
    PY=python3
elif command -v python >/dev/null 2>&1; then
    PY=python
else
    echo "[错误] 未找到 python3，请先安装。" >&2
    exit 1
fi

# 自检不需要图形环境,也不依赖 tkinter
if [ "$#" -gt 0 ] && [ "$1" = "--selftest" ]; then
    exec "$PY" frame_wrap_gui.py "$@"
fi

# tkinter 缺失时给出明确提示(无图形环境同样会在此暴露)
if ! "$PY" -c "import tkinter" >/dev/null 2>&1; then
    echo "[错误] 当前 Python 缺少 tkinter 模块。" >&2
    echo "       Debian/Ubuntu: sudo apt-get install -y python3-tk" >&2
    echo "       Fedora:        sudo dnf install -y python3-tkinter" >&2
    echo "       macOS:         brew install python-tk,或改用 python.org 安装包(自带 tkinter)" >&2
    echo "       也可先跑自检(不需图形环境): $PY frame_wrap_gui.py --selftest" >&2
    exit 1
fi

# 无参数时用 ${1+"$@"}:旧版 bash(macOS 自带 3.2)在 set -u 下展开空 "$@" 会报错
exec "$PY" frame_wrap_gui.py ${1+"$@"}
