#!/bin/bash
# qmake 影子构建到 ./build/probe/(git-ignored)。QT_ROOT(Qt 前缀或 CI symlink farm)优先。
# 运行:./build/probe/gw2026_version_fallback_probe [--write-golden] [golden.txt golden_en.txt]
set -e
cd "$(dirname "$0")"
QT="${QT_ROOT:-$HOME/qt/6.11.2/gcc_64}"
QMAKE="$QT/bin/qmake"
[ -x "$QMAKE" ] || QMAKE="$(command -v qmake6 || command -v qmake)"
export LD_LIBRARY_PATH="$QT/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
mkdir -p build/probe
(cd build/probe && "$QMAKE" ../../probe.pro && make -j"${JOBS:-2}")
echo "built build/probe/gw2026_version_fallback_probe"
