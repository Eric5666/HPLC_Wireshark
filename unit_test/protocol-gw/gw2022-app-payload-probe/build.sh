#!/bin/bash
# Build gw2022_app_payload_probe against the parser sources in the repo root.
# GW_2022(HDC1.0-4.3 §5.2-§5.13)按规约解析的应用层报文(合法帧逐字段 + 非法帧标红/局部 hex),与 Lua 共用 golden。
# 跨平台:MinGW 工具链 + Qt bin 进 PATH,moc 平台判断,无 libfix 残留。
# Usage: ./build.sh [out-binary [repo-dir]]
set -e
cd "$(dirname "$0")"
REPO_ROOT="$(cd "../../.." && pwd)"
OUT="${1:-./build/gw2022_app_payload_probe}"
native_path() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}
R="$(native_path "${2:-$REPO_ROOT}")"
QT="${QT_ROOT:-${QT:-}}"
if [ -z "$QT" ]; then
    for cand in $(ls -d /c/Qt/6.*/mingw_64 2>/dev/null | sort -Vr); do
        [ -d "$cand/include/QtCore" ] && { QT="$cand"; break; }
    done
fi
if [ -z "$QT" ]; then
    # 优先 6.11.3(大小写两种安装目录),最后才退到旧 6.11.2 / 系统 Qt
    for cand in "$HOME/qt/6.11.3/gcc_64" "$HOME/Qt/6.11.3/gcc_64" "$HOME/Qt/6.11.3/6.11.3/gcc_64" "$HOME/qt/6.11.2/gcc_64" /usr/lib/qt6 /usr; do
        [ -d "$cand/include/QtCore" ] && { QT="$cand"; break; }
    done
fi
[ -n "$QT" ] || { echo "未找到 Qt,请用 QT_ROOT= 指定" >&2; exit 1; }
# MinGW 工具链进 PATH(g++/mingw32-make);Windows 下 Qt 运行库 DLL(bin/)也进 PATH
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        for tb in /c/Qt/Tools/mingw*/bin /c/Qt/Tools/*/bin; do
            [ -d "$tb" ] && { PATH="$tb:$PATH"; export PATH; break; }
        done
        PATH="$QT/bin:$PATH"; export PATH ;;
esac
if [ -x "$QT/libexec/moc" ]; then MOC="$QT/libexec/moc"
elif [ -x "$QT/bin/moc.exe" ]; then MOC="$QT/bin/moc.exe"
elif [ -x "$QT/bin/moc" ]; then MOC="$QT/bin/moc"
else echo "未找到 moc(检查 $QT)" >&2; exit 1; fi
mkdir -p build
"$MOC" "$R/3rdparty/qslog/QsLogDestFunctor.h" -o build/moc_QsLogDestFunctor.cpp
# 非 Windows:把 Qt lib 目录写进 rpath,直接运行 build/<probe> 无需另设 LD_LIBRARY_PATH
RPATH=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) ;; *) RPATH="-Wl,-rpath,$QT/lib" ;; esac
EGL_LIBS=""
for d in /usr/lib/x86_64-linux-gnu /usr/lib64 /usr/lib /usr/local/lib; do
    [ -e "$d/libEGL.so" ] && { EGL_LIBS="-lEGL -lGL"; break; }
done

g++ -std=c++17 -fPIC \
  -I$R/src -I$R/src/protocol -I$R/src/protocol/common \
  -I$R/src/protocol/gw_protocol/gw_2026 -I$R/src/protocol/gw_protocol/gw_2026/beacon \
  -I$R/src/protocol/gw_protocol/gw_2026/sof -I$R/src/protocol/gw_protocol/gw_2026/ack \
  -I$R/src/protocol/gw_protocol/gw_2026/coord \
  -I$R/src/protocol/gw_protocol/gw_2022 -I$R/src/protocol/gw_protocol/gw_2022/beacon \
  -I$R/src/protocol/gw_protocol/gw_2022/sof -I$R/src/protocol/gw_protocol/gw_2022/ack \
  -I$R/src/protocol/gw_protocol/gw_2022/coord \
  -I$R/src/common -I$R/3rdparty/qslog \
  -I$QT/include -I$QT/include/QtCore -I$QT/include/QtGui -I$QT/include/QtWidgets \
  gw2022_app_payload_probe.cpp build/moc_QsLogDestFunctor.cpp \
  $R/src/common/i18n.cpp \
  $R/3rdparty/qslog/QsLog.cpp $R/3rdparty/qslog/QsLogDest.cpp \
  $R/3rdparty/qslog/QsLogDestConsole.cpp $R/3rdparty/qslog/QsLogDestFile.cpp \
  $R/3rdparty/qslog/QsLogDestFunctor.cpp \
  $R/src/protocol/protocol_tree_builder.cpp \
  $R/src/protocol/gw_protocol/gw_2026/gw_2026_parser.cpp \
  $R/src/protocol/gw_protocol/gw_2026/gw_2026_msdu_parser.cpp \
  $R/src/protocol/gw_protocol/gw_2026/beacon/gw_2026_beacon_parser.cpp \
  $R/src/protocol/gw_protocol/gw_2026/sof/gw_2026_sof_parser.cpp \
  $R/src/protocol/gw_protocol/gw_2026/ack/gw_2026_ack_parser.cpp \
  $R/src/protocol/gw_protocol/gw_2026/coord/gw_2026_coord_parser.cpp \
  $R/src/protocol/gw_protocol/gw_2026/gw_2026_tree.cpp \
  $R/src/protocol/gw_protocol/gw_2022/gw_2022_parser.cpp \
  $R/src/protocol/gw_protocol/gw_2022/gw_2022_msdu_parser.cpp \
  $R/src/protocol/gw_protocol/gw_2022/beacon/gw_2022_beacon_parser.cpp \
  $R/src/protocol/gw_protocol/gw_2022/sof/gw_2022_sof_parser.cpp \
  $R/src/protocol/gw_protocol/gw_2022/ack/gw_2022_ack_parser.cpp \
  $R/src/protocol/gw_protocol/gw_2022/coord/gw_2022_coord_parser.cpp \
  $R/src/protocol/gw_protocol/gw_2022/gw_2022_tree.cpp \
  -L$QT/lib $RPATH \
  -lQt6Widgets -lQt6Gui -lQt6Core $EGL_LIBS -o "$OUT"
chmod +x "$OUT"
echo "built $OUT"
