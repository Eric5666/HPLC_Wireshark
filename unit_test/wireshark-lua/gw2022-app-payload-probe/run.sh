#!/bin/bash
# 运行 gw2022(HDC1.0-4.3)应用层按规约解析 Lua 探针(不需要 Wireshark): stub tvb/TreeItem/Proto, 加载
# packet-gw_2022.lua, 喂 unit_test/protocol-gw/gw2022-app-payload-probe/vectors.txt 的构造帧,
# 与 C++ 探针共用的 golden.txt 逐行比对(节点名/值/高亮范围)。
# Lua 解释器查找顺序: $LUA → lua5.4/lua → 3rdparty/lua-5.4.*/src/lua(.exe) → build/lua → 源码现场编译(不入库)
set -e
cd "$(dirname "$0")"
REPO="$(cd ../../.. && pwd)"
LUA_BIN="${LUA:-}"
if [ -z "$LUA_BIN" ]; then
    for c in lua5.4 lua; do
        if command -v "$c" >/dev/null 2>&1 && "$c" -v 2>&1 | grep -q "Lua 5\.[34]"; then LUA_BIN="$c"; break; fi
    done
fi
if [ -z "$LUA_BIN" ]; then
    for c in "$REPO"/3rdparty/lua-5.4.*/src/lua.exe "$REPO"/3rdparty/lua-5.4.*/src/lua build/lua; do
        if [ -x "$c" ] && "$c" -v 2>&1 | grep -q "Lua 5\.[34]"; then LUA_BIN="$c"; break; fi
    done
fi
if [ -z "$LUA_BIN" ]; then
    src=""
    for d in "$REPO"/3rdparty/lua-5.4.*/src; do [ -f "$d/lua.c" ] && src="$d"; done
    # 仓库只跟踪 3rdparty/lua-5.4.*.tar.gz(解包目录不入库): 源码不在时现场解包,保证裸跑可用
    if [ -z "$src" ]; then
        for tb in "$REPO"/3rdparty/lua-5.4.*.tar.gz; do
            [ -f "$tb" ] || continue
            d="${tb%.tar.gz}"
            [ -f "$d/src/lua.c" ] && { src="$d/src"; break; }
            echo "lua: extracting $(basename "$tb") -> $d"
            # 根用户解包时 tar 默认保留压缩包内属主,包内 uid 在本机不存在会
            # 改属主失败而退出非零;加不保留属主选项,非 GNU tar 不支持该选项
            # 时回退普通解包;无论解包成败都以源码是否落盘为准
            ( cd "$REPO/3rdparty" && { tar --no-same-owner -xzf "$(basename "$tb")" 2>/dev/null || tar -xzf "$(basename "$tb")"; } ) || true
            [ -f "$d/src/lua.c" ] && { src="$d/src"; break; }
        done
    fi
    if [ -z "$src" ]; then
        echo "未找到 Lua 5.4 解释器,也没有 3rdparty/lua-5.4.*/src 或可解包的 lua-5.4.*.tar.gz" >&2
        exit 1
    fi
    CC_BIN="${CC:-}"
    if [ -z "$CC_BIN" ]; then
        for c in cc gcc clang; do command -v "$c" >/dev/null 2>&1 && { CC_BIN="$c"; break; }; done
    fi
    [ -n "$CC_BIN" ] || { echo "未找到 C 编译器(cc/gcc/clang),可用 CC= 指定" >&2; exit 1; }
    # Windows(MinGW/MSYS/Cygwin) 用 LUA_USE_WINDOWS: POSIX 分支依赖 sys/wait.h 与 sigaction
    case "$(uname -s)" in
        MINGW*|MSYS*|CYGWIN*) LUADEF=-DLUA_USE_WINDOWS ;;
        *)                    LUADEF=-DLUA_USE_POSIX ;;
    esac
    mkdir -p build
    "$CC_BIN" -O2 -std=gnu99 "$LUADEF" -I"$src" -o build/lua \
        $(ls "$src"/*.c | grep -v '/luac\.c$') -lm
    LUA_BIN="$PWD/build/lua"
fi
command -v "$LUA_BIN" >/dev/null 2>&1 && LUA_BIN="$(command -v "$LUA_BIN")"
case "$LUA_BIN" in /*) ;; *) LUA_BIN="$PWD/$LUA_BIN" ;; esac
echo "lua: $LUA_BIN ($("$LUA_BIN" -v 2>&1))"
rc=0
V="$REPO/unit_test/protocol-gw/gw2022-app-payload-probe"
# 中文/英文界面各跑一遍,分别比对 C++ 探针生成的 golden.txt / golden_en.txt
HPLC_RF_LANG=zh "$LUA_BIN" "$PWD/gw2022_app_payload_probe.lua" "$REPO/wireshark_support_plugins" \
    "$V/vectors.txt" "$V/golden.txt" || rc=1
HPLC_RF_LANG=en "$LUA_BIN" "$PWD/gw2022_app_payload_probe.lua" "$REPO/wireshark_support_plugins" \
    "$V/vectors.txt" "$V/golden_en.txt" || rc=1
[ $rc -eq 0 ] && echo "GW2022 APP PAYLOAD: ALL PASS (zh+en)" || echo "GW2022 APP PAYLOAD: FAIL"
exit $rc
